"""Web3 adapter used by an authorized gateway after contract deployment.

Authentication and protected application traffic remain off chain. This
adapter reads registered security state, evaluates the on-chain ABAC policy,
and anchors a decision-bound audit hash with the evaluated state versions.
"""

from __future__ import annotations

from web3 import Web3
from web3.exceptions import ContractLogicError


ABI = [
    {
        "inputs": [{"name": "pid", "type": "bytes32"}],
        "name": "getDeviceAuthRecord",
        "outputs": [
            {"name": "pubKey", "type": "bytes"},
            {"name": "active", "type": "bool"},
            {"name": "revocationVersion", "type": "uint64"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"name": "pid", "type": "bytes32"}],
        "name": "getDeviceSecurityState",
        "outputs": [
            {"name": "active", "type": "bool"},
            {"name": "revocationVersion", "type": "uint64"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "policyVersion",
        "outputs": [{"name": "", "type": "uint64"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"name": "", "type": "address"}],
        "name": "gateways",
        "outputs": [{"name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"name": "", "type": "address"}],
        "name": "gatewayEpoch",
        "outputs": [{"name": "", "type": "uint64"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"name": "", "type": "bytes32"},
            {"name": "", "type": "bytes32"},
        ],
        "name": "pairPolicies",
        "outputs": [
            {"name": "exists", "type": "bool"},
            {"name": "enabled", "type": "bool"},
            {"name": "startTime", "type": "uint32"},
            {"name": "endTime", "type": "uint32"},
            {"name": "allowedActions", "type": "uint8"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"name": "pid", "type": "bytes32"},
            {"name": "rid", "type": "bytes32"},
            {"name": "action", "type": "uint8"},
        ],
        "name": "checkAccess",
        "outputs": [
            {"name": "allow", "type": "bool"},
            {"name": "reasonCode", "type": "uint8"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"name": "pid", "type": "bytes32"},
            {"name": "rid", "type": "bytes32"},
            {"name": "action", "type": "uint8"},
            {"name": "allowed", "type": "bool"},
            {"name": "reasonCode", "type": "uint8"},
            {"name": "sessionId", "type": "bytes16"},
            {"name": "requestId", "type": "bytes16"},
            {"name": "logHash", "type": "bytes32"},
            {"name": "evaluatedPolicyVersion", "type": "uint64"},
            {"name": "evaluatedRevocationVersion", "type": "uint64"},
        ],
        "name": "logAudit",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
]


class BlockchainAdapter:
    def __init__(
        self,
        rpc_url: str,
        contract_address: str,
        gateway_account,
    ):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError("Ethereum RPC unavailable")

        self.account = gateway_account
        self.contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(contract_address),
            abi=ABI,
        )

    def lookup_device(self, pid: bytes):
        try:
            public_key, active, version = (
                self.contract.functions.getDeviceAuthRecord(pid).call()
            )
        except ContractLogicError:
            return None

        return bytes(public_key), bool(active), int(version)

    def device_status(self, pid: bytes):
        active, version = (
            self.contract.functions.getDeviceSecurityState(pid).call()
        )
        return bool(active), int(version)

    def current_policy_version(self) -> int:
        return int(self.contract.functions.policyVersion().call())

    def current_gateway_epoch(self) -> int:
        return int(
            self.contract.functions.gatewayEpoch(
                self.account.address
            ).call()
        )

    def gateway_status(self, _gateway_id: bytes):
        """Return finalized status for the configured gateway account."""
        active = self.contract.functions.gateways(
            self.account.address
        ).call()
        return bool(active), self.current_gateway_epoch()

    def _policy_valid_until(self, pid: bytes, rid: bytes) -> int:
        """Convert the active daily pair-policy window to Unix time."""
        (
            exists,
            enabled,
            _start_time,
            end_time,
            _allowed_actions,
        ) = self.contract.functions.pairPolicies(pid, rid).call()

        # With no enabled time window, the token TTL is the only time bound.
        if not exists or not enabled:
            return (1 << 63) - 1

        block_timestamp = int(
            self.w3.eth.get_block("latest")["timestamp"]
        )
        current_second = block_timestamp % 86400
        day_start = block_timestamp - current_second

        # A wrapping interval ends on the next day when its start segment is
        # active; otherwise it ends later on the current day.
        if current_second > int(end_time):
            return day_start + 86400 + int(end_time)
        return day_start + int(end_time)

    def check_access(self, pid: bytes, rid: bytes, action: int):
        allowed, reason = self.contract.functions.checkAccess(
            pid,
            rid,
            action,
        ).call()
        return (
            bool(allowed),
            int(reason),
            self.current_policy_version(),
            self._policy_valid_until(pid, rid),
        )

    def log_audit(
        self,
        pid: bytes,
        rid: bytes,
        action: int,
        allowed: bool,
        reason: int,
        session_id: bytes,
        request_id: bytes,
        log_hash: bytes,
        evaluated_policy_version: int,
        evaluated_revocation_version: int,
    ):
        function = self.contract.functions.logAudit(
            pid,
            rid,
            action,
            allowed,
            reason,
            session_id,
            request_id,
            log_hash,
            evaluated_policy_version,
            evaluated_revocation_version,
        )

        sender = self.account.address
        transaction = function.build_transaction(
            {
                "from": sender,
                "nonce": self.w3.eth.get_transaction_count(
                    sender,
                    "pending",
                ),
                "gas": function.estimate_gas({"from": sender}),
                "gasPrice": self.w3.eth.gas_price,
                "chainId": self.w3.eth.chain_id,
            }
        )

        signed = self.account.sign_transaction(transaction)
        transaction_hash = self.w3.eth.send_raw_transaction(
            signed.raw_transaction
        )
        return self.w3.eth.wait_for_transaction_receipt(
            transaction_hash
        )
