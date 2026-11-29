"""Measure serialized communication overhead of the final V2 protocol."""

from __future__ import annotations

import csv
import math
import os
from pathlib import Path
import statistics
import struct
import time
from dataclasses import asdict

from access_control import (
    AuditStore,
    GatewayAuthorizer,
    ResourceServer,
    canonical_json,
)
from auth_ecc import DeviceClient, GatewayServer, gen_keypair


ROUNDS = int(os.getenv("ROUNDS", "500"))
OUTPUT_FILE = Path(__file__).with_name(
    "results_communication_v2.csv"
)


def pack(*parts: bytes) -> bytes:
    """Deterministic four-byte length-prefixed binary encoding."""
    return b"".join(
        struct.pack(">I", len(part)) + part
        for part in parts
    )


def unsigned_64(value: int) -> bytes:
    return struct.pack(">Q", value)


def encode_device_hello(message) -> bytes:
    return pack(
        message.pid,
        message.gateway_id,
        message.session_id,
        message.device_nonce,
        message.device_ephemeral_pk,
        unsigned_64(message.issued_at),
    )


def encode_gateway_response(message) -> bytes:
    return pack(
        message.gateway_nonce,
        message.gateway_ephemeral_pk,
        unsigned_64(message.revocation_version),
        unsigned_64(message.gateway_epoch),
        message.signature,
    )


def encode_device_finish(message) -> bytes:
    return pack(message.signature, message.confirmation)


def encode_gateway_finish(message) -> bytes:
    return pack(message.confirmation)


def encode_authorization_token(token) -> bytes:
    claims = canonical_json(asdict(token.claims))
    return pack(claims, token.signature)


def encode_audit_transaction(
    *,
    pid: bytes,
    rid: bytes,
    action: int,
    allowed: bool,
    reason: int,
    session_id: bytes,
    request_id: bytes,
    audit_hash: bytes,
    policy_version: int,
    revocation_version: int,
) -> bytes:
    """Encode selector and calldata for the Solidity logAudit call."""
    if not all(
        len(value) == expected
        for value, expected in (
            (pid, 32),
            (rid, 32),
            (session_id, 16),
            (request_id, 16),
            (audit_hash, 32),
        )
    ):
        raise ValueError("invalid fixed-size audit field")

    def integer_word(value: int) -> bytes:
        return value.to_bytes(32, "big")

    # Keccak-256 selector of:
    # logAudit(bytes32,bytes32,uint8,bool,uint8,bytes16,bytes16,
    #          bytes32,uint64,uint64)
    selector = bytes.fromhex("bf183d3f")
    words = [
        pid,
        rid,
        integer_word(action),
        integer_word(int(allowed)),
        integer_word(reason),
        session_id.ljust(32, b"\0"),
        request_id.ljust(32, b"\0"),
        audit_hash,
        integer_word(policy_version),
        integer_word(revocation_version),
    ]
    return selector + b"".join(words)


def percentile_95(values: list[int]) -> int:
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def summarize(metric: str, values: list[int], direction: str) -> dict:
    return {
        "metric": metric,
        "direction": direction,
        "n": len(values),
        "mean_bytes": round(statistics.mean(values), 2),
        "median_bytes": round(statistics.median(values), 2),
        "p95_bytes": percentile_95(values),
        "min_bytes": min(values),
        "max_bytes": max(values),
    }


def main() -> None:
    pid = b"device-1".ljust(32, b"\0")
    rid = b"machine-1".ljust(32, b"\0")
    gateway_id = b"gateway-1"
    gateway_epoch = 1

    device_signing_key, device_public_key = gen_keypair()
    gateway_signing_key, gateway_public_key = gen_keypair()

    registry = {
        pid: {
            "pk": device_public_key,
            "active": True,
            "revocation_version": 1,
        }
    }
    policy_version = [1]
    gateway_state = {"active": True, "epoch": gateway_epoch}
    policy_valid_until = int(time.time()) + 3600

    def lookup(device_pid):
        record = registry.get(device_pid)
        if record is None:
            return None
        return (
            record["pk"],
            record["active"],
            record["revocation_version"],
        )

    def status(device_pid):
        record = registry[device_pid]
        return record["active"], record["revocation_version"]

    def current_policy_version():
        return policy_version[0]

    def current_gateway_status(requested_gateway_id):
        assert requested_gateway_id == gateway_id
        return gateway_state["active"], gateway_state["epoch"]

    def decision(device_pid, resource_id, action):
        allowed = (
            device_pid == pid
            and resource_id == rid
            and action == 0
        )
        return (
            allowed,
            0 if allowed else 8,
            policy_version[0],
            policy_valid_until,
        )

    gateway = GatewayServer(
        gateway_id,
        gateway_signing_key,
        lookup,
        gateway_epoch=gateway_epoch,
    )
    authorizer = GatewayAuthorizer(
        gateway_signing_key,
        gateway_id,
        gateway_epoch,
        decision,
        status,
    )
    resource = ResourceServer(
        rid,
        gateway_id,
        gateway_epoch,
        gateway_public_key,
        status,
        current_policy_version,
        current_gateway_status,
    )
    audit_store = AuditStore()

    measurements = {
        "device_hello": [],
        "gateway_response": [],
        "device_finish": [],
        "gateway_finish": [],
        "handshake_total": [],
        "encrypted_access_request": [],
        "authorization_token": [],
        "audit_record": [],
        "audit_hash_anchor": [],
        "audit_transaction_calldata": [],
        "access_exchange_total": [],
        "protocol_total": [],
    }

    for _ in range(ROUNDS):
        device = DeviceClient(
            pid,
            device_signing_key,
            gateway_id,
            gateway_public_key,
            trusted_gateway_epoch=gateway_epoch,
        )

        hello = device.begin()
        hello_size = len(encode_device_hello(hello))

        response = gateway.respond(hello)
        response_size = len(encode_gateway_response(response))

        device_finish = device.finish(response)
        device_finish_size = len(encode_device_finish(device_finish))

        gateway_finish, gateway_session = gateway.complete(
            hello.session_id,
            device_finish,
        )
        gateway_finish_size = len(encode_gateway_finish(gateway_finish))
        device_session = device.confirm_gateway(gateway_finish)

        handshake_total = (
            hello_size
            + response_size
            + device_finish_size
            + gateway_finish_size
        )

        request_plaintext = canonical_json(
            {
                "pid": pid.hex(),
                "rid": rid.hex(),
                "action": 0,
                "session_id": device_session.session_id.hex(),
                "timestamp": int(time.time()),
            }
        )
        encrypted_request = device_session.encrypt(request_plaintext)
        encrypted_request_size = len(encrypted_request)
        if gateway_session.decrypt(encrypted_request) != request_plaintext:
            raise RuntimeError("protected request verification failed")

        token, request_id, reason, evaluated_policy_version = (
            authorizer.authorize(
                gateway_session,
                rid,
                0,
                request_plaintext,
            )
        )
        if token is None:
            raise RuntimeError("expected authorization permit")

        token_size = len(encode_authorization_token(token))
        resource.enforce(token, 0, request_plaintext)

        audit_record, audit_hash = audit_store.create(
            gateway_id=gateway_id,
            gateway_epoch=gateway_epoch,
            pid=pid,
            rid=rid,
            action=0,
            request_digest=token.claims.request_digest,
            allowed=True,
            reason=reason,
            session_id=gateway_session.session_id,
            request_id=request_id,
            policy_version=evaluated_policy_version,
            revocation_version=gateway_session.revocation_version,
        )
        audit_record_size = len(canonical_json(audit_record))
        audit_hash_size = len(audit_hash)

        audit_transaction_size = len(
            encode_audit_transaction(
                pid=pid,
                rid=rid,
                action=0,
                allowed=True,
                reason=reason,
                session_id=gateway_session.session_id,
                request_id=request_id,
                audit_hash=audit_hash,
                policy_version=evaluated_policy_version,
                revocation_version=gateway_session.revocation_version,
            )
        )

        # The 32-byte hash is already contained in the transaction calldata,
        # so it is not added a second time to the exchange total.
        access_exchange_total = (
            encrypted_request_size
            + token_size
            + audit_record_size
            + audit_transaction_size
        )

        measurements["device_hello"].append(hello_size)
        measurements["gateway_response"].append(response_size)
        measurements["device_finish"].append(device_finish_size)
        measurements["gateway_finish"].append(gateway_finish_size)
        measurements["handshake_total"].append(handshake_total)
        measurements["encrypted_access_request"].append(
            encrypted_request_size
        )
        measurements["authorization_token"].append(token_size)
        measurements["audit_record"].append(audit_record_size)
        measurements["audit_hash_anchor"].append(audit_hash_size)
        measurements["audit_transaction_calldata"].append(
            audit_transaction_size
        )
        measurements["access_exchange_total"].append(
            access_exchange_total
        )
        measurements["protocol_total"].append(
            handshake_total + access_exchange_total
        )

    directions = {
        "device_hello": "Device-to-Gateway",
        "gateway_response": "Gateway-to-Device",
        "device_finish": "Device-to-Gateway",
        "gateway_finish": "Gateway-to-Device",
        "handshake_total": "Bidirectional",
        "encrypted_access_request": "Device-to-Gateway",
        "authorization_token": "Gateway-to-Resource",
        "audit_record": "Gateway-to-Off-chain-store",
        "audit_hash_anchor": "Anchored-hash payload",
        "audit_transaction_calldata": "Gateway-to-Blockchain",
        "access_exchange_total": "Combined",
        "protocol_total": "Combined",
    }

    rows = [
        summarize(metric, values, directions[metric])
        for metric, values in measurements.items()
    ]

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "metric",
                "direction",
                "n",
                "mean_bytes",
                "median_bytes",
                "p95_bytes",
                "min_bytes",
                "max_bytes",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {OUTPUT_FILE}")
    print()
    print(
        f"{'Metric':30} {'Mean (bytes)':>14} "
        f"{'Median':>10} {'P95':>8}"
    )
    print("-" * 68)

    for row in rows:
        print(
            f"{row['metric']:30} "
            f"{row['mean_bytes']:14.2f} "
            f"{row['median_bytes']:10.2f} "
            f"{row['p95_bytes']:8}"
        )


if __name__ == "__main__":
    main()
