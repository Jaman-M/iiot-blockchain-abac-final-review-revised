# Reviewer-targeted protocol revision

This working copy implements the three central reviewer corrections without
changing the submitted ZIP.

## Implemented changes

1. **Exact request binding.** The gateway hashes the exact canonical request
   bytes with SHA-256. The signed authorization claims carry that digest, and
   the resource server recomputes and compares it before execution. The same
   digest is included in the complete off-chain audit record.
2. **Current gateway status.** The resource server obtains the gateway's
   current active flag and epoch through a status callback. It fails closed if
   the gateway is inactive or if the token epoch differs from either the local
   trust configuration or current shared state.
3. **Policy-window validity.** An allow decision supplies the absolute end of
   its applicable policy window. Token expiry is
   `min(issued_at + token_ttl, policy_valid_until)`, and issuance fails when the
   policy window has already ended.

## Verification completed

- Python syntax checks: passed
- Complete simulation: passed
- Python tests: 26 passed
- Hardhat tests: 12 passed

## Regenerated evidence

The protocol revision changes token and audit-record size and adds
resource-side enforcement checks. The affected measurements were therefore
regenerated on the evaluation platform.

- Python security and functional tests: 26 passed
- Hardhat smart-contract tests: 12 passed
- complete local off-chain access-processing latency: mean 3.844 ms,
  median 3.136 ms, and p95 7.345 ms
- mean complete application-layer protocol traffic: 2168.08 bytes
- mean complete-access CPU time: 4.256 ms per operation
- retained traced Python memory per access: 2,409.42 bytes
- off-chain concurrency experiment: five runs per concurrency level,
  with zero recorded failures

The Solidity contract, audit-transaction calldata, and persistent storage
layout did not change. Existing gas, storage, and local-chain scalability
measurements therefore remain the contract baseline.