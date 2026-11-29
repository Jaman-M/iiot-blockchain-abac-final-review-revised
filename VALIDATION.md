# Reviewer-revision V2 validation record

## Functional and security validation

- Python syntax checks: passed
- Complete protocol simulation: passed
- Python positive/negative security tests: **26 passed**
- Exact protected-request substitution test: passed
- Current gateway-withdrawal enforcement test: passed
- Policy-window-bounded expiry tests: passed
- Solidity 0.8.24 compilation: passed
- Hardhat authorization, policy-state, revocation, epoch, and audit tests: **15 passed**
- Gateway Web3 adapter updated for the ten-field decision-bound audit call

## Reviewer-revised measurement record

- latency benchmark: 500 measured rounds after 20 warm-up rounds
- complete local off-chain access-processing latency: mean 3.844 ms,
  median 3.136 ms, and p95 7.345 ms
- communication benchmark: 500 complete serialized protocol exchanges
- mean handshake traffic: 505.07 bytes
- mean encrypted access request: 245.00 bytes
- mean complete application-layer protocol traffic: 2168.08 bytes
- CPU benchmark: 20 samples of 1,000 operations per metric
- mean complete-access CPU time: 4.256 ms per operation
- memory benchmark: 1,000 complete access flows
- peak traced Python memory: 2,412,188 bytes
- retained traced memory per access: 2,409.42 bytes
- off-chain concurrency experiment: five runs at 1, 5, 10, 25, and
  50 workers, with 200 requests per level and zero recorded failures
- local-chain scalability: five submitted baseline runs with
  200 registrations and 1,000 access checks
- gas and persistent-storage measurements: retained from the submitted
  contract baseline because the Solidity contract and audit calldata
  interface were unchanged
- energy estimation and energy-result claims: excluded by design

The reviewer-targeted revision changes the signed token, off-chain audit
record, and resource-enforcement path. Therefore, the latency, communication,
CPU, memory, and off-chain concurrency measurements were regenerated. The
unchanged smart contract retains its submitted gas, storage, and local-chain
measurement record.

## Interpretation constraints

- Local measurements include operating-system scheduling and runtime variation.
- Hardhat is a development blockchain, not a production consortium deployment.
- CPU measurements use thread CPU time rather than network wall-clock delay.
- `tracemalloc` excludes interpreter and native cryptographic-library memory.
- Communication totals exclude lower-layer network headers and consensus
  propagation, but include the `logAudit` Ethereum transaction calldata.
- Automated tests constitute implementation evidence, not a formal proof.
