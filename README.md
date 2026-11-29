# IIoT Blockchain ABAC Prototype — 
# Blockchain-Assisted Authentication and Access Control for IIoT

This repository implements the authentication, authorization, audit, and
revocation protocol evaluated in Sections IV–VI of the accompanying paper.
Cryptographic session establishment and protected application traffic execute
off chain, while the Solidity contract maintains device/resource state,
evaluates ABAC rules, tracks revocation and gateway epochs, and anchors audit
hashes.

## Implemented security mechanisms

- P-256 ECDSA mutual authentication over a canonically encoded transcript
- fresh ephemeral P-256 ECDH for every session
- HKDF-SHA-256 key separation for device confirmation, gateway confirmation,
  device-to-gateway traffic, and gateway-to-device traffic
- AES-256-GCM confirmation and protected application messages with
  direction-specific nonces and associated data
- timestamp, session-identifier, sequence, and replay checks
- enrollment challenge and proof of private-key possession
- ABAC evaluation over device/resource status, domain, role, trust level,
  requested action, pair policy, and blockchain time
- explicit pair-policy semantics: an absent entry uses resource-level ABAC, an
  explicitly disabled entry denies access, and malformed configurations are
  rejected at creation
- short-lived, signed authorization tokens bound to the exact canonical
  protected-request digest
- policy-version, revocation-version, and gateway-epoch invalidation
- resource-side live gateway-status and current-epoch verification
- token expiry bounded by both the configured TTL and the applicable policy
  window
- bounded resource-server replay state with heap-based expiration cleanup
- complete canonical audit records stored off chain and SHA-256 hashes anchored
  on chain
- decision-time policy/revocation versions, gateway epoch, and duplicate request
  protection in blockchain audit events

Energy estimation is intentionally excluded. The prototype makes no measured
energy-consumption claim.

## Security scope

The owner is the trusted enrollment and policy authority. The implementation
does not claim protection after endpoint/private-key compromise, owner
compromise, a malicious validator majority, physical capture, denial of
service, or traffic analysis. The automated tests provide implementation-level
evidence; they are not a formal protocol proof.

## 1. Python setup

From Windows PowerShell:

```powershell
cd "D:\research project-2\iiot-blockchain-abac-revised-v2\python"
py -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
python simulate.py
```

Expected test result: `26 passed`.

## 2. Python measurements

Latency:

```powershell
$env:ROUNDS="500"
$env:WARMUP="20"
python bench_latency.py
Copy-Item .\results_latency_v2.csv .\results_latency_v2_final.csv -Force
```

Serialized communication overhead:

```powershell
$env:ROUNDS="500"
python bench_communication.py
```

CPU time:

```powershell
$env:CPU_SAMPLES="20"
$env:CPU_BATCH="1000"
python bench_cpu.py
```

Complete-flow Python allocation tracking:

```powershell
$env:ROUNDS="1000"
python bench_memory.py
```

Off-chain handshake scalability (repeat five times and preserve every CSV):

```powershell
$env:REQUESTS="200"
$env:CONCURRENCY="1,5,10,25,50"
python bench_scale.py
Copy-Item .\results_scale_v2.csv .\results_scale_v2_final_run1.csv -Force
```

Change `run1` through `run5` for the five repetitions. Aggregate and plot with:

```powershell
python plot_results.py
python plot_latency_separate.py
```

Primary outputs include:

- `results_latency_v2_final.csv`
- `results_communication_v2.csv`
- `results_cpu_v2.csv`
- `results_memory_v2.csv`
- `results_scale_v2_final_run1.csv` through `run5.csv`
- `results_scale_v2_aggregate.csv`
- `latency_handshake_v2_final.png`
- `latency_access_v2_final.png`
- `scale_plot_v2.png`

The latency, communication, CPU, memory, and off-chain concurrency results
included in this repository were regenerated after implementing the
reviewer-targeted protocol corrections. The scalability results aggregate five
runs at each configured concurrency level. All reported measurements remain
local prototype results and must not be interpreted as production-network
performance.

## 3. Smart-contract build and tests

```cmd
cd /d "D:\research project-2\iiot-blockchain-abac-revised-v2\hardhat"
npm ci
npm run build
npm test
```

Expected test result: `15 passing`.

## 4. Local blockchain measurements

Keep the Hardhat node open in Terminal 1:

```cmd
cd /d "D:\research project-2\iiot-blockchain-abac-revised-v2\hardhat"
npm run node
```

In Terminal 2, deploy a fresh contract before any benchmark that registers
fixed identifiers:

```cmd
cd /d "D:\research project-2\iiot-blockchain-abac-revised-v2\hardhat"
npm run deploy
set "CONTRACT_ADDRESS=PASTE_DEPLOYED_ADDRESS"
npm run bench:gas > gas-results-v2.txt 2>&1
```

Storage measurement deploys its own contract:

```cmd
npx hardhat run scripts/bench_storage.ts --network localhost
```

Local automatic-mining submission-to-receipt latency can be measured with:

```cmd
set "SAMPLES=100"
npm run bench:receipt
```

This writes `results_receipt_latency.csv`. It measures a local Hardhat
transaction path and must not be described as multi-validator consensus
finality.

For each of five chain-scalability repetitions, deploy a fresh contract, set
its address, and run:

```cmd
set "N=200"
set "M=1000"
npm run bench:scale > scale-chain-results-v2-final-run1.txt 2>&1
```

Change `run1` through `run5`. From the Python directory, aggregate the five
runs with:

```powershell
python aggregate_chain_results.py
```

## 5. Project map

- `python/auth_ecc.py`: authenticated ephemeral ECDH, separated key schedule,
  confirmations, and protected sessions
- `python/enrollment.py`: enrollment challenge and proof of possession
- `python/access_control.py`: tokens, enforcement, replay control, and audit
  records
- `python/blockchain_adapter.py`: gateway-to-contract integration
- `python/tests/`: 26 positive and negative protocol/security tests
- `python/bench_*.py`: latency, communication, CPU, memory, and scalability
  measurements
- `hardhat/contracts/IIoTAccessControl.sol`: registry, ABAC, revocation,
  gateway epoch, and audit anchor
- `hardhat/test/`: 15 contract authorization, policy-state, version, epoch, and audit tests
- `hardhat/scripts/`: deployment, gas, storage, and chain-scale measurements

## 6. Reproducibility configuration

- Python 3.13.7
- Node.js 22.17.1 and npm 10.9.2
- Hardhat 2.28.0 (resolved by `package-lock.json`)
- Solidity 0.8.24, optimizer enabled for 200 runs, `viaIR` enabled
- local Hardhat automatic mining
- authorization-token lifetime: 30 seconds
- accepted clock skew: 60 seconds
- live local-chain reads: no prototype cache (`Delta_cache = 0` after receipt
  visibility)

## 7. Reporting rules

Report the machine and software configuration, sample/repetition counts, mean,
median, standard deviation, p95, and failures. Keep raw outputs with the source
code. Treat local Hardhat timing as prototype feasibility rather than production
consortium-blockchain performance. `tracemalloc` reports Python-managed
allocations and excludes interpreter and native cryptographic-library memory.
Communication totals report serialized application messages and Ethereum
transaction calldata; they exclude lower-layer Ethernet/IP/TCP and consensus
traffic.
