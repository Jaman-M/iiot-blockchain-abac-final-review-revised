# Final review revision

This revision addresses the five final-review points while preserving the
paper's stated threat model and avoiding production-network performance
claims.

## 1. Property comparison

The paper now applies four consistent criteria to BP-AKAA, BlendCAC, token
access control, SC-PDAC, and the proposed design. A reported partial mechanism
is distinguished from a complete cross-stage binding, and unreported
properties are marked `NR`.

## 2. Pair-policy semantics

The contract now distinguishes three states:

- absent: apply the resource-level ABAC rules;
- enabled: additionally enforce the pair action mask and time window;
- disabled: deny with reason code 9.

Malformed enabled policies with an empty action mask, malformed disabled
policies with nonzero fields, and out-of-range times are rejected at creation.
Three new Solidity tests cover absent, disabled, and malformed states. The
complete Solidity suite now contains 15 passing tests.

## 3. Handshake specification

The paper now specifies the canonical transcript and the complete fields of
M2, M3, and M4. It also states the signature, AEAD confirmation, associated
data, role-separated nonce and HKDF-label checks that provide transcript
binding and reflection resistance.

## 4. Timing domains

The paper explicitly separates local off-chain processing from ledger work.
The 3.844 ms access value excludes transport and all ledger stages. Gas,
storage, and local-Hardhat throughput are reported separately and are not
called submission-to-finality latency. Multi-validator consensus finality
remains outside the evaluation scope.

The optional `bench_receipt_latency.ts` script measures local automatic-mining
submission-to-receipt latency. Its output must not be described as
multi-validator finality.

## 5. Reproducibility

The paper now reports the host, runtime, Hardhat and Solidity versions,
compiler settings, mining mode, token lifetime, clock-skew allowance, cache
behavior, warm-ups, and iteration count. This project archive contains the
contracts, protocol implementation, 26 Python tests, 15 Solidity tests, raw
CSV files, and benchmark scripts.
