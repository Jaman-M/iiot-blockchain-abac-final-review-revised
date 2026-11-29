"""Measure retained and peak Python allocations for complete V2 access flows."""

from __future__ import annotations

import csv
import os
from pathlib import Path
import time
import tracemalloc

from access_control import (
    AuditStore,
    GatewayAuthorizer,
    ResourceServer,
    canonical_json,
)
from auth_ecc import (
    DeviceClient,
    GatewayServer,
    gen_keypair,
    run_handshake,
)


ROUNDS = int(os.getenv("ROUNDS", "1000"))
OUTPUT_FILE = Path(__file__).with_name("results_memory_v2.csv")


def main() -> None:
    pid = b"device".ljust(32, b"\0")
    rid = b"machine".ljust(32, b"\0")
    gateway_id = b"gateway"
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
    audit = AuditStore()

    tracemalloc.start()
    start = time.perf_counter()

    for _ in range(ROUNDS):
        device = DeviceClient(
            pid,
            device_signing_key,
            gateway_id,
            gateway_public_key,
            trusted_gateway_epoch=gateway_epoch,
        )
        gateway = GatewayServer(
            gateway_id,
            gateway_signing_key,
            lookup,
            gateway_epoch=gateway_epoch,
        )

        device_session, gateway_session = run_handshake(device, gateway)
        request = canonical_json(
            {
                "pid": pid.hex(),
                "rid": rid.hex(),
                "action": 0,
                "session_id": device_session.session_id.hex(),
            }
        )
        ciphertext = device_session.encrypt(request)
        if gateway_session.decrypt(ciphertext) != request:
            raise RuntimeError("protected request verification failed")

        token, request_id, reason, evaluated_policy_version = (
            authorizer.authorize(
                gateway_session,
                rid,
                0,
                request,
            )
        )
        if token is None:
            raise RuntimeError("expected authorization permit")
        resource.enforce(token, 0, request)

        record, digest = audit.create(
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
        if not audit.verify(record, digest):
            raise RuntimeError("audit verification failed")

    elapsed = time.perf_counter() - start
    current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(
            [
                "rounds",
                "elapsed_s",
                "python_current_bytes",
                "python_peak_bytes",
                "bytes_retained_per_access",
                "scope",
            ]
        )
        writer.writerow(
            [
                ROUNDS,
                elapsed,
                current_bytes,
                peak_bytes,
                current_bytes / ROUNDS,
                (
                    "Complete protocol with retained replay and audit state; "
                    "Python allocations measured by tracemalloc; excludes "
                    "interpreter and native cryptographic-library memory"
                ),
            ]
        )

    print(f"Wrote {OUTPUT_FILE}")
    print(f"Rounds: {ROUNDS}")
    print(f"Elapsed: {elapsed:.3f} s")
    print(f"Current traced memory: {current_bytes} bytes")
    print(f"Peak traced memory: {peak_bytes} bytes")
    print(
        "Retained traced memory per access: "
        f"{current_bytes / ROUNDS:.2f} bytes"
    )


if __name__ == "__main__":
    main()
