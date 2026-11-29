"""Batched CPU-time benchmark for the complete final V2 protocol."""

from __future__ import annotations

import csv
import os
from pathlib import Path
import statistics
import time

from access_control import (
    AuditStore,
    GatewayAuthorizer,
    ResourceServer,
    canonical_json,
    protected_request_digest,
)
from auth_ecc import (
    D2G_DIRECTION,
    G2D_DIRECTION,
    DeviceClient,
    EstablishedSession,
    GatewayServer,
    gen_keypair,
    run_handshake,
)


SAMPLES = int(os.getenv("CPU_SAMPLES", "20"))
BATCH_SIZE = int(os.getenv("CPU_BATCH", "1000"))
OUTPUT_FILE = Path(__file__).with_name("results_cpu_v2.csv")

CPU_CLOCK = getattr(time, "thread_time_ns", time.process_time_ns)
CPU_CLOCK_NAME = (
    "thread_time_ns"
    if hasattr(time, "thread_time_ns")
    else "process_time_ns"
)


def percentile(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def summarize(metric: str, values: list[float]) -> dict:
    return {
        "metric": metric,
        "samples": len(values),
        "batch_size": BATCH_SIZE,
        "mean_cpu_ms_per_operation": statistics.mean(values),
        "median_cpu_ms_per_operation": statistics.median(values),
        "sd_cpu_ms_per_operation": statistics.stdev(values),
        "p95_cpu_ms_per_operation": percentile(values, 0.95),
        "min_cpu_ms_per_operation": min(values),
        "max_cpu_ms_per_operation": max(values),
        "clock": CPU_CLOCK_NAME,
    }


def measure_batch(operation) -> float:
    start = CPU_CLOCK()
    for _ in range(BATCH_SIZE):
        operation()
    end = CPU_CLOCK()
    return ((end - start) / 1_000_000) / BATCH_SIZE


def main() -> None:
    pid = b"p" * 32
    rid = b"r" * 32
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
        record = registry[device_pid]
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

    dummy_session_id = os.urandom(16)
    dummy_gateway_session = EstablishedSession(
        session_id=dummy_session_id,
        send_key=os.urandom(32),
        receive_key=os.urandom(32),
        transcript=b"cpu-benchmark",
        pid=pid,
        gateway_id=gateway_id,
        revocation_version=1,
        gateway_epoch=gateway_epoch,
        send_direction=G2D_DIRECTION,
        receive_direction=D2G_DIRECTION,
    )

    device_to_gateway_key = os.urandom(32)
    gateway_to_device_key = os.urandom(32)
    encryption_session_id = os.urandom(16)

    encryption_sender = EstablishedSession(
        session_id=encryption_session_id,
        send_key=device_to_gateway_key,
        receive_key=gateway_to_device_key,
        transcript=b"encryption-benchmark",
        pid=pid,
        gateway_id=gateway_id,
        revocation_version=1,
        gateway_epoch=gateway_epoch,
        send_direction=D2G_DIRECTION,
        receive_direction=G2D_DIRECTION,
    )
    encryption_receiver = EstablishedSession(
        session_id=encryption_session_id,
        send_key=gateway_to_device_key,
        receive_key=device_to_gateway_key,
        transcript=b"encryption-benchmark",
        pid=pid,
        gateway_id=gateway_id,
        revocation_version=1,
        gateway_epoch=gateway_epoch,
        send_direction=G2D_DIRECTION,
        receive_direction=D2G_DIRECTION,
    )

    request_plaintext = canonical_json(
        {
            "pid": pid.hex(),
            "rid": rid.hex(),
            "action": 0,
            "session_id": encryption_session_id.hex(),
            "timestamp": 0,
        }
    )

    request_counter = 0

    def full_handshake_operation():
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
        run_handshake(device, gateway)

    def protected_request_operation():
        ciphertext = encryption_sender.encrypt(request_plaintext)
        recovered = encryption_receiver.decrypt(ciphertext)
        if recovered != request_plaintext:
            raise RuntimeError("AES-GCM request verification failed")

    def authorization_and_resource_operation():
        token, _, _, _ = authorizer.authorize(
            dummy_gateway_session,
            rid,
            0,
            request_plaintext,
        )
        if token is None:
            raise RuntimeError("expected authorization permit")
        resource.enforce(token, 0, request_plaintext)

    def audit_operation():
        nonlocal request_counter
        request_counter += 1
        request_id = request_counter.to_bytes(16, "big")

        record, digest = audit.create(
            gateway_id=gateway_id,
            gateway_epoch=gateway_epoch,
            pid=pid,
            rid=rid,
            action=0,
            request_digest=protected_request_digest(request_plaintext),
            allowed=True,
            reason=0,
            session_id=dummy_session_id,
            request_id=request_id,
            policy_version=policy_version[0],
            revocation_version=1,
        )
        if not audit.verify(record, digest):
            raise RuntimeError("audit verification failed")

    def end_to_end_operation():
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
        plaintext = canonical_json(
            {
                "pid": pid.hex(),
                "rid": rid.hex(),
                "action": 0,
                "session_id": device_session.session_id.hex(),
                "timestamp": 0,
            }
        )
        ciphertext = device_session.encrypt(plaintext)
        if gateway_session.decrypt(ciphertext) != plaintext:
            raise RuntimeError("encrypted request mismatch")

        token, request_id, reason, evaluated_policy_version = (
            authorizer.authorize(
                gateway_session,
                rid,
                0,
                plaintext,
            )
        )
        if token is None:
            raise RuntimeError("expected authorization permit")
        resource.enforce(token, 0, plaintext)

        record, digest = audit.create(
            gateway_id=gateway_id,
            gateway_epoch=gateway_epoch,
            pid=pid,
            rid=rid,
            action=0,
            request_digest=token.claims.request_digest,
            allowed=True,
            reason=reason,
            session_id=device_session.session_id,
            request_id=request_id,
            policy_version=evaluated_policy_version,
            revocation_version=gateway_session.revocation_version,
        )
        if not audit.verify(record, digest):
            raise RuntimeError("audit verification failed")

    operations = {
        "full_handshake": full_handshake_operation,
        "protected_request_encrypt_decrypt": protected_request_operation,
        "authorization_and_resource": authorization_and_resource_operation,
        "audit_create_verify": audit_operation,
        "complete_end_to_end_access": end_to_end_operation,
    }

    # Untimed warm-up reduces first-use effects from the crypto backend.
    for operation in operations.values():
        for _ in range(5):
            operation()

    samples = {metric: [] for metric in operations}

    print(
        f"CPU benchmark: {SAMPLES} samples, "
        f"{BATCH_SIZE} operations per sample"
    )
    print(f"CPU clock: {CPU_CLOCK_NAME}")

    for metric, operation in operations.items():
        print(f"Measuring {metric}...")
        for _ in range(SAMPLES):
            samples[metric].append(measure_batch(operation))

    rows = [
        summarize(metric, values)
        for metric, values in samples.items()
    ]

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as output:
        fieldnames = [
            "metric",
            "samples",
            "batch_size",
            "mean_cpu_ms_per_operation",
            "median_cpu_ms_per_operation",
            "sd_cpu_ms_per_operation",
            "p95_cpu_ms_per_operation",
            "min_cpu_ms_per_operation",
            "max_cpu_ms_per_operation",
            "clock",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print()
    print(f"Wrote {OUTPUT_FILE}")
    print()
    print(
        f"{'Metric':36} {'Mean CPU (ms/op)':>18} "
        f"{'Median':>12} {'P95':>12}"
    )
    print("-" * 82)

    for row in rows:
        print(
            f"{row['metric']:36} "
            f"{row['mean_cpu_ms_per_operation']:18.6f} "
            f"{row['median_cpu_ms_per_operation']:12.6f} "
            f"{row['p95_cpu_ms_per_operation']:12.6f}"
        )


if __name__ == "__main__":
    main()
