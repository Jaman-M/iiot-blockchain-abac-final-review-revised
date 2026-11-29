"""Repeated final-protocol latency benchmark; all reported times are milliseconds."""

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
)
from auth_ecc import DeviceClient, GatewayServer, gen_keypair


ROUNDS = int(os.getenv("ROUNDS", "500"))
WARMUP = int(os.getenv("WARMUP", "20"))
OUTPUT_FILE = Path(__file__).with_name("results_latency_v2.csv")


def percentile(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def summarize(metric: str, values: list[float]) -> list:
    return [
        metric,
        len(values),
        statistics.mean(values),
        statistics.median(values),
        statistics.stdev(values),
        percentile(values, 0.95),
        min(values),
        max(values),
    ]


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

    metric_names = [
        "device_hello",
        "gateway_response",
        "device_finish",
        "gateway_complete",
        "device_gateway_confirmation",
        "full_handshake",
        "protected_request_encrypt_decrypt",
        "authorization_token",
        "resource_verification",
        "audit_create_verify",
        "complete_end_to_end_access",
    ]
    samples = {name: [] for name in metric_names}

    for iteration in range(ROUNDS + WARMUP):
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

        start = time.perf_counter_ns()
        hello = device.begin()
        after_hello = time.perf_counter_ns()

        response = gateway.respond(hello)
        after_response = time.perf_counter_ns()

        device_finish = device.finish(response)
        after_device_finish = time.perf_counter_ns()

        gateway_finish, gateway_session = gateway.complete(
            hello.session_id,
            device_finish,
        )
        after_gateway_complete = time.perf_counter_ns()

        device_session = device.confirm_gateway(gateway_finish)
        after_confirmation = time.perf_counter_ns()

        request_plaintext = canonical_json(
            {
                "pid": pid.hex(),
                "rid": rid.hex(),
                "action": 0,
                "session_id": device_session.session_id.hex(),
            }
        )
        ciphertext = device_session.encrypt(request_plaintext)
        recovered = gateway_session.decrypt(ciphertext)
        if recovered != request_plaintext:
            raise RuntimeError("protected request verification failed")
        after_protected_request = time.perf_counter_ns()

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
        after_authorization = time.perf_counter_ns()

        resource.enforce(token, 0, request_plaintext)
        after_resource = time.perf_counter_ns()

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
        end = time.perf_counter_ns()

        if iteration >= WARMUP:
            spans = [
                (start, after_hello),
                (after_hello, after_response),
                (after_response, after_device_finish),
                (after_device_finish, after_gateway_complete),
                (after_gateway_complete, after_confirmation),
                (start, after_confirmation),
                (after_confirmation, after_protected_request),
                (after_protected_request, after_authorization),
                (after_authorization, after_resource),
                (after_resource, end),
                (start, end),
            ]

            for metric, (span_start, span_end) in zip(
                metric_names,
                spans,
            ):
                samples[metric].append(
                    (span_end - span_start) / 1_000_000
                )

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(
            [
                "metric",
                "n",
                "mean_ms",
                "median_ms",
                "sd_ms",
                "p95_ms",
                "min_ms",
                "max_ms",
            ]
        )
        writer.writerows(
            summarize(metric, values)
            for metric, values in samples.items()
        )

    print(f"Wrote {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
