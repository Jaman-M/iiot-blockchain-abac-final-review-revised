"""Create publication-ready plots from the final benchmark CSV files."""

from __future__ import annotations

from glob import glob
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent


def plot_latency() -> None:
    final_path = BASE_DIR / "results_latency_v2_final.csv"
    fallback_path = BASE_DIR / "results_latency_v2.csv"
    input_path = final_path if final_path.exists() else fallback_path

    if not input_path.exists():
        print("Missing latency results; run bench_latency.py first")
        return

    data = pd.read_csv(input_path)
    label_map = {
        "device_hello": "Device hello",
        "gateway_response": "Gateway response",
        "device_finish": "Device finish",
        "gateway_complete": "Gateway complete",
        "device_gateway_confirmation": "Gateway confirmation",
        "full_handshake": "Full handshake",
        "protected_request_encrypt_decrypt": "Protected request",
        "authorization_token": "Authorization token",
        "resource_verification": "Resource verification",
        "audit_create_verify": "Audit create/verify",
        "complete_end_to_end_access": "Complete access",
    }
    labels = [label_map.get(value, value) for value in data["metric"]]

    figure, axis = plt.subplots(figsize=(5.2, 4.8))
    positions = range(len(data))
    axis.barh(
        positions,
        data["mean_ms"],
        xerr=data["sd_ms"],
        color="#4C78A8",
        edgecolor="black",
        linewidth=0.5,
        capsize=2.5,
    )
    axis.set_yticks(list(positions), labels)
    axis.invert_yaxis()
    axis.set_xlabel("Latency (ms), mean $\\pm$ SD")
    axis.grid(axis="x", linestyle="--", alpha=0.35)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.tight_layout()

    output_path = BASE_DIR / "latency_plot_v2.png"
    figure.savefig(output_path, dpi=600, bbox_inches="tight")
    plt.close(figure)
    print(f"Saved: {output_path}")


def aggregate_scale_runs() -> pd.DataFrame | None:
    paths = sorted(
        glob(str(BASE_DIR / "results_scale_v2_final_run*.csv"))
    )

    if len(paths) < 2:
        print(
            "Need at least two results_scale_v2_final_run*.csv files "
            "for an aggregated scalability plot"
        )
        return None

    frames = []
    for run_number, path in enumerate(paths, start=1):
        frame = pd.read_csv(path)
        frame["run"] = run_number
        frames.append(frame)

    combined = pd.concat(frames, ignore_index=True)
    aggregate = (
        combined.groupby("concurrency", as_index=False)
        .agg(
            runs=("run", "count"),
            requests=("requests", "first"),
            mean_throughput_rps=("throughput_rps", "mean"),
            sd_throughput_rps=("throughput_rps", "std"),
            mean_latency_ms=("mean_ms", "mean"),
            sd_latency_ms=("mean_ms", "std"),
            mean_p95_ms=("p95_ms", "mean"),
            sd_p95_ms=("p95_ms", "std"),
            total_failures=("failures", "sum"),
        )
        .sort_values("concurrency")
    )

    output_path = BASE_DIR / "results_scale_v2_aggregate.csv"
    aggregate.to_csv(output_path, index=False)
    print(f"Saved: {output_path}")
    return aggregate


def plot_scale() -> None:
    aggregate = aggregate_scale_runs()
    if aggregate is None:
        return

    figure, axis = plt.subplots(figsize=(5.2, 3.3))
    axis.errorbar(
        aggregate["concurrency"],
        aggregate["mean_throughput_rps"],
        yerr=aggregate["sd_throughput_rps"],
        marker="o",
        markersize=5,
        linewidth=1.5,
        capsize=3,
        color="#1F4E79",
        ecolor="#555555",
    )
    axis.set_xlabel("Concurrent workers")
    axis.set_ylabel("Handshake throughput (requests/s)")
    axis.set_xticks(aggregate["concurrency"])
    axis.grid(linestyle="--", alpha=0.35)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.tight_layout()

    output_path = BASE_DIR / "scale_plot_v2.png"
    figure.savefig(output_path, dpi=600, bbox_inches="tight")
    plt.close(figure)
    print(f"Saved: {output_path}")


if __name__ == "__main__":
    plot_latency()
    plot_scale()
