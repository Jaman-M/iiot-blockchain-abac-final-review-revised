"""Aggregate the five final Hardhat scalability benchmark runs."""

from __future__ import annotations

import csv
from glob import glob
from pathlib import Path
import re
import statistics

import matplotlib.pyplot as plt


PYTHON_DIR = Path(__file__).resolve().parent
HARDHAT_DIR = PYTHON_DIR.parent / "hardhat"
RUN_PATTERN = HARDHAT_DIR / "scale-chain-results-v2-final-run*.txt"
CSV_OUTPUT = HARDHAT_DIR / "results_chain_scale_v2_aggregate.csv"
PLOT_OUTPUT = HARDHAT_DIR / "chain_throughput_v2.png"

REGISTRATION_PATTERN = re.compile(
    r"Registration time:\s*([0-9.]+)\s*s,\s*"
    r"throughput:\s*([0-9.]+)\s*dev/s"
)
ACCESS_PATTERN = re.compile(
    r"checkAccess time:\s*([0-9.]+)\s*s,\s*"
    r"throughput:\s*([0-9.]+)\s*checks/s"
)


def summarize(metric, unit, values):
    return {
        "metric": metric,
        "unit": unit,
        "runs": len(values),
        "mean": statistics.mean(values),
        "median": statistics.median(values),
        "sd": statistics.stdev(values),
        "min": min(values),
        "max": max(values),
    }


def main():
    paths = sorted(glob(str(RUN_PATTERN)))
    if len(paths) != 5:
        raise RuntimeError(
            "Expected exactly five final Hardhat run files; "
            f"found {len(paths)}"
        )

    registration_times = []
    registration_throughputs = []
    access_times = []
    access_throughputs = []

    for path in paths:
        text = Path(path).read_text(encoding="utf-8")
        registration = REGISTRATION_PATTERN.search(text)
        access = ACCESS_PATTERN.search(text)

        if registration is None or access is None:
            raise RuntimeError(f"Could not parse {path}")

        registration_times.append(float(registration.group(1)))
        registration_throughputs.append(float(registration.group(2)))
        access_times.append(float(access.group(1)))
        access_throughputs.append(float(access.group(2)))

    rows = [
        summarize("registration_time", "s", registration_times),
        summarize(
            "registration_throughput",
            "devices/s",
            registration_throughputs,
        ),
        summarize("check_access_time", "s", access_times),
        summarize(
            "check_access_throughput",
            "checks/s",
            access_throughputs,
        ),
    ]

    with CSV_OUTPUT.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "metric",
                "unit",
                "runs",
                "mean",
                "median",
                "sd",
                "min",
                "max",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    figure, axis = plt.subplots(figsize=(4.3, 3.2))
    means = [
        statistics.mean(registration_throughputs),
        statistics.mean(access_throughputs),
    ]
    errors = [
        statistics.stdev(registration_throughputs),
        statistics.stdev(access_throughputs),
    ]
    axis.bar(
        [0, 1],
        means,
        yerr=errors,
        color=["#4C78A8", "#72A0C1"],
        edgecolor="black",
        linewidth=0.6,
        capsize=4,
    )
    axis.set_xticks(
        [0, 1],
        ["Device\nregistration", "Access\ncheck"],
    )
    axis.set_ylabel("Throughput (operations/s)")
    axis.grid(axis="y", linestyle="--", alpha=0.35)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.tight_layout()
    figure.savefig(PLOT_OUTPUT, dpi=600, bbox_inches="tight")
    plt.close(figure)

    print(f"Read {len(paths)} final Hardhat runs")
    print(f"Saved: {CSV_OUTPUT}")
    print(f"Saved: {PLOT_OUTPUT}")
    print()
    for row in rows:
        print(
            f"{row['metric']}: mean={row['mean']:.3f}, "
            f"median={row['median']:.3f}, sd={row['sd']:.3f} "
            f"{row['unit']}"
        )


if __name__ == "__main__":
    main()
