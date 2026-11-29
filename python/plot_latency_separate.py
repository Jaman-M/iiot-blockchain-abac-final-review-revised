"""Create two separate publication-ready latency figures."""

from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "results_latency_v2_final.csv"

LABELS = {
    "device_hello": "Device\nhello",
    "gateway_response": "Gateway\nresponse",
    "device_finish": "Device\nfinish",
    "gateway_complete": "Gateway\ncomplete",
    "device_gateway_confirmation": "Gateway\nconfirm",
    "full_handshake": "Full\nhandshake",
    "protected_request_encrypt_decrypt": "Protected\nrequest",
    "authorization_token": "Authorization\ntoken",
    "resource_verification": "Resource\nverification",
    "audit_create_verify": "Audit\ncreate/verify",
    "complete_end_to_end_access": "Complete\naccess",
}

HANDSHAKE_METRICS = [
    "device_hello",
    "gateway_response",
    "device_finish",
    "gateway_complete",
    "device_gateway_confirmation",
    "full_handshake",
]

ACCESS_METRICS = [
    "protected_request_encrypt_decrypt",
    "authorization_token",
    "resource_verification",
    "audit_create_verify",
    "complete_end_to_end_access",
]


def create_plot(data, metrics, title, output_name):
    subset = data.set_index("metric").loc[metrics].reset_index()
    positions = list(range(len(subset)))

    figure, axis = plt.subplots(figsize=(5.2, 3.4))
    axis.bar(
        positions,
        subset["mean_ms"],
        yerr=subset["sd_ms"],
        color="#4C78A8",
        edgecolor="black",
        linewidth=0.5,
        capsize=2.5,
    )
    axis.set_xticks(
        positions,
        [LABELS[metric] for metric in subset["metric"]],
    )
    axis.set_ylabel("Latency (ms)")
    axis.set_title(title, fontsize=10)
    axis.grid(axis="y", linestyle="--", alpha=0.35)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.tight_layout()

    output_path = BASE_DIR / output_name
    figure.savefig(output_path, dpi=600, bbox_inches="tight")
    plt.close(figure)
    print(f"Saved separate image: {output_path}")


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            "Missing results_latency_v2_final.csv"
        )

    data = pd.read_csv(INPUT_FILE)
    create_plot(
        data,
        HANDSHAKE_METRICS,
        "Authentication and Handshake Latency",
        "latency_handshake_v2_final.png",
    )
    create_plot(
        data,
        ACCESS_METRICS,
        "Protected Access and Enforcement Latency",
        "latency_access_v2_final.png",
    )


if __name__ == "__main__":
    main()
