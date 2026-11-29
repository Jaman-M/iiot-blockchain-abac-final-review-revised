import { writeFileSync } from "fs";
import { performance } from "perf_hooks";
import { ethers } from "hardhat";

const SAMPLES = Number(process.env.SAMPLES ?? "100");
const PUBLIC_KEY = "0x04" + "11".repeat(64);
const identifier = (value: string) =>
  ethers.keccak256(ethers.toUtf8Bytes(value));

async function timed(send: () => Promise<any>): Promise<number> {
  const start = performance.now();
  const transaction = await send();
  await transaction.wait();
  return performance.now() - start;
}

function percentile(values: number[], p: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[index];
}

function summarize(metric: string, values: number[]): string {
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  const median = percentile(values, 50);
  const p95 = percentile(values, 95);
  const variance =
    values.reduce((sum, value) => sum + (value - mean) ** 2, 0) /
    Math.max(1, values.length - 1);
  return [
    metric,
    values.length,
    mean.toFixed(6),
    median.toFixed(6),
    Math.sqrt(variance).toFixed(6),
    p95.toFixed(6),
    Math.min(...values).toFixed(6),
    Math.max(...values).toFixed(6),
  ].join(",");
}

async function main() {
  const [, gateway] = await ethers.getSigners();
  const contract = await (
    await ethers.getContractFactory("IIoTAccessControl")
  ).deploy();
  await contract.waitForDeployment();

  const domain = identifier("FactoryA");
  const role = identifier("Sensor");
  const pid = identifier("benchmark-device");
  const rid = identifier("benchmark-resource");

  await (await contract.setGateway(gateway.address, true)).wait();
  await (await contract.registerDevice(pid, PUBLIC_KEY, domain, role, 5)).wait();
  await (await contract.registerResource(rid, domain, role, 3, 3)).wait();

  // Warm up the local EVM and JavaScript call path without retaining samples.
  for (let i = 0; i < 10; i++) {
    await (
      await contract.setPairPolicy(pid, rid, true, 3, 0, 86399)
    ).wait();
  }

  const registration: number[] = [];
  const pairPolicy: number[] = [];
  const revocation: number[] = [];
  const auditAnchor: number[] = [];

  for (let i = 0; i < SAMPLES; i++) {
    const samplePid = identifier(`receipt-device-${i}`);
    registration.push(
      await timed(() =>
        contract.registerDevice(samplePid, PUBLIC_KEY, domain, role, 5)
      )
    );

    pairPolicy.push(
      await timed(() =>
        contract.setPairPolicy(pid, rid, true, i % 2 === 0 ? 1 : 3, 0, 86399)
      )
    );

    revocation.push(
      await timed(() => contract.setDeviceStatus(pid, i % 2 !== 0))
    );

    const policyVersion = await contract.policyVersion();
    const device = await contract.devices(pid);
    const requestId = ethers.dataSlice(identifier(`receipt-request-${i}`), 0, 16);
    const sessionId = ethers.dataSlice(identifier(`receipt-session-${i}`), 0, 16);
    auditAnchor.push(
      await timed(() =>
        contract.connect(gateway).logAudit(
          pid,
          rid,
          0,
          true,
          0,
          sessionId,
          requestId,
          identifier(`receipt-audit-${i}`),
          policyVersion,
          device.revocationVersion
        )
      )
    );
  }

  const lines = [
    "metric,n,mean_ms,median_ms,sd_ms,p95_ms,min_ms,max_ms",
    summarize("register_device_submission_to_receipt", registration),
    summarize("set_pair_policy_submission_to_receipt", pairPolicy),
    summarize("device_status_submission_to_receipt", revocation),
    summarize("audit_anchor_submission_to_receipt", auditAnchor),
  ];
  writeFileSync("results_receipt_latency.csv", lines.join("\n") + "\n");
  console.log(lines.join("\n"));
  console.log(
    "Local Hardhat automatic-mining submission-to-receipt latency; " +
      "not multi-validator consensus finality."
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
