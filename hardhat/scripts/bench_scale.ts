import { ethers } from "hardhat";

function k(str: string) {
  return ethers.keccak256(ethers.toUtf8Bytes(str));
}

async function main() {
  const addr = process.env.CONTRACT_ADDRESS;
  if (!addr) throw new Error("CONTRACT_ADDRESS env var not set");

  const N = Number(process.env.N ?? "200");
  const M = Number(process.env.M ?? "500");

  const c = await ethers.getContractAt("IIoTAccessControl", addr);
  const DOMAIN = k("FactoryA");
  const ROLE = k("Sensor");

  const RID = k("BENCH_RESOURCE");
  let tx = await c.registerResource(RID, DOMAIN, ROLE, 1, 3);
  await tx.wait();

  console.log(`Benchmark: N=${N} device registrations, M=${M} checkAccess calls`);

  const t0 = Date.now();
  for (let i = 0; i < N; i++) {
    const pid = k(`PID_${i}`);
    tx = await c.registerDevice(pid, "0x04" + "11".repeat(64), DOMAIN, ROLE, 5);
    await tx.wait();
  }
  const t1 = Date.now();
  const regSec = (t1 - t0) / 1000;
  console.log(`Registration time: ${regSec.toFixed(3)} s, throughput: ${(N / regSec).toFixed(2)} dev/s`);

  const t2 = Date.now();
  for (let j = 0; j < M; j++) {
    const pid = k(`PID_${j % N}`);
    await c.checkAccess(pid, RID, 0);
  }
  const t3 = Date.now();
  const chkSec = (t3 - t2) / 1000;
  console.log(`checkAccess time: ${chkSec.toFixed(3)} s, throughput: ${(M / chkSec).toFixed(2)} checks/s`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
