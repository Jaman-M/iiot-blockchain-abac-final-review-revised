import { ethers } from "hardhat";

function identifier(value: string) {
  return ethers.keccak256(ethers.toUtf8Bytes(value));
}

async function main() {
  const contractAddress = process.env.CONTRACT_ADDRESS;

  if (!contractAddress) {
    throw new Error("CONTRACT_ADDRESS env var not set");
  }

  const contract = await ethers.getContractAt(
    "IIoTAccessControl",
    contractAddress
  );

  const pid = identifier("BENCH_PID_1");
  const rid = identifier("BENCH_RID_1");
  const domain = identifier("FactoryA");
  const role = identifier("Sensor");
  const publicKey = "0x04" + "11".repeat(64);

  console.log("Contract:", contractAddress);

  let transaction = await contract.registerDevice(
    pid,
    publicKey,
    domain,
    role,
    5
  );
  let receipt = await transaction.wait();
  console.log(
    "registerDevice gasUsed:",
    receipt?.gasUsed?.toString()
  );

  transaction = await contract.registerResource(
    rid,
    domain,
    role,
    3,
    3
  );
  receipt = await transaction.wait();
  console.log(
    "registerResource gasUsed:",
    receipt?.gasUsed?.toString()
  );

  const estimatedAccessGas = await contract.checkAccess.estimateGas(
    pid,
    rid,
    0
  );
  console.log(
    "checkAccess estimated gas:",
    estimatedAccessGas.toString(),
    "(view call normally costs 0)"
  );

  // Bind the audit anchor to the versions used for this decision.
  const evaluatedPolicyVersion = await contract.policyVersion();
  const deviceState = await contract.getDeviceSecurityState(pid);
  const evaluatedRevocationVersion = deviceState[1];

  transaction = await contract.logAudit(
    pid,
    rid,
    0,
    true,
    0,
    "0x" + "22".repeat(16),
    "0x" + "33".repeat(16),
    identifier("some-log-hash"),
    evaluatedPolicyVersion,
    evaluatedRevocationVersion
  );
  receipt = await transaction.wait();
  console.log(
    "logAudit gasUsed:",
    receipt?.gasUsed?.toString()
  );

  transaction = await contract.setDeviceStatus(pid, false);
  receipt = await transaction.wait();
  console.log(
    "setDeviceStatus(false) gasUsed:",
    receipt?.gasUsed?.toString()
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
