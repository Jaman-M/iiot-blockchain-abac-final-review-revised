import { ethers } from "hardhat";

async function main() {
  const C = await ethers.getContractFactory("IIoTAccessControl");
  const c = await C.deploy();
  await c.waitForDeployment();
  console.log("IIoTAccessControl deployed to:", await c.getAddress());
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
