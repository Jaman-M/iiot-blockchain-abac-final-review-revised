import { expect } from "chai";
import { ethers } from "hardhat";
import { anyValue } from "@nomicfoundation/hardhat-chai-matchers/withArgs";

const identifier = (value: string) =>
  ethers.keccak256(ethers.toUtf8Bytes(value));

const PUBLIC_KEY = "0x04" + "11".repeat(64);
const SESSION_ID = "0x" + "22".repeat(16);
const REQUEST_ID = "0x" + "33".repeat(16);

async function fixture() {
  const [owner, gateway, outsider] = await ethers.getSigners();
  const contract = await (
    await ethers.getContractFactory("IIoTAccessControl")
  ).deploy();

  const pid = identifier("device");
  const rid = identifier("machine");
  const domain = identifier("FactoryA");
  const role = identifier("Sensor");

  await contract.setGateway(gateway.address, true);
  await contract.registerDevice(pid, PUBLIC_KEY, domain, role, 5);
  await contract.registerResource(rid, domain, role, 3, 3);

  return {
    contract,
    owner,
    gateway,
    outsider,
    pid,
    rid,
    domain,
    role,
  };
}

describe("IIoTAccessControl", () => {
  it("allows matching ABAC attributes", async () => {
    const { contract, pid, rid } = await fixture();
    const [allowed, reason] = await contract.checkAccess(pid, rid, 0);

    expect(allowed).to.equal(true);
    expect(reason).to.equal(0);
  });

  it("uses base ABAC when the pair policy is absent", async () => {
    const { contract, pid, rid } = await fixture();
    const policy = await contract.pairPolicies(pid, rid);

    expect(policy.exists).to.equal(false);
    expect(await contract.checkAccess(pid, rid, 0)).to.deep.equal([true, 0n]);
  });

  it("denies access when the pair policy is explicitly disabled", async () => {
    const { contract, pid, rid } = await fixture();

    await contract.setPairPolicy(pid, rid, false, 0, 0, 0);
    expect(await contract.checkAccess(pid, rid, 0)).to.deep.equal([false, 9n]);
  });

  it("rejects malformed pair-policy configurations", async () => {
    const { contract, pid, rid } = await fixture();

    await expect(
      contract.setPairPolicy(pid, rid, true, 0, 0, 86399)
    ).to.be.revertedWith("BAD_POLICY_ACTIONS");
    await expect(
      contract.setPairPolicy(pid, rid, false, 1, 0, 86399)
    ).to.be.revertedWith("BAD_DISABLED_POLICY");
    await expect(
      contract.setPairPolicy(pid, rid, true, 1, 86400, 86399)
    ).to.be.revertedWith("BAD_TIME");
  });

  it("enforces role and device revocation", async () => {
    const { contract, pid, rid } = await fixture();

    await contract.updateDevice(
      pid,
      "0x",
      ethers.ZeroHash,
      identifier("Actuator"),
      5
    );
    expect((await contract.checkAccess(pid, rid, 0))[1]).to.equal(6);

    await contract.setDeviceStatus(pid, false);
    expect((await contract.checkAccess(pid, rid, 0))[1]).to.equal(2);
  });

  it("uses blockchain time instead of caller-supplied policy time", async () => {
    const { contract, pid, rid } = await fixture();

    // checkAccess deliberately exposes no caller-controlled timestamp.
    expect(contract.interface.getFunction("checkAccess")?.inputs.length).to.equal(3);

    await contract.setPairPolicy(pid, rid, true, 1, 0, 86399);
    expect((await contract.checkAccess(pid, rid, 0))[0]).to.equal(true);
  });

  it("restricts administration and audit anchoring", async () => {
    const { contract, outsider, pid, rid } = await fixture();
    const policyVersion = await contract.policyVersion();

    await expect(
      contract.connect(outsider).setDeviceStatus(pid, false)
    ).to.be.revertedWith("ONLY_OWNER");

    await expect(
      contract.connect(outsider).logAudit(
        pid,
        rid,
        0,
        true,
        0,
        SESSION_ID,
        REQUEST_ID,
        identifier("log"),
        policyVersion,
        1
      )
    ).to.be.revertedWith("ONLY_GATEWAY");
  });

  it("increments the gateway epoch only after reactivation", async () => {
    const { contract, owner, gateway } = await fixture();

    expect(await contract.gatewayEpoch(owner.address)).to.equal(1);
    expect(await contract.gatewayEpoch(gateway.address)).to.equal(1);

    // Repeating an already-active assignment does not create a new epoch.
    await contract.setGateway(gateway.address, true);
    expect(await contract.gatewayEpoch(gateway.address)).to.equal(1);

    await contract.setGateway(gateway.address, false);
    await contract.setGateway(gateway.address, true);
    expect(await contract.gatewayEpoch(gateway.address)).to.equal(2);
  });

  it("emits an audit record bound to decision-time versions", async () => {
    const { contract, gateway, pid, rid } = await fixture();
    const decisionPolicyVersion = await contract.policyVersion();
    const logHash = identifier("permit-log");

    // Change the current policy after the decision was made. The event must
    // still preserve the supplied decision-time version.
    await contract.setResourceStatus(rid, false);

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        rid,
        0,
        true,
        0,
        SESSION_ID,
        REQUEST_ID,
        logHash,
        decisionPolicyVersion,
        1
      )
    )
      .to.emit(contract, "AuditLogged")
      .withArgs(
        gateway.address,
        pid,
        rid,
        0,
        true,
        0,
        SESSION_ID,
        REQUEST_ID,
        logHash,
        decisionPolicyVersion,
        1,
        1,
        anyValue
      );
  });

  it("anchors a denial involving an unknown resource", async () => {
    const { contract, gateway, pid } = await fixture();
    const unknownRid = identifier("unknown-resource");
    const policyVersion = await contract.policyVersion();

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        unknownRid,
        0,
        false,
        3,
        SESSION_ID,
        REQUEST_ID,
        identifier("deny-log"),
        policyVersion,
        1
      )
    ).to.emit(contract, "AuditLogged");
  });

  it("anchors an unknown-device denial with revocation version zero", async () => {
    const { contract, gateway, rid } = await fixture();
    const unknownPid = identifier("unknown-device");
    const policyVersion = await contract.policyVersion();

    await expect(
      contract.connect(gateway).logAudit(
        unknownPid,
        rid,
        0,
        false,
        1,
        SESSION_ID,
        REQUEST_ID,
        identifier("unknown-device-log"),
        policyVersion,
        0
      )
    ).to.emit(contract, "AuditLogged");
  });

  it("rejects inconsistent audit metadata", async () => {
    const { contract, gateway, pid, rid } = await fixture();
    const policyVersion = await contract.policyVersion();

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        rid,
        0,
        true,
        8,
        SESSION_ID,
        REQUEST_ID,
        identifier("bad-permit"),
        policyVersion,
        1
      )
    ).to.be.revertedWith("BAD_PERMIT_REASON");

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        rid,
        0,
        false,
        0,
        SESSION_ID,
        REQUEST_ID,
        identifier("bad-denial"),
        policyVersion,
        1
      )
    ).to.be.revertedWith("BAD_DENY_REASON");
  });

  it("rejects future decision versions", async () => {
    const { contract, gateway, pid, rid } = await fixture();
    const futurePolicyVersion = (await contract.policyVersion()) + 1n;

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        rid,
        0,
        true,
        0,
        SESSION_ID,
        REQUEST_ID,
        identifier("future-version"),
        futurePolicyVersion,
        1
      )
    ).to.be.revertedWith("BAD_POLICY_VERSION");
  });

  it("prevents duplicate audit request identifiers", async () => {
    const { contract, gateway, pid, rid } = await fixture();
    const policyVersion = await contract.policyVersion();

    await contract.connect(gateway).logAudit(
      pid,
      rid,
      0,
      true,
      0,
      SESSION_ID,
      REQUEST_ID,
      identifier("first-log"),
      policyVersion,
      1
    );

    await expect(
      contract.connect(gateway).logAudit(
        pid,
        rid,
        0,
        true,
        0,
        SESSION_ID,
        REQUEST_ID,
        identifier("second-log"),
        policyVersion,
        1
      )
    ).to.be.revertedWith("REQUEST_ALREADY_AUDITED");
  });

  it("increments the revocation version when status changes", async () => {
    const { contract, pid } = await fixture();

    expect((await contract.getDeviceSecurityState(pid))[1]).to.equal(1);
    await contract.setDeviceStatus(pid, false);
    expect((await contract.getDeviceSecurityState(pid))[1]).to.equal(2);
  });
});
