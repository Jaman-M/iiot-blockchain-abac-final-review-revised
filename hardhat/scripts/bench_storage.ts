import { ethers } from "hardhat";
import * as fs from "fs";
import * as path from "path";

type StorageRow = {
  operation: string;
  gasUsed: string;
  newNonzeroSlots: number;
  changedExistingSlots: number;
  addedPersistentBytes: number;
  scope: string;
};

const abi = ethers.AbiCoder.defaultAbiCoder();

function key(text: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(text));
}

function mappingSlot(
  mappingPosition: bigint,
  mappingKey: string,
  keyType: string
): bigint {
  const encoded = abi.encode(
    [keyType, "uint256"],
    [mappingKey, mappingPosition]
  );

  return BigInt(ethers.keccak256(encoded));
}

function nestedMappingSlot(
  mappingPosition: bigint,
  firstKey: string,
  secondKey: string
): bigint {
  const outer = mappingSlot(
    mappingPosition,
    firstKey,
    "bytes32"
  );

  const encoded = abi.encode(
    ["bytes32", "uint256"],
    [secondKey, outer]
  );

  return BigInt(ethers.keccak256(encoded));
}

function sequentialSlots(
  start: bigint,
  count: number
): bigint[] {
  return Array.from(
    { length: count },
    (_, index) => start + BigInt(index)
  );
}

async function readSlots(
  contractAddress: string,
  slots: bigint[]
): Promise<Map<string, string>> {
  const values = new Map<string, string>();

  for (const slot of slots) {
    const value = await ethers.provider.getStorage(
      contractAddress,
      slot
    );

    values.set(slot.toString(), value);
  }

  return values;
}

function isZero(value: string): boolean {
  return BigInt(value) === 0n;
}

function compareStorage(
  before: Map<string, string>,
  after: Map<string, string>
): {
  newNonzeroSlots: number;
  changedExistingSlots: number;
} {
  let newNonzeroSlots = 0;
  let changedExistingSlots = 0;

  for (const [slot, afterValue] of after.entries()) {
    const beforeValue = before.get(slot);

    if (beforeValue === undefined) {
      throw new Error(`Missing before-value for slot ${slot}`);
    }

    if (isZero(beforeValue) && !isZero(afterValue)) {
      newNonzeroSlots += 1;
    } else if (
      !isZero(beforeValue)
      && beforeValue !== afterValue
    ) {
      changedExistingSlots += 1;
    }
  }

  return {
    newNonzeroSlots,
    changedExistingSlots,
  };
}

async function measureOperation(
  operation: string,
  contractAddress: string,
  trackedSlots: bigint[],
  transactionFactory: () => Promise<any>,
  scope: string
): Promise<StorageRow> {
  const before = await readSlots(
    contractAddress,
    trackedSlots
  );

  const transaction = await transactionFactory();
  const receipt = await transaction.wait();

  if (!receipt) {
    throw new Error(`No receipt for ${operation}`);
  }

  const after = await readSlots(
    contractAddress,
    trackedSlots
  );

  const comparison = compareStorage(before, after);

  return {
    operation,
    gasUsed: receipt.gasUsed.toString(),
    newNonzeroSlots: comparison.newNonzeroSlots,
    changedExistingSlots:
      comparison.changedExistingSlots,
    addedPersistentBytes:
      comparison.newNonzeroSlots * 32,
    scope,
  };
}

function csvEscape(value: string | number): string {
  const text = String(value);

  if (
    text.includes(",")
    || text.includes("\"")
    || text.includes("\n")
  ) {
    return `"${text.replace(/"/g, "\"\"")}"`;
  }

  return text;
}

async function main() {
  const Contract = await ethers.getContractFactory(
    "IIoTAccessControl"
  );

  const contract = await Contract.deploy();
  await contract.waitForDeployment();

  const contractAddress = await contract.getAddress();

  const PID = key("STORAGE_BENCHMARK_DEVICE");
  const RID = key("STORAGE_BENCHMARK_RESOURCE");
  const DOMAIN = key("FactoryA");
  const ROLE = key("Maintenance");

  const PUBLIC_KEY = "0x04" + "11".repeat(64);
  const SESSION_ID = "0x" + "22".repeat(16);
  const REQUEST_ID = "0x" + "33".repeat(16);
  const LOG_HASH = key("STORAGE_BENCHMARK_AUDIT");

  /*
   * Solidity state-variable positions:
   *
   * slot 0: owner and policyVersion (packed)
   * slot 1: gateways mapping
   * slot 2: gatewayEpoch mapping
   * slot 3: devices mapping
   * slot 4: resources mapping
   * slot 5: pairPolicies nested mapping
   * slot 6: auditedRequests mapping
   */

  const POLICY_VERSION_SLOT = 0n;

  /*
   * Device layout:
   * base + 0: exists and active
   * base + 1: dynamic bytes length
   * base + 2: domain
   * base + 3: role
   * base + 4: trustLevel and revocationVersion
   *
   * A 65-byte public key additionally occupies three
   * data slots beginning at keccak256(base + 1).
   */
  const deviceBase = mappingSlot(3n, PID, "bytes32");
  const publicKeyDataBase = BigInt(
    ethers.keccak256(
      ethers.toBeHex(deviceBase + 1n, 32)
    )
  );

  const deviceSlots = [
    ...sequentialSlots(deviceBase, 5),
    ...sequentialSlots(publicKeyDataBase, 3),
    POLICY_VERSION_SLOT,
  ];

  /*
   * Resource layout:
   * base + 0: exists and active
   * base + 1: domain
   * base + 2: requiredRole
   * base + 3: requiredTrust and allowedActions
   */
  const resourceBase = mappingSlot(4n, RID, "bytes32");

  const resourceSlots = [
    ...sequentialSlots(resourceBase, 4),
    POLICY_VERSION_SLOT,
  ];

  /*
   * PairPolicy fields fit in one packed storage slot.
   */
  const pairPolicyBase = nestedMappingSlot(
    5n,
    PID,
    RID
  );

  const pairPolicySlots = [
    pairPolicyBase,
    POLICY_VERSION_SLOT,
  ];

  /*
   * Each unique audited request ID occupies one mapping slot.
   */
  const auditRequestSlot = mappingSlot(
    6n,
    REQUEST_ID,
    "bytes16"
  );

  const auditSlots = [auditRequestSlot];

  const rows: StorageRow[] = [];

  rows.push(
    await measureOperation(
      "registerDevice",
      contractAddress,
      deviceSlots,
      () =>
        contract.registerDevice(
          PID,
          PUBLIC_KEY,
          DOMAIN,
          ROLE,
          5
        ),
      "Device record with 65-byte public key"
    )
  );

  rows.push(
    await measureOperation(
      "registerResource",
      contractAddress,
      resourceSlots,
      () =>
        contract.registerResource(
          RID,
          DOMAIN,
          ROLE,
          3,
          7
        ),
      "Resource ABAC record"
    )
  );

  rows.push(
    await measureOperation(
      "setPairPolicy",
      contractAddress,
      pairPolicySlots,
      () =>
        contract.setPairPolicy(
          PID,
          RID,
          true,
          7,
          0,
          86399
        ),
      "Packed device-resource policy"
    )
  );

  rows.push(
    await measureOperation(
      "logAudit",
      contractAddress,
      auditSlots,
      async () => {
        // Preserve the exact security-state versions used by the decision.
        const evaluatedPolicyVersion =
          await contract.policyVersion();
        const deviceState =
          await contract.getDeviceSecurityState(PID);

        return contract.logAudit(
          PID,
          RID,
          0,
          true,
          0,
          SESSION_ID,
          REQUEST_ID,
          LOG_HASH,
          evaluatedPolicyVersion,
          deviceState[1]
        );
      },
      "Audit replay-prevention state; full audit is emitted as an event"
    )
  );

  /*
   * Revocation changes existing device and policy-version
   * slots but should not allocate new persistent slots.
   */
  const revocationSlots = [
    deviceBase,
    deviceBase + 4n,
    POLICY_VERSION_SLOT,
  ];

  rows.push(
    await measureOperation(
      "setDeviceStatus(false)",
      contractAddress,
      revocationSlots,
      () => contract.setDeviceStatus(PID, false),
      "Updates active state, revocation version, and policy version"
    )
  );

  const outputPath = path.join(
    __dirname,
    "..",
    "results_storage_v2.csv"
  );

  const headers = [
    "operation",
    "gas_used",
    "new_nonzero_slots",
    "changed_existing_slots",
    "added_persistent_bytes",
    "scope",
  ];

  const csvLines = [
    headers.join(","),
    ...rows.map((row) =>
      [
        row.operation,
        row.gasUsed,
        row.newNonzeroSlots,
        row.changedExistingSlots,
        row.addedPersistentBytes,
        row.scope,
      ]
        .map(csvEscape)
        .join(",")
    ),
  ];

  fs.writeFileSync(
    outputPath,
    csvLines.join("\n") + "\n",
    "utf8"
  );

  console.log(`Contract: ${contractAddress}`);
  console.log();
  console.log(
    "Operation                 Gas       New slots  Changed slots  Added bytes"
  );
  console.log(
    "-----------------------------------------------------------------------"
  );

  for (const row of rows) {
    console.log(
      row.operation.padEnd(25)
      + row.gasUsed.padStart(10)
      + String(row.newNonzeroSlots).padStart(12)
      + String(row.changedExistingSlots).padStart(15)
      + String(row.addedPersistentBytes).padStart(13)
    );
  }

  console.log();
  console.log(`Wrote ${outputPath}`);
  console.log(
    "Note: one EVM persistent storage slot is 32 bytes."
  );
  console.log(
    "Event-log payload bytes are not persistent contract storage slots."
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
