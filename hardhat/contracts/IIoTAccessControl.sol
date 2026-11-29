// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IIoTAccessControl
 * @notice On-chain ABAC registry, policy evaluator, revocation state, and
 *         audit-hash anchor. Mutual authentication and data encryption are
 *         performed off-chain by the gateway and IIoT devices.
 */
contract IIoTAccessControl {
    address public owner;
    uint64 public policyVersion = 1;

    mapping(address => bool) public gateways;
    mapping(address => uint64) public gatewayEpoch;

    modifier onlyOwner() {
        require(msg.sender == owner, "ONLY_OWNER");
        _;
    }

    modifier onlyGateway() {
        require(gateways[msg.sender], "ONLY_GATEWAY");
        _;
    }

    constructor() {
        owner = msg.sender;
        gateways[msg.sender] = true;
        gatewayEpoch[msg.sender] = 1;
    }

    enum Action {
        READ,
        WRITE,
        CONTROL
    }

    struct Device {
        bool exists;
        bool active;
        bytes pubKey;
        bytes32 domain;
        bytes32 role;
        uint8 trustLevel;
        uint64 revocationVersion;
    }

    struct Resource {
        bool exists;
        bool active;
        bytes32 domain;
        bytes32 requiredRole;
        uint8 requiredTrust;
        uint8 allowedActions;
    }

    struct PairPolicy {
        bool exists;
        bool enabled;
        uint32 startTime;
        uint32 endTime;
        uint8 allowedActions;
    }

    mapping(bytes32 => Device) public devices;
    mapping(bytes32 => Resource) public resources;
    mapping(bytes32 => mapping(bytes32 => PairPolicy)) public pairPolicies;
    mapping(bytes16 => bool) public auditedRequests;

    event GatewayStatusUpdated(
        address indexed gateway,
        bool active,
        uint64 gatewayEpoch
    );

    event DeviceRegistered(
        bytes32 indexed pid,
        bytes32 domain,
        bytes32 role,
        uint8 trustLevel
    );

    event DeviceStatusUpdated(
        bytes32 indexed pid,
        bool active,
        uint64 revocationVersion
    );

    event ResourceRegistered(
        bytes32 indexed rid,
        bytes32 domain,
        bytes32 requiredRole,
        uint8 requiredTrust,
        uint8 allowedActions
    );

    event ResourceStatusUpdated(bytes32 indexed rid, bool active);

    event PairPolicySet(
        bytes32 indexed pid,
        bytes32 indexed rid,
        bool enabled,
        uint8 allowedActions,
        uint32 startTime,
        uint32 endTime,
        uint64 policyVersion
    );

    event AuditLogged(
        address indexed gateway,
        bytes32 indexed pid,
        bytes32 indexed rid,
        uint8 action,
        bool allowed,
        uint8 reasonCode,
        bytes16 sessionId,
        bytes16 requestId,
        bytes32 logHash,
        uint64 evaluatedPolicyVersion,
        uint64 evaluatedRevocationVersion,
        uint64 gatewayEpoch,
        uint256 timestamp
    );

    function transferOwnership(address nextOwner) external onlyOwner {
        require(nextOwner != address(0), "ZERO_ADDRESS");
        owner = nextOwner;
    }

    /**
     * @notice Activating a previously inactive gateway starts a new epoch.
     *         Tokens and sessions from an earlier epoch can therefore be
     *         rejected by off-chain enforcement points.
     */
    function setGateway(address gateway, bool active) external onlyOwner {
        require(gateway != address(0), "ZERO_ADDRESS");

        bool wasActive = gateways[gateway];
        if (active && !wasActive) {
            gatewayEpoch[gateway] += 1;
        }

        gateways[gateway] = active;
        emit GatewayStatusUpdated(gateway, active, gatewayEpoch[gateway]);
    }

    function _bumpPolicy() internal {
        policyVersion += 1;
    }

    function _actionBit(Action action) internal pure returns (uint8) {
        return uint8(1 << uint8(action));
    }

    function registerDevice(
        bytes32 pid,
        bytes calldata pubKey,
        bytes32 domain,
        bytes32 role,
        uint8 trustLevel
    ) external onlyOwner {
        require(
            pid != bytes32(0) &&
                pubKey.length == 65 &&
                domain != bytes32(0) &&
                role != bytes32(0),
            "BAD_DEVICE"
        );
        require(!devices[pid].exists, "PID_EXISTS");

        devices[pid] = Device({
            exists: true,
            active: true,
            pubKey: pubKey,
            domain: domain,
            role: role,
            trustLevel: trustLevel,
            revocationVersion: 1
        });

        _bumpPolicy();
        emit DeviceRegistered(pid, domain, role, trustLevel);
    }

    function updateDevice(
        bytes32 pid,
        bytes calldata pubKey,
        bytes32 domain,
        bytes32 role,
        uint8 trustLevel
    ) external onlyOwner {
        Device storage device = devices[pid];
        require(device.exists, "NO_DEVICE");

        if (pubKey.length != 0) {
            require(pubKey.length == 65, "BAD_PUBKEY");
            device.pubKey = pubKey;
        }
        if (domain != bytes32(0)) device.domain = domain;
        if (role != bytes32(0)) device.role = role;
        device.trustLevel = trustLevel;

        _bumpPolicy();
    }

    function setDeviceStatus(bytes32 pid, bool active) external onlyOwner {
        Device storage device = devices[pid];
        require(device.exists, "NO_DEVICE");

        if (device.active != active) {
            device.active = active;
            device.revocationVersion += 1;
            _bumpPolicy();
        }

        emit DeviceStatusUpdated(pid, active, device.revocationVersion);
    }

    function registerResource(
        bytes32 rid,
        bytes32 domain,
        bytes32 requiredRole,
        uint8 requiredTrust,
        uint8 allowedActions
    ) external onlyOwner {
        require(rid != bytes32(0) && domain != bytes32(0), "BAD_RESOURCE");
        require(!resources[rid].exists, "RID_EXISTS");

        resources[rid] = Resource({
            exists: true,
            active: true,
            domain: domain,
            requiredRole: requiredRole,
            requiredTrust: requiredTrust,
            allowedActions: allowedActions
        });

        _bumpPolicy();
        emit ResourceRegistered(
            rid,
            domain,
            requiredRole,
            requiredTrust,
            allowedActions
        );
    }

    function setResourceStatus(bytes32 rid, bool active) external onlyOwner {
        Resource storage resource = resources[rid];
        require(resource.exists, "NO_RESOURCE");

        if (resource.active != active) {
            resource.active = active;
            _bumpPolicy();
        }

        emit ResourceStatusUpdated(rid, active);
    }

    function setPairPolicy(
        bytes32 pid,
        bytes32 rid,
        bool enabled,
        uint8 actions,
        uint32 startTime,
        uint32 endTime
    ) external onlyOwner {
        require(devices[pid].exists && resources[rid].exists, "UNKNOWN_ID");
        require(startTime < 1 days && endTime < 1 days, "BAD_TIME");
        if (enabled) {
            require(actions != 0, "BAD_POLICY_ACTIONS");
        } else {
            require(
                actions == 0 && startTime == 0 && endTime == 0,
                "BAD_DISABLED_POLICY"
            );
        }

        pairPolicies[pid][rid] = PairPolicy({
            exists: true,
            enabled: enabled,
            startTime: startTime,
            endTime: endTime,
            allowedActions: actions
        });

        _bumpPolicy();
        emit PairPolicySet(
            pid,
            rid,
            enabled,
            actions,
            startTime,
            endTime,
            policyVersion
        );
    }

    // Reason codes: 0 allow, 1 unknown device, 2 revoked device,
    // 3 unknown resource, 4 inactive resource, 5 domain mismatch,
    // 6 role mismatch, 7 insufficient trust, 8 disallowed action,
    // and 9 pair-policy failure.
    function checkAccess(
        bytes32 pid,
        bytes32 rid,
        Action action
    ) public view returns (bool, uint8) {
        Device storage device = devices[pid];
        if (!device.exists) return (false, 1);
        if (!device.active) return (false, 2);

        Resource storage resource = resources[rid];
        if (!resource.exists) return (false, 3);
        if (!resource.active) return (false, 4);
        if (device.domain != resource.domain) return (false, 5);
        if (
            resource.requiredRole != bytes32(0) &&
            device.role != resource.requiredRole
        ) return (false, 6);
        if (device.trustLevel < resource.requiredTrust) return (false, 7);

        uint8 actionBit = _actionBit(action);
        if ((resource.allowedActions & actionBit) == 0) return (false, 8);

        PairPolicy storage pairPolicy = pairPolicies[pid][rid];
        // An absent pair policy falls back to the resource-level ABAC rules.
        // An explicitly disabled pair policy is a fail-closed denial. This
        // prevents disabling a restrictive policy from broadening access.
        if (pairPolicy.exists) {
            if (!pairPolicy.enabled) return (false, 9);
            if ((pairPolicy.allowedActions & actionBit) == 0) {
                return (false, 9);
            }

            uint32 currentSecond = uint32(block.timestamp % 1 days);
            bool insideWindow = pairPolicy.startTime <= pairPolicy.endTime
                ? currentSecond >= pairPolicy.startTime &&
                    currentSecond <= pairPolicy.endTime
                : currentSecond >= pairPolicy.startTime ||
                    currentSecond <= pairPolicy.endTime;

            if (!insideWindow) return (false, 9);
        }

        return (true, 0);
    }

    /**
     * @notice Anchors the hash of a complete off-chain audit record.
     * @dev The evaluated versions are supplied explicitly so that a later
     *      policy or revocation update cannot change the decision context.
     *      A permit must reference known identifiers; a denial may record an
     *      unknown device or resource because that failure is itself auditable.
     */
    function logAudit(
        bytes32 pid,
        bytes32 rid,
        Action action,
        bool allowed,
        uint8 reasonCode,
        bytes16 sessionId,
        bytes16 requestId,
        bytes32 logHash,
        uint64 evaluatedPolicyVersion,
        uint64 evaluatedRevocationVersion
    ) external onlyGateway {
        require(requestId != bytes16(0), "ZERO_REQUEST_ID");
        require(!auditedRequests[requestId], "REQUEST_ALREADY_AUDITED");
        require(
            evaluatedPolicyVersion > 0 &&
                evaluatedPolicyVersion <= policyVersion,
            "BAD_POLICY_VERSION"
        );

        Device storage device = devices[pid];
        Resource storage resource = resources[rid];

        if (allowed) {
            require(device.exists && resource.exists, "UNKNOWN_PERMIT_ID");
            require(reasonCode == 0, "BAD_PERMIT_REASON");
        } else {
            require(reasonCode != 0, "BAD_DENY_REASON");
        }

        if (device.exists) {
            require(
                evaluatedRevocationVersion > 0 &&
                    evaluatedRevocationVersion <= device.revocationVersion,
                "BAD_REVOCATION_VERSION"
            );
        } else {
            require(
                !allowed && evaluatedRevocationVersion == 0,
                "BAD_UNKNOWN_DEVICE_VERSION"
            );
        }

        auditedRequests[requestId] = true;

        emit AuditLogged(
            msg.sender,
            pid,
            rid,
            uint8(action),
            allowed,
            reasonCode,
            sessionId,
            requestId,
            logHash,
            evaluatedPolicyVersion,
            evaluatedRevocationVersion,
            gatewayEpoch[msg.sender],
            block.timestamp
        );
    }

    function getDeviceAuthRecord(
        bytes32 pid
    ) external view returns (
        bytes memory pubKey,
        bool active,
        uint64 revocationVersion
    ) {
        Device storage device = devices[pid];
        require(device.exists, "NO_DEVICE");
        return (device.pubKey, device.active, device.revocationVersion);
    }

    function getDeviceSecurityState(
        bytes32 pid
    ) external view returns (bool active, uint64 revocationVersion) {
        Device storage device = devices[pid];
        require(device.exists, "NO_DEVICE");
        return (device.active, device.revocationVersion);
    }
}
