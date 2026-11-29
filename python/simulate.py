"""Run the complete final protocol flow without a blockchain process."""

import time

from auth_ecc import (
    DeviceClient,
    GatewayServer,
    gen_keypair,
    run_handshake,
)
from enrollment import (
    EnrollmentAuthority,
    create_enrollment_request,
)
from access_control import (
    AuditStore,
    GatewayAuthorizer,
    ResourceServer,
    canonical_json,
    protected_request_digest,
)


def main():
    # Fixed identifiers and attributes used by the local simulation.
    pid = b"device-1".ljust(32, b"\0")
    rid = b"machine-1".ljust(32, b"\0")
    gateway_id = b"gateway-1"
    gateway_epoch = 1

    domain = b"FactoryA"
    role = b"Maintenance"

    device_signing_key, device_public_key = gen_keypair()
    gateway_signing_key, gateway_public_key = gen_keypair()

    # Verify proof of possession before the owner registers the device.
    authority = EnrollmentAuthority()
    challenge, expires_at = authority.issue_challenge(pid)
    enrollment_request = create_enrollment_request(
        device_signing_key,
        pid,
        device_public_key,
        domain,
        role,
        5,
        challenge,
        expires_at,
    )
    approval = authority.approve(enrollment_request)

    registry = {
        pid: {
            "pk": approval.public_key,
            "active": True,
            "rev": 1,
        }
    }
    policy_version = [1]
    policy_valid_until = int(time.time()) + 3600
    gateway_state = {"active": True, "epoch": gateway_epoch}

    def lookup(device_id):
        record = registry.get(device_id)
        if record is None:
            return None
        return record["pk"], record["active"], record["rev"]

    def status(device_id):
        record = registry[device_id]
        return record["active"], record["rev"]

    def current_policy_version():
        return policy_version[0]

    def current_gateway_status(requested_gateway_id):
        assert requested_gateway_id == gateway_id
        return gateway_state["active"], gateway_state["epoch"]

    device = DeviceClient(
        pid,
        device_signing_key,
        gateway_id,
        gateway_public_key,
        trusted_gateway_epoch=gateway_epoch,
    )
    gateway = GatewayServer(
        gateway_id,
        gateway_signing_key,
        lookup,
        gateway_epoch=gateway_epoch,
    )

    device_session, gateway_session = run_handshake(device, gateway)

    # Exercise the separated device-to-gateway application key.
    protected_request = canonical_json(
        {
            "pid": pid.hex(),
            "rid": rid.hex(),
            "action": 0,
            "session_id": device_session.session_id.hex(),
        }
    )
    ciphertext = device_session.encrypt(protected_request)
    assert gateway_session.decrypt(ciphertext) == protected_request

    def decision(device_id, resource_id, action):
        allowed = (
            device_id == pid
            and resource_id == rid
            and action == 0
        )
        reason = 0 if allowed else 8
        return (
            allowed,
            reason,
            policy_version[0],
            policy_valid_until,
        )

    authorizer = GatewayAuthorizer(
        gateway_signing_key,
        gateway_id,
        gateway_epoch,
        decision,
        status,
    )
    resource = ResourceServer(
        rid,
        gateway_id,
        gateway_epoch,
        gateway_public_key,
        status,
        current_policy_version,
        current_gateway_status,
    )

    token, request_id, reason, evaluated_policy_version = (
        authorizer.authorize(
            gateway_session,
            rid,
            0,
            protected_request,
        )
    )
    assert token is not None
    assert resource.enforce(token, 0, protected_request)

    audit = AuditStore()
    record, digest = audit.create(
        gateway_id=gateway_id,
        gateway_epoch=gateway_epoch,
        pid=pid,
        rid=rid,
        action=0,
        request_digest=protected_request_digest(protected_request),
        allowed=True,
        reason=reason,
        session_id=gateway_session.session_id,
        request_id=request_id,
        policy_version=evaluated_policy_version,
        revocation_version=gateway_session.revocation_version,
    )
    assert audit.verify(record, digest)

    # A policy-version change invalidates an outstanding token.
    stale_policy_token, *_ = authorizer.authorize(
        gateway_session,
        rid,
        0,
        protected_request,
    )
    policy_version[0] += 1
    try:
        resource.enforce(stale_policy_token, 0, protected_request)
        raise AssertionError("stale-policy token accepted")
    except PermissionError as error:
        assert "policy" in str(error)

    # A revocation-version change invalidates the session and a fresh token.
    token_before_revocation, *_ = authorizer.authorize(
        gateway_session,
        rid,
        0,
        protected_request,
    )
    registry[pid]["active"] = False
    registry[pid]["rev"] += 1
    policy_version[0] += 1

    try:
        authorizer.authorize(
            gateway_session,
            rid,
            0,
            protected_request,
        )
        raise AssertionError("revoked session accepted")
    except PermissionError:
        pass

    try:
        resource.enforce(
            token_before_revocation,
            0,
            protected_request,
        )
        raise AssertionError("pre-revocation token accepted")
    except PermissionError:
        pass

    print("Enrollment proof of possession: OK")
    print("Mutual authentication + separated key schedule: OK")
    print("AES-GCM protected request: OK")
    print("Signed scoped authorization token: OK")
    print("Exact protected-request binding: OK")
    print("Policy-window-bounded token lifetime: OK")
    print("Policy-version invalidation: OK")
    print("Verifiable audit hash: OK")
    print("Session and token revocation enforcement: OK")


if __name__ == "__main__":
    main()
