from dataclasses import asdict, replace

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from auth_ecc import (
    MAX_SEQUENCE,
    DeviceClient,
    GatewayFinish,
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
    AuthorizationToken,
    GatewayAuthorizer,
    ResourceServer,
    canonical_json,
)
from auth_ecc import sign


PID = b"p" * 32
RID = b"r" * 32
GWID = b"gateway"
GATEWAY_EPOCH = 1


def access_request(session, action=0, command="READ"):
    return canonical_json(
        {
            "pid": PID.hex(),
            "rid": RID.hex(),
            "action": action,
            "command": command,
            "session_id": session.session_id.hex(),
        }
    )


@pytest.fixture
def env():
    device_sk, device_pk = gen_keypair()
    gateway_sk, gateway_pk = gen_keypair()

    registry = {
        PID: {
            "pk": device_pk,
            "active": True,
            "rev": 1,
        }
    }
    gateway_state = {
        "active": True,
        "epoch": GATEWAY_EPOCH,
    }

    def lookup(pid):
        record = registry.get(pid)
        if record is None:
            return None
        return record["pk"], record["active"], record["rev"]

    def status(pid):
        record = registry[pid]
        return record["active"], record["rev"]

    def gateway_status(gateway_id):
        assert gateway_id == GWID
        return gateway_state["active"], gateway_state["epoch"]

    device = DeviceClient(
        PID,
        device_sk,
        GWID,
        gateway_pk,
        trusted_gateway_epoch=GATEWAY_EPOCH,
    )
    gateway = GatewayServer(
        GWID,
        gateway_sk,
        lookup,
        gateway_epoch=GATEWAY_EPOCH,
    )

    return {
        "device": device,
        "gateway": gateway,
        "registry": registry,
        "status": status,
        "gateway_status": gateway_status,
        "gateway_state": gateway_state,
        "lookup": lookup,
        "device_sk": device_sk,
        "device_pk": device_pk,
        "gateway_sk": gateway_sk,
        "gateway_pk": gateway_pk,
    }


def test_mutual_auth_key_separation_and_two_way_encryption(env):
    device_session, gateway_session = run_handshake(
        env["device"],
        env["gateway"],
    )

    assert device_session.send_key == gateway_session.receive_key
    assert device_session.receive_key == gateway_session.send_key
    assert device_session.send_key != device_session.receive_key

    assert gateway_session.decrypt(
        device_session.encrypt(b"READ")
    ) == b"READ"
    assert device_session.decrypt(
        gateway_session.encrypt(b"ACK")
    ) == b"ACK"


def test_fake_gateway_signature_rejected(env):
    hello = env["device"].begin()
    response = env["gateway"].respond(hello)
    fake_key, _ = gen_keypair()
    fake_signature = fake_key.sign(
        b"bad",
        ec.ECDSA(hashes.SHA256()),
    )

    with pytest.raises(InvalidSignature):
        env["device"].finish(
            replace(response, signature=fake_signature)
        )


def test_modified_gateway_ephemeral_key_rejected(env):
    hello = env["device"].begin()
    response = env["gateway"].respond(hello)
    _, other_public_key = gen_keypair()

    with pytest.raises(InvalidSignature):
        env["device"].finish(
            replace(
                response,
                gateway_ephemeral_pk=other_public_key,
            )
        )


def test_modified_revocation_version_rejected_by_transcript(env):
    hello = env["device"].begin()
    response = env["gateway"].respond(hello)

    with pytest.raises(InvalidSignature):
        env["device"].finish(
            replace(
                response,
                revocation_version=response.revocation_version + 1,
            )
        )


def test_untrusted_gateway_epoch_rejected(env):
    device = DeviceClient(
        PID,
        env["device_sk"],
        GWID,
        env["gateway_pk"],
        trusted_gateway_epoch=1,
    )
    gateway = GatewayServer(
        GWID,
        env["gateway_sk"],
        env["lookup"],
        gateway_epoch=2,
    )
    hello = device.begin()
    response = gateway.respond(hello)

    with pytest.raises(PermissionError, match="epoch"):
        device.finish(response)


def test_replay_and_expiry_rejected(env):
    hello = env["device"].begin()
    env["gateway"].respond(hello)

    with pytest.raises(ValueError, match="replayed"):
        env["gateway"].respond(hello)

    expired_device = DeviceClient(
        PID,
        env["device_sk"],
        GWID,
        env["gateway_pk"],
        trusted_gateway_epoch=GATEWAY_EPOCH,
        clock=lambda: 1,
    )
    expired_gateway = GatewayServer(
        GWID,
        env["gateway_sk"],
        env["lookup"],
        gateway_epoch=GATEWAY_EPOCH,
        clock=lambda: 1000,
    )

    with pytest.raises(ValueError, match="expired"):
        expired_gateway.respond(expired_device.begin())


def test_revoked_device_rejected_at_handshake(env):
    env["registry"][PID]["active"] = False

    with pytest.raises(PermissionError, match="revoked"):
        env["gateway"].respond(env["device"].begin())


def test_invalid_device_confirmation_rejected(env):
    hello = env["device"].begin()
    response = env["gateway"].respond(hello)
    finish = env["device"].finish(response)

    with pytest.raises(InvalidTag):
        env["gateway"].complete(
            hello.session_id,
            replace(finish, confirmation=b"bad"),
        )


def test_invalid_gateway_confirmation_rejected(env):
    hello = env["device"].begin()
    response = env["gateway"].respond(hello)
    finish = env["device"].finish(response)
    _, _ = env["gateway"].complete(hello.session_id, finish)

    with pytest.raises(InvalidTag):
        env["device"].confirm_gateway(GatewayFinish(b"bad"))


def test_ciphertext_tampering_rejected(env):
    device_session, gateway_session = run_handshake(
        env["device"],
        env["gateway"],
    )
    ciphertext = bytearray(device_session.encrypt(b"CONTROL"))
    ciphertext[-1] ^= 1

    with pytest.raises(InvalidTag):
        gateway_session.decrypt(bytes(ciphertext))


def test_sequence_exhaustion_requires_rekey(env):
    device_session, _ = run_handshake(
        env["device"],
        env["gateway"],
    )
    device_session.send_sequence = MAX_SEQUENCE

    with pytest.raises(OverflowError, match="rekey"):
        device_session.encrypt(b"READ")


def test_enrollment_proof_of_possession_and_reuse():
    signing_key, public_key = gen_keypair()
    authority = EnrollmentAuthority(clock=lambda: 10)
    challenge, expires_at = authority.issue_challenge(PID)
    request = create_enrollment_request(
        signing_key,
        PID,
        public_key,
        b"D",
        b"R",
        5,
        challenge,
        expires_at,
    )

    assert authority.approve(request).public_key == public_key

    with pytest.raises(ValueError, match="reused"):
        authority.approve(request)


def test_wrong_enrollment_private_key_rejected():
    _, public_key = gen_keypair()
    wrong_key, _ = gen_keypair()
    authority = EnrollmentAuthority(clock=lambda: 10)
    challenge, expires_at = authority.issue_challenge(PID)

    with pytest.raises(ValueError, match="proof"):
        authority.approve(
            create_enrollment_request(
                wrong_key,
                PID,
                public_key,
                b"D",
                b"R",
                5,
                challenge,
                expires_at,
            )
        )


def make_access_env(
    env,
    clock=lambda: 100,
    policy_valid_until=1000,
):
    _, gateway_session = run_handshake(
        env["device"],
        env["gateway"],
    )
    policy_version = [7]

    def decision(pid, rid, action):
        allowed = rid == RID and action == 0
        return (
            allowed,
            0 if allowed else 8,
            policy_version[0],
            policy_valid_until,
        )

    authorizer = GatewayAuthorizer(
        env["gateway_sk"],
        GWID,
        GATEWAY_EPOCH,
        decision,
        env["status"],
        clock=clock,
        token_ttl=30,
    )
    resource = ResourceServer(
        RID,
        GWID,
        GATEWAY_EPOCH,
        env["gateway_pk"],
        env["status"],
        lambda: policy_version[0],
        env["gateway_status"],
        clock=clock,
    )
    return (
        gateway_session,
        authorizer,
        resource,
        policy_version,
    )


def test_authorization_token_and_replay(env):
    session, authorizer, resource, _ = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    assert resource.enforce(token, 0, request)

    with pytest.raises(PermissionError, match="replayed"):
        resource.enforce(token, 0, request)


def test_token_scope_and_signature_rejected(env):
    session, authorizer, resource, _ = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)

    with pytest.raises(PermissionError, match="scope"):
        resource.enforce(token, 1, request)

    with pytest.raises(PermissionError, match="signature"):
        resource.enforce(
            replace(token, signature=b"bad"),
            0,
            request,
        )


def test_substituted_protected_request_rejected(env):
    session, authorizer, resource, _ = make_access_env(env)
    authorized_request = access_request(session, command="READ")
    substituted_request = access_request(session, command="STOP")
    token, *_ = authorizer.authorize(
        session,
        RID,
        0,
        authorized_request,
    )

    with pytest.raises(PermissionError, match="request mismatch"):
        resource.enforce(token, 0, substituted_request)


def test_expired_token_rejected(env):
    now = [100]
    session, authorizer, resource, _ = make_access_env(
        env,
        clock=lambda: now[0],
    )
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    now[0] = 131

    with pytest.raises(PermissionError, match="expired"):
        resource.enforce(token, 0, request)


def test_future_token_rejected(env):
    session, authorizer, _, policy_version = make_access_env(
        env,
        clock=lambda: 200,
    )
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    resource = ResourceServer(
        RID,
        GWID,
        GATEWAY_EPOCH,
        env["gateway_pk"],
        env["status"],
        lambda: policy_version[0],
        env["gateway_status"],
        clock=lambda: 100,
        max_clock_skew=60,
    )

    with pytest.raises(PermissionError, match="future"):
        resource.enforce(token, 0, request)


def test_stale_policy_token_rejected(env):
    session, authorizer, resource, policy_version = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    policy_version[0] += 1

    with pytest.raises(PermissionError, match="policy"):
        resource.enforce(token, 0, request)


def test_established_session_and_token_revocation(env):
    session, authorizer, resource, _ = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)

    env["registry"][PID]["active"] = False
    env["registry"][PID]["rev"] += 1

    with pytest.raises(PermissionError, match="revoked"):
        authorizer.authorize(session, RID, 0, request)
    with pytest.raises(PermissionError, match="revoked"):
        resource.enforce(token, 0, request)


def test_withdrawn_gateway_epoch_token_rejected(env):
    session, authorizer, _, policy_version = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)

    resource = ResourceServer(
        RID,
        GWID,
        2,
        env["gateway_pk"],
        env["status"],
        lambda: policy_version[0],
        env["gateway_status"],
    )

    with pytest.raises(PermissionError, match="epoch"):
        resource.enforce(token, 0, request)


def test_current_gateway_withdrawal_rejected(env):
    session, authorizer, resource, _ = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    env["gateway_state"]["active"] = False

    with pytest.raises(PermissionError, match="gateway withdrawn"):
        resource.enforce(token, 0, request)


def test_policy_window_caps_token_expiry(env):
    session, authorizer, resource, _ = make_access_env(
        env,
        clock=lambda: 100,
        policy_valid_until=120,
    )
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)
    assert token.claims.expires_at == 120
    assert resource.enforce(token, 0, request)


def test_expired_policy_window_prevents_token_issuance(env):
    session, authorizer, _, _ = make_access_env(
        env,
        clock=lambda: 100,
        policy_valid_until=100,
    )

    with pytest.raises(PermissionError, match="policy window"):
        authorizer.authorize(
            session,
            RID,
            0,
            access_request(session),
        )


def test_audit_hash_detects_modification_and_duplicate():
    store = AuditStore()
    record, digest = store.create(
        gateway_id=GWID,
        gateway_epoch=GATEWAY_EPOCH,
        pid=PID,
        rid=RID,
        action=0,
        request_digest="ab" * 32,
        allowed=True,
        reason=0,
        session_id=b"s" * 16,
        request_id=b"q" * 16,
        policy_version=3,
        revocation_version=2,
        timestamp=100,
    )

    assert store.verify(record, digest)
    assert not store.verify(dict(record, action=1), digest)

    with pytest.raises(ValueError, match="duplicate"):
        store.create(
            gateway_id=GWID,
            gateway_epoch=GATEWAY_EPOCH,
            pid=PID,
            rid=RID,
            action=0,
            request_digest="ab" * 32,
            allowed=True,
            reason=0,
            session_id=b"s" * 16,
            request_id=b"q" * 16,
            policy_version=3,
            revocation_version=2,
            timestamp=100,
        )


def test_complete_token_claims_are_signed(env):
    session, authorizer, resource, _ = make_access_env(env)
    request = access_request(session)
    token, *_ = authorizer.authorize(session, RID, 0, request)

    changed_claims = replace(
        token.claims,
        gateway_epoch=token.claims.gateway_epoch + 1,
    )
    forged = AuthorizationToken(
        changed_claims,
        token.signature,
    )

    with pytest.raises(PermissionError, match="signature"):
        resource.enforce(forged, 0, request)
