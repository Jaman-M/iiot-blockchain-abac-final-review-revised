"""Scoped authorization tokens, enforcement, and verifiable audit records."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
import time

from auth_ecc import sign, verify


TOKEN_LABEL = "IIOT-AUTHZ-v2"
AUDIT_LABEL = "IIOT-AUDIT-v2"


def canonical_json(value):
    """Return a deterministic byte representation for signatures and hashes."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()


def protected_request_digest(request_payload):
    """Hash the exact canonical request bytes authorized for execution."""
    if not isinstance(request_payload, bytes) or not request_payload:
        raise ValueError("protected request payload must be non-empty bytes")
    return hashlib.sha256(request_payload).hexdigest()


@dataclass(frozen=True)
class AuthorizationClaims:
    label: str
    issuer_gateway_id: str
    gateway_epoch: int
    pid: str
    rid: str
    action: int
    session_id: str
    request_digest: str
    request_id: str
    policy_version: int
    revocation_version: int
    issued_at: int
    expires_at: int


@dataclass(frozen=True)
class AuthorizationToken:
    claims: AuthorizationClaims
    signature: bytes


class GatewayAuthorizer:
    def __init__(
        self,
        signing_sk,
        gateway_id,
        gateway_epoch,
        decision_callback,
        status_callback,
        *,
        clock=time.time,
        token_ttl=30,
    ):
        if gateway_epoch < 1:
            raise ValueError("gateway epoch must be positive")
        if token_ttl <= 0:
            raise ValueError("token TTL must be positive")

        self.signing_sk = signing_sk
        self.gateway_id = gateway_id
        self.gateway_epoch = gateway_epoch
        self.decision_callback = decision_callback
        self.status_callback = status_callback
        self.clock = clock
        self.token_ttl = token_ttl

    def authorize(self, session, rid, action, request_payload):
        if session.gateway_id != self.gateway_id:
            raise PermissionError("session belongs to another gateway")
        if session.gateway_epoch != self.gateway_epoch:
            raise PermissionError("stale gateway key epoch")

        active, current_revocation_version = self.status_callback(
            session.pid
        )

        if (
            not active
            or current_revocation_version
            != session.revocation_version
        ):
            raise PermissionError("session revoked")

        (
            allowed,
            reason,
            policy_version,
            policy_valid_until,
        ) = self.decision_callback(
            session.pid,
            rid,
            action,
        )

        if policy_version < 1:
            raise ValueError("invalid policy version")

        request_id = os.urandom(16)
        now = int(self.clock())
        request_digest = protected_request_digest(request_payload)

        # A denial is auditable but never produces an executable token.
        if not allowed:
            return None, request_id, reason, policy_version

        if policy_valid_until <= now:
            raise PermissionError("policy window expired")

        claims = AuthorizationClaims(
            label=TOKEN_LABEL,
            issuer_gateway_id=self.gateway_id.hex(),
            gateway_epoch=self.gateway_epoch,
            pid=session.pid.hex(),
            rid=rid.hex(),
            action=action,
            session_id=session.session_id.hex(),
            request_digest=request_digest,
            request_id=request_id.hex(),
            policy_version=policy_version,
            revocation_version=current_revocation_version,
            issued_at=now,
            expires_at=min(now + self.token_ttl, policy_valid_until),
        )

        body = canonical_json(asdict(claims))
        signature = sign(self.signing_sk, body)

        return (
            AuthorizationToken(claims, signature),
            request_id,
            reason,
            policy_version,
        )


class ResourceServer:
    def __init__(
        self,
        rid,
        trusted_gateway_id,
        trusted_gateway_epoch,
        trusted_gateway_pk,
        status_callback,
        policy_version_callback,
        gateway_status_callback,
        *,
        clock=time.time,
        max_clock_skew=60,
    ):
        if trusted_gateway_epoch < 1:
            raise ValueError("gateway epoch must be positive")
        if max_clock_skew < 0:
            raise ValueError("clock skew cannot be negative")

        self.rid = rid
        self.trusted_gateway_id = trusted_gateway_id
        self.trusted_gateway_epoch = trusted_gateway_epoch
        self.trusted_gateway_pk = trusted_gateway_pk
        self.status_callback = status_callback
        self.policy_version_callback = policy_version_callback
        self.gateway_status_callback = gateway_status_callback
        self.clock = clock
        self.max_clock_skew = max_clock_skew

        # request_id -> retention deadline
        self._used = {}

    def _purge_replay_cache(self, now):
        expired = [
            request_id
            for request_id, retain_until in self._used.items()
            if retain_until < now
        ]
        for request_id in expired:
            del self._used[request_id]

    def enforce(self, token, expected_action, request_payload):
        claims = token.claims
        body = canonical_json(asdict(claims))

        if not verify(
            self.trusted_gateway_pk,
            token.signature,
            body,
        ):
            raise PermissionError("invalid authorization signature")

        if claims.label != TOKEN_LABEL:
            raise PermissionError("invalid authorization label")

        if claims.issuer_gateway_id != self.trusted_gateway_id.hex():
            raise PermissionError("untrusted token issuer")

        gateway_active, current_gateway_epoch = (
            self.gateway_status_callback(self.trusted_gateway_id)
        )
        if not gateway_active:
            raise PermissionError("gateway withdrawn")
        if (
            claims.gateway_epoch != self.trusted_gateway_epoch
            or claims.gateway_epoch != current_gateway_epoch
        ):
            raise PermissionError("withdrawn gateway key epoch")

        if (
            bytes.fromhex(claims.rid) != self.rid
            or claims.action != expected_action
        ):
            raise PermissionError("token scope mismatch")

        actual_digest = protected_request_digest(request_payload)
        if not hmac.compare_digest(
            claims.request_digest,
            actual_digest,
        ):
            raise PermissionError("protected request mismatch")

        now = int(self.clock())
        if claims.issued_at > now + self.max_clock_skew:
            raise PermissionError("token issued in the future")
        if now > claims.expires_at:
            raise PermissionError("expired authorization token")
        if claims.expires_at <= claims.issued_at:
            raise PermissionError("invalid authorization lifetime")

        self._purge_replay_cache(now)
        if claims.request_id in self._used:
            raise PermissionError("replayed authorization token")

        active, current_revocation_version = self.status_callback(
            bytes.fromhex(claims.pid)
        )
        if (
            not active
            or current_revocation_version
            != claims.revocation_version
        ):
            raise PermissionError("device revoked")

        current_policy_version = self.policy_version_callback()
        if current_policy_version != claims.policy_version:
            raise PermissionError("stale policy version")

        # Keep replay state through expiry plus the accepted clock-skew window.
        self._used[claims.request_id] = (
            claims.expires_at + self.max_clock_skew
        )
        return True


class AuditStore:
    def __init__(self):
        # Complete records remain off chain and are indexed by request ID.
        self.records = {}

    def create(
        self,
        *,
        gateway_id,
        gateway_epoch,
        pid,
        rid,
        action,
        request_digest,
        allowed,
        reason,
        session_id,
        request_id,
        policy_version,
        revocation_version,
        timestamp=None,
    ):
        if request_id.hex() in self.records:
            raise ValueError("duplicate off-chain audit request ID")

        record = {
            "label": AUDIT_LABEL,
            "gateway_id": gateway_id.hex(),
            "gateway_epoch": gateway_epoch,
            "pid": pid.hex(),
            "rid": rid.hex(),
            "action": action,
            "request_digest": request_digest,
            "allowed": allowed,
            "reason": reason,
            "session_id": session_id.hex(),
            "request_id": request_id.hex(),
            "policy_version": policy_version,
            "revocation_version": revocation_version,
            "timestamp": int(
                time.time() if timestamp is None else timestamp
            ),
        }

        body = canonical_json(record)
        digest = hashlib.sha256(body).digest()

        self.records[request_id.hex()] = record
        return record, digest

    @staticmethod
    def verify(record, on_chain_hash):
        calculated_hash = hashlib.sha256(
            canonical_json(record)
        ).digest()
        return calculated_hash == on_chain_hash
