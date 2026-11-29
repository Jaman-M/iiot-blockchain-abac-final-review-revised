"""Mutually authenticated, key-separated ephemeral-ECDH protocol."""

from __future__ import annotations

from dataclasses import dataclass
import os
import struct
import time
from typing import Callable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand


CURVE = ec.SECP256R1()
NONCE_SIZE = 32
SESSION_ID_SIZE = 16
MAX_SEQUENCE = (1 << 32) - 1

PROTOCOL_LABEL = b"IIOT-ABAC-AKE-v4"

DEVICE_ROLE = b"device"
GATEWAY_ROLE = b"gateway"
D2G_DIRECTION = b"D2G"
G2D_DIRECTION = b"G2D"


def gen_keypair():
    """Generate a P-256 private key and its uncompressed public point."""
    private_key = ec.generate_private_key(CURVE)
    return private_key, public_key_bytes(private_key.public_key())


def public_key_bytes(public_key):
    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def load_public_key(encoded_point: bytes):
    """Decode and validate a peer P-256 point."""
    if len(encoded_point) != 65:
        raise ValueError("invalid P-256 public key length")
    return ec.EllipticCurvePublicKey.from_encoded_point(
        CURVE,
        encoded_point,
    )


def sign(private_key, message: bytes) -> bytes:
    return private_key.sign(
        message,
        ec.ECDSA(hashes.SHA256()),
    )


def verify(public_key_bytes_value: bytes, signature: bytes, message: bytes) -> bool:
    try:
        public_key = load_public_key(public_key_bytes_value)
        public_key.verify(
            signature,
            message,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def _pack(*parts: bytes) -> bytes:
    """Unambiguous four-byte length-prefixed encoding."""
    return b"".join(
        struct.pack(">I", len(part)) + part
        for part in parts
    )


def _u64(value: int) -> bytes:
    if not 0 <= value < (1 << 64):
        raise ValueError("uint64 value out of range")
    return struct.pack(">Q", value)


def _u32(value: int) -> bytes:
    if not 0 <= value <= MAX_SEQUENCE:
        raise ValueError("sequence number out of range")
    return struct.pack(">I", value)


def hash_bytes(value: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(value)
    return digest.finalize()


def transcript_bytes(
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    device_nonce: bytes,
    gateway_nonce: bytes,
    device_ephemeral_pk: bytes,
    gateway_ephemeral_pk: bytes,
    issued_at: int,
    revocation_version: int,
    gateway_epoch: int,
) -> bytes:
    """Canonical transcript signed by both protocol peers."""
    return _pack(
        PROTOCOL_LABEL,
        pid,
        gateway_id,
        session_id,
        device_nonce,
        gateway_nonce,
        device_ephemeral_pk,
        gateway_ephemeral_pk,
        _u64(issued_at),
        _u64(revocation_version),
        _u64(gateway_epoch),
    )


def transcript_hash(transcript: bytes) -> bytes:
    return hash_bytes(transcript)


def _hkdf_extract(salt: bytes, secret: bytes) -> bytes:
    extractor = hmac.HMAC(salt, hashes.SHA256())
    extractor.update(secret)
    return extractor.finalize()


def _hkdf_expand(prk: bytes, label: bytes, transcript_digest: bytes) -> bytes:
    info = _pack(PROTOCOL_LABEL, label, transcript_digest)
    return HKDFExpand(
        algorithm=hashes.SHA256(),
        length=32,
        info=info,
    ).derive(prk)


@dataclass(frozen=True)
class SessionKeys:
    """Independent keys for confirmation and both application directions."""

    device_confirmation: bytes
    gateway_confirmation: bytes
    device_to_gateway: bytes
    gateway_to_device: bytes


def derive_session_keys(secret: bytes, transcript: bytes) -> SessionKeys:
    transcript_digest = transcript_hash(transcript)
    prk = _hkdf_extract(transcript_digest, secret)

    return SessionKeys(
        device_confirmation=_hkdf_expand(
            prk,
            b"conf-D",
            transcript_digest,
        ),
        gateway_confirmation=_hkdf_expand(
            prk,
            b"conf-G",
            transcript_digest,
        ),
        device_to_gateway=_hkdf_expand(
            prk,
            b"app-D2G",
            transcript_digest,
        ),
        gateway_to_device=_hkdf_expand(
            prk,
            b"app-G2D",
            transcript_digest,
        ),
    )


def _confirmation_nonce(role: bytes, session_id: bytes) -> bytes:
    return hash_bytes(
        _pack(PROTOCOL_LABEL, b"nonce-conf-" + role, session_id)
    )[:12]


def _confirmation_aad(
    role: bytes,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    transcript: bytes,
    revocation_version: int,
    gateway_epoch: int,
) -> bytes:
    return _pack(
        PROTOCOL_LABEL,
        b"confirm-" + role,
        pid,
        gateway_id,
        session_id,
        transcript_hash(transcript),
        _u64(revocation_version),
        _u64(gateway_epoch),
    )


def confirmation_tag(
    key: bytes,
    role: bytes,
    *,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    transcript: bytes,
    revocation_version: int,
    gateway_epoch: int,
) -> bytes:
    """Return the AES-GCM tag for an empty confirmation plaintext."""
    return AESGCM(key).encrypt(
        _confirmation_nonce(role, session_id),
        b"",
        _confirmation_aad(
            role,
            pid,
            gateway_id,
            session_id,
            transcript,
            revocation_version,
            gateway_epoch,
        ),
    )


def verify_confirmation(
    key: bytes,
    role: bytes,
    tag: bytes,
    *,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    transcript: bytes,
    revocation_version: int,
    gateway_epoch: int,
) -> bool:
    try:
        plaintext = AESGCM(key).decrypt(
            _confirmation_nonce(role, session_id),
            tag,
            _confirmation_aad(
                role,
                pid,
                gateway_id,
                session_id,
                transcript,
                revocation_version,
                gateway_epoch,
            ),
        )
        return plaintext == b""
    except InvalidTag:
        return False


def _application_nonce(
    direction: bytes,
    session_id: bytes,
    sequence: int,
) -> bytes:
    prefix = hash_bytes(
        _pack(PROTOCOL_LABEL, b"nonce-" + direction, session_id)
    )[:8]
    return prefix + _u32(sequence)


def _application_aad(
    direction: bytes,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    sequence: int,
    revocation_version: int,
    gateway_epoch: int,
) -> bytes:
    return _pack(
        PROTOCOL_LABEL,
        b"app-" + direction,
        pid,
        gateway_id,
        session_id,
        _u32(sequence),
        _u64(revocation_version),
        _u64(gateway_epoch),
    )


def encrypt_message(
    key: bytes,
    *,
    direction: bytes,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    sequence: int,
    revocation_version: int,
    gateway_epoch: int,
    plaintext: bytes,
) -> bytes:
    if sequence == MAX_SEQUENCE:
        raise OverflowError("session sequence exhausted; rekey required")

    return AESGCM(key).encrypt(
        _application_nonce(direction, session_id, sequence),
        plaintext,
        _application_aad(
            direction,
            pid,
            gateway_id,
            session_id,
            sequence,
            revocation_version,
            gateway_epoch,
        ),
    )


def decrypt_message(
    key: bytes,
    *,
    direction: bytes,
    pid: bytes,
    gateway_id: bytes,
    session_id: bytes,
    sequence: int,
    revocation_version: int,
    gateway_epoch: int,
    ciphertext: bytes,
) -> bytes:
    if sequence == MAX_SEQUENCE:
        raise OverflowError("session sequence exhausted; rekey required")

    return AESGCM(key).decrypt(
        _application_nonce(direction, session_id, sequence),
        ciphertext,
        _application_aad(
            direction,
            pid,
            gateway_id,
            session_id,
            sequence,
            revocation_version,
            gateway_epoch,
        ),
    )


@dataclass(frozen=True)
class DeviceHello:
    pid: bytes
    gateway_id: bytes
    session_id: bytes
    device_nonce: bytes
    device_ephemeral_pk: bytes
    issued_at: int


@dataclass(frozen=True)
class GatewayResponse:
    gateway_nonce: bytes
    gateway_ephemeral_pk: bytes
    revocation_version: int
    gateway_epoch: int
    signature: bytes


@dataclass(frozen=True)
class DeviceFinish:
    signature: bytes
    confirmation: bytes


@dataclass(frozen=True)
class GatewayFinish:
    confirmation: bytes


@dataclass
class EstablishedSession:
    session_id: bytes
    send_key: bytes
    receive_key: bytes
    transcript: bytes
    pid: bytes
    gateway_id: bytes
    revocation_version: int
    gateway_epoch: int
    send_direction: bytes
    receive_direction: bytes
    send_sequence: int = 0
    receive_sequence: int = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        ciphertext = encrypt_message(
            self.send_key,
            direction=self.send_direction,
            pid=self.pid,
            gateway_id=self.gateway_id,
            session_id=self.session_id,
            sequence=self.send_sequence,
            revocation_version=self.revocation_version,
            gateway_epoch=self.gateway_epoch,
            plaintext=plaintext,
        )
        self.send_sequence += 1
        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        plaintext = decrypt_message(
            self.receive_key,
            direction=self.receive_direction,
            pid=self.pid,
            gateway_id=self.gateway_id,
            session_id=self.session_id,
            sequence=self.receive_sequence,
            revocation_version=self.revocation_version,
            gateway_epoch=self.gateway_epoch,
            ciphertext=ciphertext,
        )
        self.receive_sequence += 1
        return plaintext


class DeviceClient:
    def __init__(
        self,
        pid,
        signing_sk,
        gateway_id,
        trusted_gateway_pk,
        *,
        trusted_gateway_epoch=1,
        clock=time.time,
    ):
        self.pid = pid
        self.signing_sk = signing_sk
        self.gateway_id = gateway_id
        self.trusted_gateway_pk = trusted_gateway_pk
        self.trusted_gateway_epoch = trusted_gateway_epoch
        self.clock = clock
        self._pending = None
        self._awaiting_confirmation = None

    def begin(self):
        ephemeral_sk, ephemeral_pk = gen_keypair()
        hello = DeviceHello(
            self.pid,
            self.gateway_id,
            os.urandom(SESSION_ID_SIZE),
            os.urandom(NONCE_SIZE),
            ephemeral_pk,
            int(self.clock()),
        )
        self._pending = (hello, ephemeral_sk)
        return hello

    def finish(self, response):
        if self._pending is None:
            raise ValueError("no pending handshake")

        hello, ephemeral_sk = self._pending

        if response.gateway_epoch != self.trusted_gateway_epoch:
            self._pending = None
            raise PermissionError("untrusted gateway key epoch")

        transcript = transcript_bytes(
            hello.pid,
            hello.gateway_id,
            hello.session_id,
            hello.device_nonce,
            response.gateway_nonce,
            hello.device_ephemeral_pk,
            response.gateway_ephemeral_pk,
            hello.issued_at,
            response.revocation_version,
            response.gateway_epoch,
        )

        if not verify(
            self.trusted_gateway_pk,
            response.signature,
            transcript,
        ):
            self._pending = None
            raise InvalidSignature("gateway authentication failed")

        try:
            peer_key = load_public_key(response.gateway_ephemeral_pk)
            shared_secret = ephemeral_sk.exchange(ec.ECDH(), peer_key)
        except ValueError:
            self._pending = None
            raise

        keys = derive_session_keys(shared_secret, transcript)
        device_tag = confirmation_tag(
            keys.device_confirmation,
            DEVICE_ROLE,
            pid=hello.pid,
            gateway_id=hello.gateway_id,
            session_id=hello.session_id,
            transcript=transcript,
            revocation_version=response.revocation_version,
            gateway_epoch=response.gateway_epoch,
        )

        finish = DeviceFinish(
            sign(self.signing_sk, transcript),
            device_tag,
        )

        self._pending = None
        self._awaiting_confirmation = (
            hello,
            keys,
            transcript,
            response.revocation_version,
            response.gateway_epoch,
        )
        return finish

    def confirm_gateway(self, gateway_finish):
        if self._awaiting_confirmation is None:
            raise ValueError("no pending gateway confirmation")

        (
            hello,
            keys,
            transcript,
            revocation_version,
            gateway_epoch,
        ) = self._awaiting_confirmation

        valid = verify_confirmation(
            keys.gateway_confirmation,
            GATEWAY_ROLE,
            gateway_finish.confirmation,
            pid=hello.pid,
            gateway_id=hello.gateway_id,
            session_id=hello.session_id,
            transcript=transcript,
            revocation_version=revocation_version,
            gateway_epoch=gateway_epoch,
        )

        self._awaiting_confirmation = None
        if not valid:
            raise InvalidTag("gateway key confirmation failed")

        return EstablishedSession(
            session_id=hello.session_id,
            send_key=keys.device_to_gateway,
            receive_key=keys.gateway_to_device,
            transcript=transcript,
            pid=hello.pid,
            gateway_id=hello.gateway_id,
            revocation_version=revocation_version,
            gateway_epoch=gateway_epoch,
            send_direction=D2G_DIRECTION,
            receive_direction=G2D_DIRECTION,
        )


class GatewayServer:
    def __init__(
        self,
        gateway_id,
        signing_sk,
        device_lookup: Callable,
        *,
        gateway_epoch=1,
        clock=time.time,
        max_clock_skew=60,
    ):
        self.gateway_id = gateway_id
        self.signing_sk = signing_sk
        self.device_lookup = device_lookup
        self.gateway_epoch = gateway_epoch
        self.clock = clock
        self.max_clock_skew = max_clock_skew
        self._seen = set()
        self._pending = {}

    def respond(self, hello):
        if hello.gateway_id != self.gateway_id:
            raise ValueError("wrong gateway")
        if len(hello.session_id) != SESSION_ID_SIZE:
            raise ValueError("invalid session identifier")
        if len(hello.device_nonce) != NONCE_SIZE:
            raise ValueError("invalid device nonce")
        if hello.session_id in self._seen or hello.session_id in self._pending:
            raise ValueError("replayed session")
        if abs(int(self.clock()) - hello.issued_at) > self.max_clock_skew:
            raise ValueError("expired hello")

        record = self.device_lookup(hello.pid)
        if record is None:
            raise ValueError("unknown device")

        device_pk, active, revocation_version = record
        if not active:
            raise PermissionError("revoked device")

        peer_key = load_public_key(hello.device_ephemeral_pk)
        ephemeral_sk, ephemeral_pk = gen_keypair()
        gateway_nonce = os.urandom(NONCE_SIZE)

        transcript = transcript_bytes(
            hello.pid,
            hello.gateway_id,
            hello.session_id,
            hello.device_nonce,
            gateway_nonce,
            hello.device_ephemeral_pk,
            ephemeral_pk,
            hello.issued_at,
            revocation_version,
            self.gateway_epoch,
        )

        shared_secret = ephemeral_sk.exchange(ec.ECDH(), peer_key)
        keys = derive_session_keys(shared_secret, transcript)

        self._pending[hello.session_id] = (
            transcript,
            keys,
            device_pk,
            hello.pid,
            revocation_version,
        )

        return GatewayResponse(
            gateway_nonce,
            ephemeral_pk,
            revocation_version,
            self.gateway_epoch,
            sign(self.signing_sk, transcript),
        )

    def complete(self, session_id, finish):
        pending = self._pending.pop(session_id, None)
        if pending is None:
            raise ValueError("unknown or completed session")

        transcript, keys, device_pk, pid, revocation_version = pending

        if not verify(device_pk, finish.signature, transcript):
            raise InvalidSignature("device authentication failed")

        valid = verify_confirmation(
            keys.device_confirmation,
            DEVICE_ROLE,
            finish.confirmation,
            pid=pid,
            gateway_id=self.gateway_id,
            session_id=session_id,
            transcript=transcript,
            revocation_version=revocation_version,
            gateway_epoch=self.gateway_epoch,
        )
        if not valid:
            raise InvalidTag("device key confirmation failed")

        self._seen.add(session_id)
        gateway_finish = GatewayFinish(
            confirmation_tag(
                keys.gateway_confirmation,
                GATEWAY_ROLE,
                pid=pid,
                gateway_id=self.gateway_id,
                session_id=session_id,
                transcript=transcript,
                revocation_version=revocation_version,
                gateway_epoch=self.gateway_epoch,
            )
        )

        session = EstablishedSession(
            session_id=session_id,
            send_key=keys.gateway_to_device,
            receive_key=keys.device_to_gateway,
            transcript=transcript,
            pid=pid,
            gateway_id=self.gateway_id,
            revocation_version=revocation_version,
            gateway_epoch=self.gateway_epoch,
            send_direction=G2D_DIRECTION,
            receive_direction=D2G_DIRECTION,
        )
        return gateway_finish, session


def run_handshake(device, gateway):
    hello = device.begin()
    response = gateway.respond(hello)
    device_finish = device.finish(response)
    gateway_finish, gateway_session = gateway.complete(
        hello.session_id,
        device_finish,
    )
    device_session = device.confirm_gateway(gateway_finish)

    assert device_session.send_key == gateway_session.receive_key
    assert device_session.receive_key == gateway_session.send_key
    assert device_session.send_key != device_session.receive_key

    return device_session, gateway_session
