"""Off-chain proof-of-possession gate used before owner submits registration."""
from dataclasses import dataclass
import os, time
from auth_ecc import _pack, sign, verify

ENROLL_LABEL=b"IIOT-ENROLL-v1"

@dataclass(frozen=True)
class EnrollmentRequest:
    pid: bytes; public_key: bytes; domain: bytes; role: bytes; trust_level: int
    challenge: bytes; expires_at: int; signature: bytes

@dataclass(frozen=True)
class RegistrationApproval:
    pid: bytes; public_key: bytes; domain: bytes; role: bytes; trust_level: int

def enrollment_message(pid, public_key, domain, role, trust_level, challenge, expires_at):
    return _pack(ENROLL_LABEL,pid,public_key,domain,role,bytes([trust_level]),challenge,expires_at.to_bytes(8,"big"))

def create_enrollment_request(sk,pid,public_key,domain,role,trust_level,challenge,expires_at):
    msg=enrollment_message(pid,public_key,domain,role,trust_level,challenge,expires_at)
    return EnrollmentRequest(pid,public_key,domain,role,trust_level,challenge,expires_at,sign(sk,msg))

class EnrollmentAuthority:
    def __init__(self,clock=time.time,ttl_seconds=120):
        self.clock,self.ttl_seconds=clock,ttl_seconds; self._challenges={}
    def issue_challenge(self,pid):
        c=os.urandom(32); self._challenges[pid]=(c,int(self.clock())+self.ttl_seconds); return c,self._challenges[pid][1]
    def approve(self,req):
        expected=self._challenges.pop(req.pid,None)
        if expected is None or expected!=(req.challenge,req.expires_at): raise ValueError("unknown or reused enrollment challenge")
        if int(self.clock())>req.expires_at: raise ValueError("expired enrollment challenge")
        if not (0<=req.trust_level<=255): raise ValueError("invalid trust level")
        msg=enrollment_message(req.pid,req.public_key,req.domain,req.role,req.trust_level,req.challenge,req.expires_at)
        if not verify(req.public_key,req.signature,msg): raise ValueError("device proof of possession failed")
        return RegistrationApproval(req.pid,req.public_key,req.domain,req.role,req.trust_level)
