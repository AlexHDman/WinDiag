"""Local email-recovery contract fixtures. No network, real accounts or SMTP."""
import hashlib
import hmac
import secrets
import unittest
from dataclasses import dataclass


@dataclass
class Challenge:
    owner: str
    destination: str
    client_nonce: str
    expires: int
    digest: bytes
    remaining: int = 5
    used: bool = False


class LocalRecovery:
    """In-memory service double for a verified enrollment and one-use codes."""

    def __init__(self):
        self.verified = {}
        self.challenges = {}
        self.last_request = {}
        self.outbox = []
        self.online = True
        self._key = secrets.token_bytes(32)

    def _digest(self, challenge, owner, client_nonce, code):
        payload = "\\0".join((challenge, owner, client_nonce, code)).encode()
        return hmac.digest(self._key, payload, hashlib.sha256)

    def request(self, owner, nonce, now):
        if not self.online:
            return "offline", None
        destination = self.verified.get(owner)
        if not destination:
            return "not_enrolled", None
        if now < self.last_request.get(owner, now - 60) + 60:
            return "retry_later", None
        challenge = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(1_000_000):06}"
        self.challenges[challenge] = Challenge(
            owner, destination, nonce, now + 600, self._digest(challenge, owner, nonce, code)
        )
        self.last_request[owner] = now
        self.outbox.append((destination, code))
        return "accepted", challenge

    def confirm(self, identifier, owner, nonce, code, now):
        if not self.online:
            return "offline"
        challenge = self.challenges.get(identifier)
        if not challenge or owner != challenge.owner or nonce != challenge.client_nonce:
            return "invalid"
        if self.verified.get(owner) != challenge.destination or challenge.used:
            return "invalid"
        if now >= challenge.expires:
            return "expired"
        if challenge.remaining <= 0:
            return "locked"
        if not hmac.compare_digest(challenge.digest, self._digest(identifier, owner, nonce, code)):
            challenge.remaining -= 1
            return "invalid"
        challenge.used = True
        return "verified"


class RecoveryContractTest(unittest.TestCase):
    def setUp(self):
        self.service = LocalRecovery()
        self.owner, self.nonce = "fixture-owner", "fixture-request-nonce"
        self.service.verified[self.owner] = "owner@example.invalid"

    def request(self):
        status, challenge = self.service.request(self.owner, self.nonce, 100)
        self.assertEqual(status, "accepted")
        return challenge, self.service.outbox[-1][1]

    def test_offline_and_unenrolled_have_no_delivery(self):
        self.assertEqual(self.service.request("unknown", self.nonce, 0), ("not_enrolled", None))
        self.service.online = False
        self.assertEqual(self.service.request(self.owner, self.nonce, 0), ("offline", None))
        self.assertEqual(self.service.outbox, [])

    def test_code_binds_owner_nonce_and_is_consumed_once(self):
        challenge, code = self.request()
        self.assertEqual(self.service.confirm(challenge, "wrong", self.nonce, code, 101), "invalid")
        self.assertEqual(self.service.confirm(challenge, self.owner, "wrong", code, 101), "invalid")
        self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, code, 101), "verified")
        self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, code, 102), "invalid")

    def test_expiry_and_delivery_rate_limit(self):
        challenge, code = self.request()
        self.assertEqual(self.service.request(self.owner, self.nonce, 159), ("retry_later", None))
        self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, code, 700), "expired")
        self.assertEqual(len(self.service.outbox), 1)

    def test_attempts_and_revoked_enrollment(self):
        challenge, code = self.request()
        for _ in range(5):
            self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, "bad", 101), "invalid")
        self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, code, 102), "locked")
        del self.service.verified[self.owner]
        self.assertEqual(self.service.confirm(challenge, self.owner, self.nonce, code, 103), "invalid")


if __name__ == "__main__":
    unittest.main()
