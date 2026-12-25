"""Per-user Graph token cache in Redis, encrypted with AES-256-GCM.

* Key: hash of ``tid + oid + scopes``; the plain ``oid`` never appears in Redis.
* The Redis key is bound to the ciphertext as associated data, so an entry
  copied to another user's key fails authentication instead of decrypting.
* Several keys may be configured for rotation: the first encrypts, all decrypt.
* TTL is shorter than the token lifetime (``skew`` seconds before ``exp``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)

_VERSION = b"\x01"
_KID_LEN = 4
_NONCE_LEN = 12


@dataclass(frozen=True)
class CachedToken:
    access_token: str
    expires_on: int


class RedisBreaker:
    """Shared by token cache and rate limiter: after a Redis failure, Redis is
    skipped for ``open_seconds`` (callers use their instance-local fallback),
    so a hanging Redis does not add its timeout to every tool call."""

    def __init__(self, open_seconds: float = 5.0, degraded_window: float = 60.0):
        self._open_seconds = open_seconds
        self._degraded_window = degraded_window
        self._last_error = float("-inf")

    def allow(self) -> bool:
        return time.monotonic() - self._last_error >= self._open_seconds

    def failure(self) -> None:
        self._last_error = time.monotonic()

    def degraded(self) -> bool:
        return time.monotonic() - self._last_error < self._degraded_window


def cache_key(tid: str, oid: str, scopes: Iterable[str], prefix: str = "mcp:obo:v1:") -> str:
    material = "|".join([tid.lower(), oid.lower(), " ".join(sorted(s.lower() for s in scopes))])
    return prefix + hashlib.sha256(material.encode()).hexdigest()


class EncryptedTokenCache:
    def __init__(self, redis: Redis, keys: list[bytes], breaker: RedisBreaker | None = None):
        if not keys:
            raise ValueError("at least one encryption key is required")
        self._redis = redis
        self.breaker = breaker or RedisBreaker()
        self._keys = [(hashlib.sha256(k).digest()[:_KID_LEN], AESGCM(k)) for k in keys]

    def _encrypt(self, redis_key: str, plaintext: bytes) -> bytes:
        kid, aead = self._keys[0]
        nonce = os.urandom(_NONCE_LEN)
        return _VERSION + kid + nonce + aead.encrypt(nonce, plaintext, redis_key.encode())

    def _decrypt(self, redis_key: str, blob: bytes) -> bytes | None:
        if len(blob) < 1 + _KID_LEN + _NONCE_LEN + 16 or blob[:1] != _VERSION:
            return None
        kid = blob[1:1 + _KID_LEN]
        nonce = blob[1 + _KID_LEN:1 + _KID_LEN + _NONCE_LEN]
        ciphertext = blob[1 + _KID_LEN + _NONCE_LEN:]
        for candidate_kid, aead in self._keys:
            if candidate_kid != kid:
                continue
            try:
                return aead.decrypt(nonce, ciphertext, redis_key.encode())
            except InvalidTag:
                return None
        return None

    async def get(self, redis_key: str) -> CachedToken | None:
        if not self.breaker.allow():
            return None
        try:
            blob = await self._redis.get(redis_key)
        except RedisError as exc:
            self.breaker.failure()
            logger.warning("token cache read failed: %s", type(exc).__name__)
            return None
        if not blob:
            return None
        plaintext = self._decrypt(redis_key, blob)
        if plaintext is None:
            return None
        try:
            data = json.loads(plaintext)
            token = CachedToken(str(data["access_token"]), int(data["expires_on"]))
        except (ValueError, KeyError, TypeError):
            return None
        if token.expires_on <= time.time():
            return None
        return token

    async def set(self, redis_key: str, token: CachedToken, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        plaintext = json.dumps(
            {"access_token": token.access_token, "expires_on": token.expires_on}
        ).encode()
        if not self.breaker.allow():
            return
        try:
            await self._redis.set(redis_key, self._encrypt(redis_key, plaintext), ex=ttl_seconds)
        except RedisError as exc:
            self.breaker.failure()
            logger.warning("token cache write failed: %s", type(exc).__name__)

    def degraded(self) -> bool:
        """True if Redis failed recently (callers fall back locally)."""
        return self.breaker.degraded()

    async def delete(self, redis_key: str) -> None:
        if not self.breaker.allow():
            return
        try:
            await self._redis.delete(redis_key)
        except RedisError as exc:
            self.breaker.failure()
            logger.warning("token cache delete failed: %s", type(exc).__name__)
