"""Per-user rate limit shared by all instances (fixed one-minute window in Redis)."""

from __future__ import annotations

import hashlib
import logging
import time

from redis.asyncio import Redis
from redis.exceptions import RedisError

from .errors import RateLimited
from .token_cache import RedisBreaker
from .observability import RATE_LIMITED

logger = logging.getLogger(__name__)


class UserRateLimiter:
    def __init__(self, redis: Redis, per_minute: int, breaker: RedisBreaker | None = None):
        self._redis = redis
        self._limit = per_minute
        self._breaker = breaker or RedisBreaker()
        self._local: dict[str, int] = {}
        self._local_minute = 0

    async def check(self, tid: str, oid: str) -> None:
        subject = hashlib.sha256(f"{tid}|{oid}".encode()).hexdigest()[:32]
        key = f"mcp:rl:v1:{subject}:{int(time.time() // 60)}"
        if not self._breaker.allow():
            count = self._local_count(subject)
        else:
            try:
                pipe = self._redis.pipeline()
                pipe.incr(key)
                pipe.expire(key, 120)
                count, _ = await pipe.execute()
            except RedisError as exc:
                # Redis down: limit per instance instead of not at all.
                self._breaker.failure()
                logger.warning("rate limiter falls back to instance-local: %s", type(exc).__name__)
                count = self._local_count(subject)
        if int(count) > self._limit:
            RATE_LIMITED.inc()
            raise RateLimited()

    def _local_count(self, subject: str) -> int:
        minute = int(time.time() // 60)
        if minute != self._local_minute:
            self._local, self._local_minute = {}, minute
        self._local[subject] = self._local.get(subject, 0) + 1
        return self._local[subject]
