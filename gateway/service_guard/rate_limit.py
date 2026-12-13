"""A service and session scoped token bucket, updated atomically in Redis."""

from datetime import datetime
from uuid import UUID

from redis.asyncio import Redis

SCALE = 1000
BURST = 4
REFILL_UNITS_PER_MS = 2

TOKEN_BUCKET = """
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local ttl = math.min(tonumber(ARGV[1]) - now, 60000)
if ttl <= 0 then return 0 end

local cost = tonumber(ARGV[2])
local capacity = tonumber(ARGV[3])
local refill = tonumber(ARGV[4])
local saved = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens = tonumber(saved[1]) or capacity
local last = tonumber(saved[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now - last) * refill)

local retry = 0
if tokens >= cost then
    tokens = tokens - cost
else
    retry = math.ceil((cost - tokens) / refill)
end
redis.call('HSET', KEYS[1], 'tokens', tokens, 'at', math.max(now, last))
redis.call('PEXPIRE', KEYS[1], ttl)
return retry
"""


async def check(
    redis: Redis, service_id: str, control_id: UUID, session_id: UUID, expires_at: datetime
) -> int:
    key = f"guard:rate:{service_id}:{control_id}:{session_id}"
    retry_ms = await redis.eval(
        TOKEN_BUCKET, 1, key, int(expires_at.timestamp() * 1000), SCALE, BURST * SCALE,
        REFILL_UNITS_PER_MS,
    )
    return (retry_ms + 999) // 1000
