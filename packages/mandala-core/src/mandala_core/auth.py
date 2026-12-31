"""HMAC-SHA256 callback signing, verification, and replay-resistant nonce stores."""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

SIG_HEADER = "X-Mandala-Signature"
TS_HEADER = "X-Mandala-Timestamp"
NONCE_HEADER = "X-Mandala-Nonce"

_SIG_PREFIX = "sha256="
_DELETE_EXPIRED_SQL = "DELETE FROM used_nonces WHERE expires_at < now()"
_INSERT_NONCE_SQL = (
    "INSERT INTO used_nonces (nonce, expires_at) VALUES (%s, %s) "
    "ON CONFLICT (nonce) DO NOTHING RETURNING nonce"
)


class NonceStore(Protocol):
    """Protocol for replay-protection nonce persistence."""

    async def record_if_unused(self, nonce: str, expires_at: datetime) -> bool:
        """Record `nonce` until `expires_at`; return True if fresh, False on replay."""
        ...


class _AsyncCursorProtocol(Protocol):
    async def execute(self, query: str, params: tuple[Any, ...] | None = None) -> Any: ...
    async def fetchone(self) -> tuple[Any, ...] | None: ...


class _AsyncConnectionProtocol(Protocol):
    def cursor(self) -> AbstractAsyncContextManager[_AsyncCursorProtocol]: ...
    def transaction(self) -> AbstractAsyncContextManager[Any]: ...


@runtime_checkable
class _AsyncPoolProtocol(Protocol):
    def connection(self) -> AbstractAsyncContextManager[_AsyncConnectionProtocol]: ...


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class InMemoryNonceStore:
    """Thread- and event-loop-safe in-memory nonce store with TTL pruning on insert."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._nonces: dict[str, datetime] = {}

    async def record_if_unused(self, nonce: str, expires_at: datetime) -> bool:
        if not nonce:
            return False
        now_utc = _to_utc(self._clock() if self._clock is not None else datetime.now(UTC))
        exp_utc = _to_utc(expires_at)
        with self._lock:
            expired_keys = [key for key, exp in self._nonces.items() if exp <= now_utc]
            for key in expired_keys:
                del self._nonces[key]
            if nonce in self._nonces:
                return False
            self._nonces[nonce] = exp_utc
            return True


ConnOrPool = (
    _AsyncConnectionProtocol
    | _AsyncPoolProtocol
    | Callable[[], AbstractAsyncContextManager[_AsyncConnectionProtocol]]
)


class PostgresNonceStore:
    """PostgreSQL-backed nonce store targeting `used_nonces` for restart-safe replay protection."""

    def __init__(self, conn_or_pool: ConnOrPool) -> None:
        self._target = conn_or_pool

    @asynccontextmanager
    async def _acquire(self) -> AsyncIterator[_AsyncConnectionProtocol]:
        if isinstance(self._target, _AsyncPoolProtocol):
            async with self._target.connection() as conn:
                yield conn
        elif callable(self._target):
            async with self._target() as conn:
                yield conn
        else:
            yield self._target

    async def record_if_unused(self, nonce: str, expires_at: datetime) -> bool:
        if not nonce:
            return False
        exp_utc = _to_utc(expires_at)
        async with self._acquire() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(_DELETE_EXPIRED_SQL)
            await cur.execute(_INSERT_NONCE_SQL, (nonce, exp_utc))
            row = await cur.fetchone()
            return row is not None


def _compute_signature(secret: bytes, timestamp: int, nonce: str, body: bytes) -> str:
    prefix = f"{timestamp}.{nonce}.".encode("ascii")
    digest = hmac.new(secret, prefix + body, hashlib.sha256).hexdigest()
    return f"{_SIG_PREFIX}{digest}"


def sign_callback(secret: bytes, timestamp: int, nonce: str, body: bytes) -> dict[str, str]:
    """Sign a callback body with HMAC-SHA256 and return mandatory auth headers."""
    signature = _compute_signature(secret, timestamp, nonce, body)
    return {
        SIG_HEADER: signature,
        TS_HEADER: str(timestamp),
        NONCE_HEADER: nonce,
    }


async def verify_callback(
    headers: Mapping[str, str],
    body: bytes,
    secret: bytes,
    nonce_store: NonceStore,
    max_skew_sec: int = 300,
    now: int | None = None,
) -> bool:
    """Verify callback HMAC signature, timestamp skew, and nonce uniqueness without raising."""
    if not secret or max_skew_sec < 0:
        return False

    lower_headers: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            return False
        lower_headers[key.lower()] = value

    sig = lower_headers.get(SIG_HEADER.lower())
    ts_raw = lower_headers.get(TS_HEADER.lower())
    nonce = lower_headers.get(NONCE_HEADER.lower())
    if not sig or not ts_raw or not nonce:
        return False
    if not sig.startswith(_SIG_PREFIX) or not sig.isascii():
        return False
    if len(sig) != len(_SIG_PREFIX) + 64:
        return False
    if any(ch.isspace() for ch in nonce):
        return False

    try:
        ts = int(ts_raw.strip())
    except ValueError:
        return False

    current = int(time.time()) if now is None else now
    if abs(current - ts) > max_skew_sec:
        return False

    try:
        expected_sig = _compute_signature(secret, ts, nonce, body)
    except UnicodeEncodeError:
        return False

    # Verify signature BEFORE consuming the nonce so forged requests cannot burn valid nonces.
    if not hmac.compare_digest(sig, expected_sig):
        return False

    expires_at = datetime.fromtimestamp(max(current, ts) + max_skew_sec + 1, tz=UTC)
    return await nonce_store.record_if_unused(nonce, expires_at)
