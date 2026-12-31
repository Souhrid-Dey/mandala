"""Per-(provider, scope) quota circuit breakers with reservation, refund, and failover."""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Protocol, runtime_checkable
from uuid import uuid4

from mandala_core.contracts import QuotaScope

logger = logging.getLogger(__name__)

WARNING_THRESHOLD = 0.80
HARD_PAUSE_THRESHOLD = 0.95

_SELECT_USAGE_SQL = (
    "SELECT requests, tokens FROM quota_usage "
    "WHERE bucket_date = %s AND provider = %s AND scope = %s"
)
# Apply GREATEST(0, ...) separately on INSERT values and DO UPDATE deltas so a negative refund
# updates existing rows downward (clamped at 0) while a refund on an absent row never inserts < 0.
_UPSERT_USAGE_SQL = (
    "INSERT INTO quota_usage (bucket_date, provider, scope, requests, tokens) "
    "VALUES (%s, %s, %s, GREATEST(0, %s), GREATEST(0, %s)) "
    "ON CONFLICT (bucket_date, provider, scope) DO UPDATE SET "
    "requests = GREATEST(0, quota_usage.requests + %s), "
    "tokens = GREATEST(0, quota_usage.tokens + %s) "
    "RETURNING requests, tokens"
)


class QuotaExhaustedError(Exception):
    """Raised when a (provider, scope) quota reaches or exceeds the hard pause threshold."""

    def __init__(self, provider: str, scope: QuotaScope, utilization: float) -> None:
        self.provider = provider
        self.scope = scope
        self.utilization = utilization
        super().__init__(
            f"Quota exhausted for provider={provider!r} scope={scope!r} "
            f"(utilization={utilization:.2%})."
        )


@dataclass(frozen=True)
class ProviderLimits:
    """Daily request and token ceilings for a single (provider, scope) bucket."""

    daily_requests: int
    daily_tokens: int

    def __post_init__(self) -> None:
        if self.daily_requests < 0 or self.daily_tokens < 0:
            raise ValueError("Quota limits must be non-negative.")


DEFAULT_LIMITS: dict[tuple[str, QuotaScope], ProviderLimits] = {
    ("gemini", "owner"): ProviderLimits(daily_requests=1_000, daily_tokens=1_000_000),
    ("gemini", "public_demo"): ProviderLimits(daily_requests=100, daily_tokens=100_000),
    ("groq", "owner"): ProviderLimits(daily_requests=1_000, daily_tokens=500_000),
    ("groq", "public_demo"): ProviderLimits(daily_requests=100, daily_tokens=50_000),
    ("nvidia", "owner"): ProviderLimits(daily_requests=500, daily_tokens=500_000),
    ("nvidia", "public_demo"): ProviderLimits(daily_requests=50, daily_tokens=50_000),
    ("cloudflare", "owner"): ProviderLimits(daily_requests=500, daily_tokens=200_000),
    ("cloudflare", "public_demo"): ProviderLimits(daily_requests=50, daily_tokens=20_000),
    ("openrouter", "owner"): ProviderLimits(daily_requests=200, daily_tokens=200_000),
    ("openrouter", "public_demo"): ProviderLimits(daily_requests=20, daily_tokens=20_000),
    ("ollama", "owner"): ProviderLimits(daily_requests=100_000, daily_tokens=100_000_000),
    ("ollama", "public_demo"): ProviderLimits(daily_requests=0, daily_tokens=0),
}


@dataclass
class QuotaReservation:
    """Mutable reservation handle reconciled once an LLM call finishes or fails."""

    reservation_id: str
    bucket_date: date
    provider: str
    scope: QuotaScope
    reserved_requests: int
    reserved_tokens: int
    warned: bool
    reconciled: bool = False
    _reconciling: bool = field(default=False, init=False, repr=False, compare=False)
    _refunded: bool = field(default=False, init=False, repr=False, compare=False)
    _charged: bool = field(default=False, init=False, repr=False, compare=False)


class QuotaStore(Protocol):
    """Persistence contract for daily (provider, scope) usage counters."""

    async def get_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
    ) -> tuple[int, int]:
        """Return `(requests, tokens)` recorded for the bucket."""
        ...

    async def add_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
        delta_requests: int,
        delta_tokens: int,
    ) -> tuple[int, int]:
        """Apply deltas clamped at >= 0 and return updated `(requests, tokens)`."""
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


ConnOrPool = (
    _AsyncConnectionProtocol
    | _AsyncPoolProtocol
    | Callable[[], AbstractAsyncContextManager[_AsyncConnectionProtocol]]
)


class InMemoryQuotaStore:
    """Thread-safe in-memory quota counter store for unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._usage: dict[tuple[date, str, QuotaScope], tuple[int, int]] = {}

    async def get_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
    ) -> tuple[int, int]:
        with self._lock:
            return self._usage.get((bucket_date, provider, scope), (0, 0))

    async def add_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
        delta_requests: int,
        delta_tokens: int,
    ) -> tuple[int, int]:
        key = (bucket_date, provider, scope)
        with self._lock:
            cur_req, cur_tok = self._usage.get(key, (0, 0))
            updated = (max(0, cur_req + delta_requests), max(0, cur_tok + delta_tokens))
            self._usage[key] = updated
            return updated


class PostgresQuotaStore:
    """PostgreSQL-backed quota counter store targeting `quota_usage`."""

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

    async def get_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
    ) -> tuple[int, int]:
        async with self._acquire() as conn, conn.cursor() as cur:
            await cur.execute(_SELECT_USAGE_SQL, (bucket_date, provider, scope))
            row = await cur.fetchone()
            if row is None:
                return 0, 0
            return int(row[0]), int(row[1])

    async def add_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
        delta_requests: int,
        delta_tokens: int,
    ) -> tuple[int, int]:
        params = (
            bucket_date,
            provider,
            scope,
            delta_requests,
            delta_tokens,
            delta_requests,
            delta_tokens,
        )
        async with self._acquire() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(_UPSERT_USAGE_SQL, params)
            row = await cur.fetchone()
            if row is None:
                return 0, 0
            return int(row[0]), int(row[1])


def _utilization(requests: int, tokens: int, limit: ProviderLimits) -> float:
    req_ratio = (requests / limit.daily_requests) if limit.daily_requests > 0 else 1.0
    tok_ratio = (tokens / limit.daily_tokens) if limit.daily_tokens > 0 else 1.0
    return max(req_ratio, tok_ratio)


class QuotaGuard:
    """Enforces 80% warning and 95% hard-pause circuit breakers isolated by (provider, scope)."""

    def __init__(
        self,
        store: QuotaStore,
        limits: Mapping[tuple[str, QuotaScope], ProviderLimits] | None = None,
        *,
        warn_threshold: float = WARNING_THRESHOLD,
        hard_pause_threshold: float = HARD_PAUSE_THRESHOLD,
        clock: Callable[[], date] | None = None,
    ) -> None:
        if not (0.0 < warn_threshold <= hard_pause_threshold <= 1.0):
            raise ValueError("Thresholds must satisfy 0 < warn <= hard_pause <= 1.")
        self._store = store
        self._limits: dict[tuple[str, QuotaScope], ProviderLimits] = dict(
            DEFAULT_LIMITS if limits is None else limits
        )
        self._warn_threshold = warn_threshold
        self._hard_pause_threshold = hard_pause_threshold
        self._clock = clock

    def _today(self) -> date:
        if self._clock is not None:
            return self._clock()
        return datetime.now(UTC).date()

    def _get_limit(self, provider: str, scope: QuotaScope) -> ProviderLimits:
        key = (provider, scope)
        if key not in self._limits:
            raise KeyError(f"No quota limits configured for provider={provider!r} scope={scope!r}.")
        return self._limits[key]

    async def check_allowed(self, provider: str, scope: QuotaScope, est_tokens: int) -> bool:
        """Read-only check satisfying `mandala_core.hooks.QuotaChecker`."""
        if est_tokens < 0:
            raise ValueError("est_tokens must be non-negative.")
        limit = self._get_limit(provider, scope)
        if limit.daily_requests == 0 or limit.daily_tokens == 0:
            return False
        cur_req, cur_tok = await self._store.get_usage(self._today(), provider, scope)
        return _utilization(cur_req + 1, cur_tok + est_tokens, limit) < self._hard_pause_threshold

    async def check_and_reserve(
        self,
        provider: str,
        scope: QuotaScope,
        est_tokens: int,
        *,
        bucket_date: date | None = None,
    ) -> QuotaReservation:
        """Atomically reserve 1 request + `est_tokens`, warning at 80% and blocking at 95%."""
        if est_tokens < 0:
            raise ValueError("est_tokens must be non-negative.")
        limit = self._get_limit(provider, scope)
        target_date = self._today() if bucket_date is None else bucket_date

        if limit.daily_requests == 0 or limit.daily_tokens == 0:
            raise QuotaExhaustedError(provider, scope, 1.0)

        new_req, new_tok = await self._store.add_usage(target_date, provider, scope, 1, est_tokens)
        util = _utilization(new_req, new_tok, limit)
        if util >= self._hard_pause_threshold:
            await self._store.add_usage(target_date, provider, scope, -1, -est_tokens)
            raise QuotaExhaustedError(provider, scope, util)

        warned = util >= self._warn_threshold
        if warned:
            logger.warning(
                "Quota warning threshold reached",
                extra={
                    "provider": provider,
                    "scope": scope,
                    "utilization": round(util, 4),
                    "bucket_date": target_date.isoformat(),
                },
            )

        return QuotaReservation(
            reservation_id=str(uuid4()),
            bucket_date=target_date,
            provider=provider,
            scope=scope,
            reserved_requests=1,
            reserved_tokens=est_tokens,
            warned=warned,
        )

    async def reconcile(
        self,
        reservation: QuotaReservation,
        *,
        actual_tokens: int,
        served_provider: str | None = None,
        failed: bool = False,
    ) -> None:
        """Idempotently settle a reservation on completion, failure refund, or failover."""
        if reservation.reconciled or reservation._reconciling:
            return
        if actual_tokens < 0:
            raise ValueError("actual_tokens must be non-negative.")

        reservation._reconciling = True
        try:
            if failed:
                if not reservation._refunded:
                    await self._store.add_usage(
                        reservation.bucket_date,
                        reservation.provider,
                        reservation.scope,
                        -reservation.reserved_requests,
                        -reservation.reserved_tokens,
                    )
                    reservation._refunded = True
            elif served_provider and served_provider != reservation.provider:
                if not reservation._refunded:
                    await self._store.add_usage(
                        reservation.bucket_date,
                        reservation.provider,
                        reservation.scope,
                        -reservation.reserved_requests,
                        -reservation.reserved_tokens,
                    )
                    reservation._refunded = True
                if not reservation._charged:
                    await self._store.add_usage(
                        reservation.bucket_date,
                        served_provider,
                        reservation.scope,
                        reservation.reserved_requests,
                        actual_tokens,
                    )
                    reservation._charged = True
            else:
                token_delta = actual_tokens - reservation.reserved_tokens
                if token_delta != 0 and not reservation._charged:
                    await self._store.add_usage(
                        reservation.bucket_date,
                        reservation.provider,
                        reservation.scope,
                        0,
                        token_delta,
                    )
                    reservation._charged = True

            reservation.reconciled = True
        finally:
            reservation._reconciling = False
