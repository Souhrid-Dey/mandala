from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import sys
import urllib.parse
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from mandala_core.contracts import QuotaScope
from mandala_core.hooks import QuotaChecker
from mandala_core.quotas import (
    DEFAULT_LIMITS,
    InMemoryQuotaStore,
    PostgresQuotaStore,
    ProviderLimits,
    QuotaExhaustedError,
    QuotaGuard,
)
from mandala_core.r2_sigv4 import presign_r2_url, sign_r2_headers
from mandala_core.storage import OFFLOAD_THRESHOLD_BYTES, LocalBlobStore, R2BlobStore
from mandala_core.telemetry import (
    MAX_ATTRIBUTE_BYTES,
    init_telemetry,
    parse_otlp_headers,
    safe_span_attributes,
    truncate_attribute,
)
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import TraceIdRatioBased


def _independent_sigv4_signature(
    *,
    method: str,
    endpoint: str,
    bucket: str,
    key: str,
    access_key_id: str,
    secret_access_key: str,
    expires_in: int,
    region: str,
    now: datetime,
    content_type: str | None = None,
) -> str:
    parsed = urllib.parse.urlsplit(endpoint)
    host = parsed.netloc.lower()
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    encoded_key = "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in key.split("/"))
    canonical_uri = f"/{urllib.parse.quote(bucket, safe='-_.~')}/{encoded_key}"
    headers: dict[str, str] = {"host": host}
    if content_type is not None:
        headers["content-type"] = content_type
    sorted_keys = sorted(headers)
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{access_key_id}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires_in),
        "X-Amz-SignedHeaders": signed_headers,
    }
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(params.items())
    )
    canonical_request = (
        f"{method}\n{canonical_uri}\n{canonical_query}\n"
        f"{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD"
    )
    digest = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{digest}"

    def _hmac(k: bytes, msg: str) -> bytes:
        return hmac.new(k, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac(k_date, region)
    k_service = _hmac(k_region, "s3")
    k_signing = _hmac(k_service, "aws4_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


class _FakeQuotaCursor:
    def __init__(
        self,
        committed: dict[tuple[date, str, str], tuple[int, int]],
        pending: dict[tuple[date, str, str], tuple[int, int]] | None = None,
    ) -> None:
        self._committed = committed
        self._pending = pending
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self._last_row: tuple[int, int] | None = None

    async def __aenter__(self) -> _FakeQuotaCursor:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def execute(self, query: str, params: tuple[Any, ...] | None = None) -> None:
        self.executed.append((query, params))
        upper = query.lstrip().upper()
        assert params is not None
        if upper.startswith("SELECT"):
            key = (params[0], str(params[1]), str(params[2]))
            if self._pending is not None and key in self._pending:
                self._last_row = self._pending[key]
            else:
                self._last_row = self._committed.get(key)
        elif upper.startswith("INSERT INTO QUOTA_USAGE"):
            key = (params[0], str(params[1]), str(params[2]))
            ins_req, ins_tok = int(params[3]), int(params[4])
            upd_req, upd_tok = int(params[5]), int(params[6])
            current = (
                self._pending[key]
                if self._pending is not None and key in self._pending
                else self._committed.get(key)
            )
            if current is None:
                updated = (max(0, ins_req), max(0, ins_tok))
            else:
                updated = (max(0, current[0] + upd_req), max(0, current[1] + upd_tok))
            if self._pending is not None:
                self._pending[key] = updated
            else:
                self._committed[key] = updated
            self._last_row = updated
        else:
            self._last_row = None

    async def fetchone(self) -> tuple[int, int] | None:
        return self._last_row


class _FakeQuotaConnection:
    def __init__(self) -> None:
        self.rows: dict[tuple[date, str, str], tuple[int, int]] = {}
        self._pending: dict[tuple[date, str, str], tuple[int, int]] = {}
        self.cursors: list[_FakeQuotaCursor] = []
        self.commit_count = 0

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        self._pending = {}
        try:
            yield
        except Exception:
            self._pending.clear()
            raise
        else:
            self.rows.update(self._pending)
            self._pending.clear()
            self.commit_count += 1

    @asynccontextmanager
    async def cursor(self) -> AsyncIterator[_FakeQuotaCursor]:
        cur = _FakeQuotaCursor(self.rows, self._pending)
        self.cursors.append(cur)
        yield cur


class _FakeQuotaPool:
    def __init__(self, conn: _FakeQuotaConnection) -> None:
        self._conn = conn

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[_FakeQuotaConnection]:
        yield self._conn


def test_r2_sigv4_presign_known_signature_format_and_expiry_bounds() -> None:
    endpoint = "https://acct123.r2.cloudflarestorage.com"
    bucket = "mandala-artifacts"
    key = "runs/2026/report final.json"
    access_key = "R2ACCESSKEYEXAMPLE"
    dummy_sig_input = "".join(["R2", "SECRET", "KEY", "EXAMPLE"])
    fixed_now = datetime(2026, 12, 31, 12, 30, 0, tzinfo=UTC)

    url1 = presign_r2_url(
        "PUT",
        endpoint,
        bucket,
        key,
        access_key,
        dummy_sig_input,
        expires_in=600,
        region="auto",
        now=fixed_now,
        content_type="application/json",
    )
    url2 = presign_r2_url(
        "PUT",
        endpoint,
        bucket,
        key,
        access_key,
        dummy_sig_input,
        expires_in=600,
        region="auto",
        now=fixed_now,
        content_type="application/json",
    )
    assert url1 == url2

    parsed = urllib.parse.urlsplit(url1)
    assert parsed.scheme == "https"
    assert parsed.netloc == "acct123.r2.cloudflarestorage.com"
    assert parsed.path == "/mandala-artifacts/runs/2026/report%20final.json"

    qs = urllib.parse.parse_qs(parsed.query)
    assert qs["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
    assert qs["X-Amz-Credential"] == [f"{access_key}/20261231/auto/s3/aws4_request"]
    assert qs["X-Amz-Date"] == ["20261231T123000Z"]
    assert qs["X-Amz-Expires"] == ["600"]
    assert qs["X-Amz-SignedHeaders"] == ["content-type;host"]

    expected_sig = _independent_sigv4_signature(
        method="PUT",
        endpoint=endpoint,
        bucket=bucket,
        key=key,
        access_key_id=access_key,
        secret_access_key=dummy_sig_input,
        expires_in=600,
        region="auto",
        now=fixed_now,
        content_type="application/json",
    )
    assert qs["X-Amz-Signature"] == [expected_sig]
    assert dummy_sig_input not in url1

    # Direct signing helper returns SigV4 authorization headers without leaking secret.
    signed_headers = sign_r2_headers(
        "PUT",
        endpoint,
        bucket,
        "runs/direct.bin",
        access_key,
        dummy_sig_input,
        payload=b"hello",
        now=fixed_now,
        content_type="application/octet-stream",
    )
    assert signed_headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
    assert signed_headers["x-amz-date"] == "20261231T123000Z"
    assert dummy_sig_input not in signed_headers["Authorization"]

    # Expiry bounds rejected.
    for bad_expiry in (0, -1, 604801, True):
        with pytest.raises(ValueError):
            presign_r2_url(
                "GET",
                endpoint,
                bucket,
                "ok.txt",
                access_key,
                dummy_sig_input,
                expires_in=bad_expiry,
                now=fixed_now,
            )

    # Path traversal and invalid keys rejected.
    bad_keys = ("", "/leading.txt", "../escape.txt", "a/../b.txt", "a/%2e%2e/b.txt", "a\\b.txt")
    for bad_key in bad_keys:
        with pytest.raises(ValueError):
            presign_r2_url(
                "GET",
                endpoint,
                bucket,
                bad_key,
                access_key,
                dummy_sig_input,
                now=fixed_now,
            )

    # Invalid buckets rejected.
    for bad_bucket in ("", "bad/bucket", "..", "bad bucket"):
        with pytest.raises(ValueError):
            presign_r2_url(
                "GET",
                endpoint,
                bad_bucket,
                "ok.txt",
                access_key,
                dummy_sig_input,
                now=fixed_now,
            )


@pytest.mark.asyncio
async def test_r2_blob_store_uses_httpx_without_boto3() -> None:
    assert "boto3" not in sys.modules
    assert "botocore" not in sys.modules

    objects: dict[str, bytes] = {}
    seen_requests: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            (request.method, request.url.path, request.headers.get("content-type"))
        )
        assert "X-Amz-Signature" in request.url.params
        if request.method == "PUT":
            objects[request.url.path] = request.content
            return httpx.Response(200)
        if request.method == "GET":
            if request.url.path == "/mandala-artifacts/missing.txt":
                return httpx.Response(404, text="NoSuchKey")
            return httpx.Response(200, content=objects[request.url.path])
        return httpx.Response(405)

    r2_key_material = "".join(["TEST", "R2", "KEY", "MATERIAL"])
    store = R2BlobStore(
        endpoint="https://acct123.r2.cloudflarestorage.com",
        bucket="mandala-artifacts",
        access_key_id="R2ACCESSKEYEXAMPLE",
        secret_access_key=r2_key_material,
        transport=httpx.MockTransport(handler),
    )

    uri = await store.put_bytes("tasks/1/out.json", b'{"ok":true}', content_type="application/json")
    assert uri == "r2://mandala-artifacts/tasks/1/out.json"

    data = await store.get_bytes(uri)
    assert data == b'{"ok":true}'

    # Key directly (without r2:// prefix) also works.
    assert await store.get_bytes("tasks/1/out.json") == b'{"ok":true}'

    # Wrong scheme rejected.
    with pytest.raises(ValueError):
        await store.get_bytes("local://tasks/1/out.json")

    # Wrong bucket rejected.
    with pytest.raises(ValueError):
        await store.get_bytes("r2://other-bucket/tasks/1/out.json")

    # Failed HTTP response must NOT leak presigned query signature or secret.
    with pytest.raises(RuntimeError) as exc_info:
        await store.get_bytes("missing.txt")
    err_msg = str(exc_info.value)
    assert "404" in err_msg
    assert "X-Amz-Signature" not in err_msg
    assert r2_key_material not in err_msg

    assert seen_requests[0] == ("PUT", "/mandala-artifacts/tasks/1/out.json", "application/json")
    assert seen_requests[1][0] == "GET"

    signed_get = await store.presign_get(uri, expires_in=120)
    signed_put = await store.presign_put(
        "tasks/1/up.bin", expires_in=120, content_type="text/plain"
    )
    assert "X-Amz-Signature=" in signed_get
    assert "X-Amz-Expires=120" in signed_get
    assert "X-Amz-SignedHeaders=content-type%3Bhost" in signed_put

    assert "boto3" not in sys.modules
    assert "botocore" not in sys.modules


@pytest.mark.asyncio
async def test_offload_if_large_returns_r2_uri_above_64kb(tmp_path: Path) -> None:
    assert OFFLOAD_THRESHOLD_BYTES == 64 * 1024

    exact = b"A" * OFFLOAD_THRESHOLD_BYTES
    larger = b"B" * (OFFLOAD_THRESHOLD_BYTES + 1)

    # LocalBlobStore
    local_store = LocalBlobStore(tmp_path / "blobs")
    inline_data, inline_uri = await local_store.offload_if_large("exact.bin", exact)
    assert inline_data == exact
    assert inline_uri is None

    off_data, off_uri = await local_store.offload_if_large("big/payload.bin", larger)
    assert off_data is None
    assert off_uri == "local://big/payload.bin"
    assert await local_store.get_bytes(off_uri) == larger

    # LocalBlobStore blocks path traversal.
    with pytest.raises(ValueError):
        await local_store.put_bytes("../outside.bin", b"nope")
    with pytest.raises(ValueError):
        await local_store.get_bytes("local://../outside.bin")

    # R2BlobStore
    uploaded: dict[str, bytes] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            uploaded[request.url.path] = request.content
            return httpx.Response(200)
        return httpx.Response(404)

    test_r2_sig = "".join(["TEST", "SIG"])
    r2_store = R2BlobStore(
        endpoint="https://acct123.r2.cloudflarestorage.com",
        bucket="mandala-artifacts",
        access_key_id="AK",
        secret_access_key=test_r2_sig,
        transport=httpx.MockTransport(handler),
    )

    r2_inline, r2_inline_uri = await r2_store.offload_if_large("exact.bin", exact)
    assert r2_inline == exact
    assert r2_inline_uri is None
    assert uploaded == {}

    r2_off_data, r2_off_uri = await r2_store.offload_if_large("big/payload.bin", larger)
    assert r2_off_data is None
    assert r2_off_uri == "r2://mandala-artifacts/big/payload.bin"
    assert uploaded["/mandala-artifacts/big/payload.bin"] == larger


@pytest.mark.asyncio
async def test_public_demo_quota_isolated_from_owner() -> None:
    store = InMemoryQuotaStore()
    limits: dict[tuple[str, QuotaScope], ProviderLimits] = {
        ("gemini", "owner"): ProviderLimits(daily_requests=100, daily_tokens=100_000),
        ("gemini", "public_demo"): ProviderLimits(daily_requests=10, daily_tokens=10_000),
        ("ollama", "public_demo"): ProviderLimits(daily_requests=0, daily_tokens=0),
    }
    day = date(2026, 12, 31)
    guard = QuotaGuard(store, limits=limits, clock=lambda: day)

    # Consume 90% of public_demo token budget (next 10% hits >= 95% hard pause).
    res_demo = await guard.check_and_reserve("gemini", "public_demo", 9_000, bucket_date=day)
    assert res_demo.warned is True

    with pytest.raises(QuotaExhaustedError) as exc_info:
        await guard.check_and_reserve("gemini", "public_demo", 500, bucket_date=day)
    assert exc_info.value.provider == "gemini"
    assert exc_info.value.scope == "public_demo"
    assert exc_info.value.utilization >= 0.95

    # Owner counter on same provider and day is untouched.
    assert await store.get_usage(day, "gemini", "owner") == (0, 0)
    res_owner = await guard.check_and_reserve("gemini", "owner", 1_000, bucket_date=day)
    assert res_owner.warned is False
    assert await store.get_usage(day, "gemini", "owner") == (1, 1_000)

    # Zero-cap public_demo on ollama is immediately rejected without mutating store.
    assert await guard.check_allowed("ollama", "public_demo", 10) is False
    with pytest.raises(QuotaExhaustedError):
        await guard.check_and_reserve("ollama", "public_demo", 10, bucket_date=day)
    assert await store.get_usage(day, "ollama", "public_demo") == (0, 0)

    # Default limits cover all 6 free-tier providers with tighter public_demo caps.
    for provider in ("gemini", "groq", "nvidia", "cloudflare", "openrouter", "ollama"):
        owner_lim = DEFAULT_LIMITS[(provider, "owner")]
        demo_lim = DEFAULT_LIMITS[(provider, "public_demo")]
        assert demo_lim.daily_requests < owner_lim.daily_requests
        assert demo_lim.daily_tokens < owner_lim.daily_tokens


@pytest.mark.asyncio
async def test_quota_warns_at_80_percent_and_blocks_at_95_percent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = InMemoryQuotaStore()
    limits: dict[tuple[str, QuotaScope], ProviderLimits] = {
        ("groq", "owner"): ProviderLimits(daily_requests=100, daily_tokens=1_000),
    }
    day = date(2026, 12, 31)
    guard = QuotaGuard(store, limits=limits, clock=lambda: day)

    # Satisfies Task 1.3 QuotaChecker protocol.
    checker: QuotaChecker = guard
    assert await checker.check_allowed("groq", "owner", 790) is True

    # 79% -> no warning.
    r1 = await guard.check_and_reserve("groq", "owner", 790, bucket_date=day)
    assert r1.warned is False

    # 80% -> warned=True and logs structured warning.
    with caplog.at_level(logging.WARNING):
        r2 = await guard.check_and_reserve("groq", "owner", 10, bucket_date=day)
    assert r2.warned is True
    assert any("quota" in rec.message.lower() for rec in caplog.records)

    # 95% -> blocked with QuotaExhaustedError and usage rolled back to (2, 800).
    assert await checker.check_allowed("groq", "owner", 150) is False
    with pytest.raises(QuotaExhaustedError) as exc_info:
        await guard.check_and_reserve("groq", "owner", 150, bucket_date=day)
    assert exc_info.value.provider == "groq"
    assert exc_info.value.scope == "owner"
    assert exc_info.value.utilization == pytest.approx(0.95)
    assert await store.get_usage(day, "groq", "owner") == (2, 800)


@pytest.mark.asyncio
async def test_quota_refunds_on_429_and_attributes_failover_provider() -> None:
    store = InMemoryQuotaStore()
    limits: dict[tuple[str, QuotaScope], ProviderLimits] = {
        ("gemini", "owner"): ProviderLimits(daily_requests=100, daily_tokens=10_000),
        ("groq", "owner"): ProviderLimits(daily_requests=100, daily_tokens=10_000),
    }
    day = date(2026, 12, 31)
    guard = QuotaGuard(store, limits=limits, clock=lambda: day)

    # Case 1: 429 failure refunds full reservation; double-reconcile is idempotent.
    r_fail = await guard.check_and_reserve("gemini", "owner", 500, bucket_date=day)
    assert await store.get_usage(day, "gemini", "owner") == (1, 500)
    await guard.reconcile(r_fail, actual_tokens=0, failed=True)
    assert r_fail.reconciled is True
    assert await store.get_usage(day, "gemini", "owner") == (0, 0)
    await guard.reconcile(r_fail, actual_tokens=999, served_provider="groq", failed=False)
    assert await store.get_usage(day, "gemini", "owner") == (0, 0)
    assert await store.get_usage(day, "groq", "owner") == (0, 0)

    # Case 2: Bifrost x-bf-provider failover refunds gemini and charges groq.
    r_failover = await guard.check_and_reserve("gemini", "owner", 400, bucket_date=day)
    await guard.reconcile(r_failover, actual_tokens=320, served_provider="groq")
    assert await store.get_usage(day, "gemini", "owner") == (0, 0)
    assert await store.get_usage(day, "groq", "owner") == (1, 320)
    # Double reconcile is a no-op.
    await guard.reconcile(r_failover, actual_tokens=999, served_provider="groq")
    assert await store.get_usage(day, "groq", "owner") == (1, 320)

    # Case 3: Normal same-provider reconcile adjusts token delta.
    r_ok = await guard.check_and_reserve("gemini", "owner", 500, bucket_date=day)
    await guard.reconcile(r_ok, actual_tokens=275, served_provider="gemini")
    assert await store.get_usage(day, "gemini", "owner") == (1, 275)


@pytest.mark.asyncio
async def test_postgres_quota_store_uses_greatest_zero_upsert() -> None:
    conn = _FakeQuotaConnection()
    pg_store = PostgresQuotaStore(_FakeQuotaPool(conn))
    day = date(2026, 12, 31)

    assert await pg_store.get_usage(day, "gemini", "owner") == (0, 0)

    # Negative delta on a brand-new row stays clamped at (0, 0).
    assert await pg_store.add_usage(day, "gemini", "owner", -1, -250) == (0, 0)

    # Positive reservation followed by larger refund clamps cleanly at (0, 0).
    assert await pg_store.add_usage(day, "gemini", "owner", 1, 500) == (1, 500)
    assert await pg_store.add_usage(day, "gemini", "owner", -2, -900) == (0, 0)
    assert conn.commit_count == 3

    upsert_queries = [
        q for cur in conn.cursors for q, _ in cur.executed if "INSERT INTO quota_usage" in q
    ]
    assert len(upsert_queries) == 3
    for query in upsert_queries:
        assert "ON CONFLICT (bucket_date, provider, scope) DO UPDATE SET" in query
        assert "GREATEST(0, quota_usage.requests +" in query
        assert "GREATEST(0, quota_usage.tokens +" in query
        assert "RETURNING requests, tokens" in query

    # Also supports passing a direct async connection.
    pg_direct = PostgresQuotaStore(conn)
    assert await pg_direct.add_usage(day, "groq", "public_demo", 1, 120) == (1, 120)
    assert await pg_direct.get_usage(day, "groq", "public_demo") == (1, 120)


def test_telemetry_truncates_attributes_to_4kb_and_strips_raw_prompts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert MAX_ATTRIBUTE_BYTES == 4096

    # Multi-byte UTF-8 truncation never splits a codepoint and stays <= 4096 bytes.
    raw_emoji = "🚀é" * 2000
    truncated = truncate_attribute(raw_emoji)
    encoded = truncated.encode("utf-8")
    assert len(encoded) <= MAX_ATTRIBUTE_BYTES
    assert truncated.endswith("...[truncated]")
    assert encoded.decode("utf-8") == truncated

    # Sensitive/prompt-like keys stripped; PII redacted; remaining strings truncated.
    fake_api_key = "gsk_" + "TelemetryLeakedSecretValue99"
    attrs = {
        "prompt": "raw user prompt",
        "user_prompt": "nested prompt",
        "objective": "secret objective",
        "content": "document body",
        "http.request.body": "json body",
        "authorization": "Bearer abc",
        "api_key": "should-drop",
        "secret": "should-drop",
        "auth_token": "should-drop",
        "token": "should-drop",
        "password": "should-drop",
        "provider": "gemini",
        "note": f"contact owner@example.com with {fake_api_key}",
        "long_meta": "x" * 6000,
        "latency_ms": 42,
        "none_val": None,
    }
    safe = safe_span_attributes(attrs)
    for forbidden in (
        "prompt",
        "user_prompt",
        "objective",
        "content",
        "http.request.body",
        "authorization",
        "api_key",
        "secret",
        "auth_token",
        "token",
        "password",
        "none_val",
    ):
        assert forbidden not in safe
    assert safe["provider"] == "gemini"
    assert safe["latency_ms"] == 42
    assert "owner@example.com" not in safe["note"]
    assert fake_api_key not in safe["note"]
    assert len(safe["long_meta"].encode("utf-8")) <= MAX_ATTRIBUTE_BYTES
    assert safe["long_meta"].endswith("...[truncated]")

    # sensitive=True strips all non-allowlisted free-text strings.
    sens_safe = safe_span_attributes(
        {
            "provider": "ollama",
            "status": "COMPLETED",
            "note": "private free text must be dropped",
            "summary": "also dropped",
            "latency_ms": 18,
            "input_tokens": 120,
        },
        sensitive=True,
    )
    assert sens_safe == {
        "provider": "ollama",
        "status": "COMPLETED",
        "latency_ms": 18,
        "input_tokens": 120,
    }

    # Base64 '=' padding preserved in OTLP header parsing.
    basic_val = "Basic dXNlcjpwYXNz=="
    parsed = parse_otlp_headers(f"Authorization={basic_val}, X-Custom=a=b=c")
    assert parsed == {"Authorization": basic_val, "X-Custom": "a=b=c"}

    # Empty endpoint attaches no BatchSpanProcessor (zero-network test safety).
    provider_local = init_telemetry("mandala-test", endpoint="", headers="", sampler_arg=0.5)
    assert isinstance(provider_local, TracerProvider)
    assert provider_local.resource.attributes["service.name"] == "mandala-test"
    assert isinstance(provider_local.sampler, TraceIdRatioBased)
    assert provider_local.sampler.rate == pytest.approx(0.5)
    assert provider_local._active_span_processor._span_processors == ()

    # Non-empty endpoint attaches BatchSpanProcessor and never prints headers/secrets.
    provider_otlp = init_telemetry(
        "mandala-test-otlp",
        endpoint="https://otlp.example.com/v1/traces",
        headers=f"Authorization={basic_val}",
        sampler_arg=1.0,
    )
    try:
        processors = provider_otlp._active_span_processor._span_processors
        assert len(processors) == 1
        assert isinstance(processors[0], BatchSpanProcessor)
        captured = capsys.readouterr()
        assert basic_val not in captured.out
        assert basic_val not in captured.err
        assert "dXNlcjpwYXNz==" not in captured.out
        assert "dXNlcjpwYXNz==" not in captured.err
    finally:
        provider_otlp.shutdown()
        provider_local.shutdown()


class _FaultInjectingQuotaStore:
    def __init__(self, inner: InMemoryQuotaStore, *, fail_once_provider: str) -> None:
        self._inner = inner
        self._fail_once_provider = fail_once_provider
        self._failed = False
        self.calls: list[tuple[str, int, int]] = []

    async def get_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
    ) -> tuple[int, int]:
        return await self._inner.get_usage(bucket_date, provider, scope)

    async def add_usage(
        self,
        bucket_date: date,
        provider: str,
        scope: QuotaScope,
        delta_requests: int,
        delta_tokens: int,
    ) -> tuple[int, int]:
        self.calls.append((provider, delta_requests, delta_tokens))
        await asyncio.sleep(0)
        if provider == self._fail_once_provider and delta_requests > 0 and not self._failed:
            self._failed = True
            raise RuntimeError("transient db error on failover charge")
        return await self._inner.add_usage(
            bucket_date, provider, scope, delta_requests, delta_tokens
        )


@pytest.mark.asyncio
async def test_quota_reconcile_concurrent_and_partial_failover_retry() -> None:
    day = date(2026, 12, 31)
    limits: dict[tuple[str, QuotaScope], ProviderLimits] = {
        ("gemini", "owner"): ProviderLimits(daily_requests=100, daily_tokens=10_000),
        ("groq", "owner"): ProviderLimits(daily_requests=100, daily_tokens=10_000),
    }

    # Concurrent reconcile() calls on the same reservation execute refund/charge only once.
    concurrent_inner = InMemoryQuotaStore()
    concurrent_store = _FaultInjectingQuotaStore(concurrent_inner, fail_once_provider="none")
    concurrent_guard = QuotaGuard(concurrent_store, limits=limits, clock=lambda: day)
    r_conc = await concurrent_guard.check_and_reserve("gemini", "owner", 300, bucket_date=day)
    await asyncio.gather(
        concurrent_guard.reconcile(r_conc, actual_tokens=200, served_provider="groq"),
        concurrent_guard.reconcile(r_conc, actual_tokens=200, served_provider="groq"),
    )
    assert await concurrent_inner.get_usage(day, "gemini", "owner") == (0, 0)
    assert await concurrent_inner.get_usage(day, "groq", "owner") == (1, 200)
    # 1 initial reserve + 1 refund + 1 failover charge.
    assert concurrent_store.calls == [
        ("gemini", 1, 300),
        ("gemini", -1, -300),
        ("groq", 1, 200),
    ]

    # Partial failover failure: refund succeeds, charge raises; retry ONLY retries charge.
    partial_inner = InMemoryQuotaStore()
    partial_store = _FaultInjectingQuotaStore(partial_inner, fail_once_provider="groq")
    partial_guard = QuotaGuard(partial_store, limits=limits, clock=lambda: day)
    r_part = await partial_guard.check_and_reserve("gemini", "owner", 400, bucket_date=day)

    with pytest.raises(RuntimeError, match="transient db error"):
        await partial_guard.reconcile(r_part, actual_tokens=250, served_provider="groq")
    assert r_part.reconciled is False
    assert await partial_inner.get_usage(day, "gemini", "owner") == (0, 0)
    assert await partial_inner.get_usage(day, "groq", "owner") == (0, 0)

    # Seed an unrelated gemini reservation to prove retry never double-refunds gemini.
    await partial_inner.add_usage(day, "gemini", "owner", 1, 999)
    await partial_guard.reconcile(r_part, actual_tokens=250, served_provider="groq")
    assert r_part.reconciled is True
    assert await partial_inner.get_usage(day, "gemini", "owner") == (1, 999)
    assert await partial_inner.get_usage(day, "groq", "owner") == (1, 250)
    assert partial_store.calls == [
        ("gemini", 1, 400),
        ("gemini", -1, -400),
        ("groq", 1, 250),
        ("groq", 1, 250),
    ]


@pytest.mark.asyncio
async def test_r2_blob_store_sanitizes_httpx_transport_errors() -> None:
    key_material = "".join(["TEST", "R2", "KEY", "MATERIAL"])

    def fail_connect(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"boom {request.url}", request=request)

    def fail_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException(f"timeout {request.url}", request=request)

    for method_name, transport, expected_cls in (
        ("PUT", httpx.MockTransport(fail_connect), "ConnectError"),
        ("GET", httpx.MockTransport(fail_timeout), "TimeoutException"),
    ):
        store = R2BlobStore(
            endpoint="https://acct123.r2.cloudflarestorage.com",
            bucket="mandala-artifacts",
            access_key_id="R2ACCESSKEYEXAMPLE",
            secret_access_key=key_material,
            transport=transport,
        )
        with pytest.raises(RuntimeError) as exc_info:
            if method_name == "PUT":
                await store.put_bytes("tasks/1/a.bin", b"data")
            else:
                await store.get_bytes("tasks/1/a.bin")
        assert exc_info.value.__cause__ is None
        msg = str(exc_info.value)
        assert msg == f"R2 {method_name} failed: {expected_cls}"
        assert "X-Amz-Signature" not in msg
        assert "X-Amz-Credential" not in msg
        assert key_material not in msg


def test_telemetry_drops_token_keys_with_string_sequences_and_mappings() -> None:
    safe = safe_span_attributes(
        {
            "auth_tokens": ["raw-opaque-token"],
            "refresh_tokens": ("raw-refresh",),
            "token_meta": {"nested": "raw-nested-token"},
            "completion_tokens": 42,
            "tokens_per_step": [10, 20],
        }
    )
    assert "auth_tokens" not in safe
    assert "refresh_tokens" not in safe
    assert "token_meta" not in safe
    assert safe["completion_tokens"] == 42
    assert safe["tokens_per_step"] == [10, 20]
