"""Blob storage abstraction with httpx + SigV4 R2 backend and local filesystem test backend."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Protocol

import httpx

from mandala_core.r2_sigv4 import (
    presign_r2_url,
    validate_bucket_name,
    validate_expires_in,
    validate_object_key,
)

OFFLOAD_THRESHOLD_BYTES = 64 * 1024  # 65,536 bytes.


class BlobStore(Protocol):
    """Protocol for artifact blob storage and >64 KB payload offloading."""

    async def put_bytes(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> str:
        """Store raw bytes at `key` and return a canonical URI (`r2://...` or `local://...`)."""
        ...

    async def get_bytes(self, uri_or_key: str) -> bytes:
        """Fetch raw bytes identified by canonical URI or object key."""
        ...

    async def presign_get(self, uri_or_key: str, expires_in: int = 900) -> str:
        """Return a time-limited download URL or URI."""
        ...

    async def presign_put(
        self,
        key: str,
        expires_in: int = 900,
        content_type: str = "application/octet-stream",
    ) -> str:
        """Return a time-limited upload URL or URI."""
        ...

    async def offload_if_large(
        self,
        key: str,
        data: bytes,
        threshold: int = OFFLOAD_THRESHOLD_BYTES,
    ) -> tuple[bytes | None, str | None]:
        """Store `data` when `len(data) > threshold`, returning `(None, uri)` or `(data, None)`."""
        ...


def _parse_key(
    uri_or_key: str,
    *,
    expected_scheme: str,
    expected_bucket: str | None = None,
) -> str:
    prefix = f"{expected_scheme}://"
    if uri_or_key.startswith(prefix):
        remainder = uri_or_key[len(prefix) :]
        if expected_bucket is not None:
            if "/" not in remainder:
                raise ValueError(f"Malformed {expected_scheme}:// URI: missing object key.")
            bucket, key = remainder.split("/", 1)
            if bucket != expected_bucket:
                raise ValueError(
                    f"URI bucket '{bucket}' does not match configured bucket '{expected_bucket}'."
                )
            return validate_object_key(key)
        return validate_object_key(remainder)
    if "://" in uri_or_key:
        raise ValueError(f"Unsupported URI scheme for {expected_scheme} blob store.")
    return validate_object_key(uri_or_key)


class R2BlobStore:
    """Cloudflare R2 blob store using httpx and pure-stdlib SigV4 presigned URLs."""

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        region: str = "auto",
        transport: httpx.AsyncBaseTransport | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        if not endpoint or not endpoint.strip():
            raise ValueError("R2 endpoint must not be empty.")
        if not access_key_id or not access_key_id.strip():
            raise ValueError("R2 access_key_id must not be empty.")
        if not secret_access_key or not secret_access_key.strip():
            raise ValueError("R2 secret_access_key must not be empty.")
        self._endpoint = endpoint
        self._bucket = validate_bucket_name(bucket)
        self._access_key_id = access_key_id
        self._secret_access_key = secret_access_key
        self._region = region
        self._transport = transport
        self._external_client = client
        self._timeout = timeout

    @asynccontextmanager
    async def _client_ctx(self) -> AsyncIterator[httpx.AsyncClient]:
        if self._external_client is not None:
            yield self._external_client
            return
        async with httpx.AsyncClient(transport=self._transport, timeout=self._timeout) as client:
            yield client

    async def put_bytes(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> str:
        valid_key = validate_object_key(key)
        url = presign_r2_url(
            "PUT",
            self._endpoint,
            self._bucket,
            valid_key,
            self._access_key_id,
            self._secret_access_key,
            region=self._region,
            content_type=content_type,
        )
        try:
            async with self._client_ctx() as client:
                resp = await client.put(url, content=data, headers={"Content-Type": content_type})
        except httpx.HTTPError as exc:
            # Never chain raw httpx errors whose request URL embeds signed query parameters.
            raise RuntimeError(f"R2 PUT failed: {type(exc).__name__}") from None
        if resp.status_code >= 400:
            # Never raise raw httpx.HTTPStatusError which embeds signed query parameters.
            raise RuntimeError(f"R2 PUT failed with HTTP {resp.status_code} for key '{valid_key}'.")
        return f"r2://{self._bucket}/{valid_key}"

    async def get_bytes(self, uri_or_key: str) -> bytes:
        valid_key = _parse_key(
            uri_or_key,
            expected_scheme="r2",
            expected_bucket=self._bucket,
        )
        url = presign_r2_url(
            "GET",
            self._endpoint,
            self._bucket,
            valid_key,
            self._access_key_id,
            self._secret_access_key,
            region=self._region,
        )
        try:
            async with self._client_ctx() as client:
                resp = await client.get(url)
        except httpx.HTTPError as exc:
            raise RuntimeError(f"R2 GET failed: {type(exc).__name__}") from None
        if resp.status_code >= 400:
            raise RuntimeError(f"R2 GET failed with HTTP {resp.status_code} for key '{valid_key}'.")
        return resp.content

    async def presign_get(self, uri_or_key: str, expires_in: int = 900) -> str:
        valid_key = _parse_key(
            uri_or_key,
            expected_scheme="r2",
            expected_bucket=self._bucket,
        )
        return presign_r2_url(
            "GET",
            self._endpoint,
            self._bucket,
            valid_key,
            self._access_key_id,
            self._secret_access_key,
            expires_in=expires_in,
            region=self._region,
        )

    async def presign_put(
        self,
        key: str,
        expires_in: int = 900,
        content_type: str = "application/octet-stream",
    ) -> str:
        valid_key = validate_object_key(key)
        return presign_r2_url(
            "PUT",
            self._endpoint,
            self._bucket,
            valid_key,
            self._access_key_id,
            self._secret_access_key,
            expires_in=expires_in,
            region=self._region,
            content_type=content_type,
        )

    async def offload_if_large(
        self,
        key: str,
        data: bytes,
        threshold: int = OFFLOAD_THRESHOLD_BYTES,
    ) -> tuple[bytes | None, str | None]:
        if len(data) > threshold:
            uri = await self.put_bytes(key, data)
            return None, uri
        return data, None


class LocalBlobStore:
    """Filesystem blob store rooted in a directory for zero-network unit tests."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir).resolve()

    def _resolve_path(self, key: str) -> Path:
        valid_key = validate_object_key(key)
        candidate = (self._root / valid_key).resolve()
        if candidate == self._root or not candidate.is_relative_to(self._root):
            raise ValueError("Resolved blob path escapes LocalBlobStore root directory.")
        return candidate

    async def put_bytes(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> str:
        del content_type
        valid_key = validate_object_key(key)
        path = self._resolve_path(valid_key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return f"local://{valid_key}"

    async def get_bytes(self, uri_or_key: str) -> bytes:
        valid_key = _parse_key(uri_or_key, expected_scheme="local")
        path = self._resolve_path(valid_key)
        return path.read_bytes()

    async def presign_get(self, uri_or_key: str, expires_in: int = 900) -> str:
        valid_expires = validate_expires_in(expires_in)
        valid_key = _parse_key(uri_or_key, expected_scheme="local")
        self._resolve_path(valid_key)
        return f"local://{valid_key}?method=GET&expires_in={valid_expires}"

    async def presign_put(
        self,
        key: str,
        expires_in: int = 900,
        content_type: str = "application/octet-stream",
    ) -> str:
        del content_type
        valid_expires = validate_expires_in(expires_in)
        valid_key = validate_object_key(key)
        self._resolve_path(valid_key)
        return f"local://{valid_key}?method=PUT&expires_in={valid_expires}"

    async def offload_if_large(
        self,
        key: str,
        data: bytes,
        threshold: int = OFFLOAD_THRESHOLD_BYTES,
    ) -> tuple[bytes | None, str | None]:
        if len(data) > threshold:
            uri = await self.put_bytes(key, data)
            return None, uri
        return data, None
