"""Pure-stdlib AWS Signature Version 4 signing for Cloudflare R2 (zero boto3/botocore)."""

from __future__ import annotations

import hashlib
import hmac
import urllib.parse
from datetime import UTC, datetime
from typing import Literal

PresignMethod = Literal["GET", "PUT", "HEAD", "DELETE"]

_SERVICE = "s3"
_ALGORITHM = "AWS4-HMAC-SHA256"
_UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
_ALLOWED_METHODS = frozenset({"GET", "PUT", "HEAD", "DELETE"})
_MIN_EXPIRES_IN = 1
_MAX_EXPIRES_IN = 604_800


def _uri_encode(value: str, *, encode_slash: bool = True) -> str:
    safe = "-_.~" if encode_slash else "/-_.~"
    return urllib.parse.quote(value, safe=safe)


def _to_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _validate_method(method: str) -> str:
    upper = method.upper()
    if upper not in _ALLOWED_METHODS:
        raise ValueError(f"Unsupported HTTP method for R2 signing: {method!r}.")
    return upper


def _validate_credentials(access_key_id: str, secret_access_key: str) -> None:
    if not access_key_id or not access_key_id.strip():
        raise ValueError("access_key_id must not be empty.")
    if not secret_access_key or not secret_access_key.strip():
        raise ValueError("secret_access_key must not be empty.")


def _validate_region(region: str) -> str:
    if not region or not region.strip() or any(ch.isspace() for ch in region) or "/" in region:
        raise ValueError("Invalid signing region.")
    return region


def validate_expires_in(expires_in: int) -> int:
    """Validate presigned URL lifetime is strictly within [1, 604800] seconds."""
    if isinstance(expires_in, bool) or not isinstance(expires_in, int):
        raise ValueError("expires_in must be an integer number of seconds.")
    if not (_MIN_EXPIRES_IN <= expires_in <= _MAX_EXPIRES_IN):
        raise ValueError(
            f"expires_in must be between {_MIN_EXPIRES_IN} and {_MAX_EXPIRES_IN} seconds."
        )
    return expires_in


def validate_bucket_name(bucket: str) -> str:
    """Validate an R2 bucket name contains no separators, whitespace, or traversal tokens."""
    if (
        not bucket
        or bucket in (".", "..")
        or "/" in bucket
        or "\\" in bucket
        or "\x00" in bucket
        or any(ch.isspace() for ch in bucket)
    ):
        raise ValueError("Invalid R2 bucket name.")
    return bucket


def validate_object_key(key: str) -> str:
    """Validate an object key rejects empty keys, leading slashes, backslashes, and traversal."""
    if not key:
        raise ValueError("Object key must not be empty.")
    if key.startswith("/") or "\\" in key or "\x00" in key:
        raise ValueError("Invalid object key: leading slash, backslash, or NUL forbidden.")
    for segment in key.split("/"):
        if segment in (".", "..") or urllib.parse.unquote(segment) in (".", ".."):
            raise ValueError("Invalid object key: path traversal segment is forbidden.")
    return key


def _validate_header_value(name: str, value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"Invalid characters in {name} header value.")
    return " ".join(value.strip().split())


def _parse_endpoint(endpoint: str) -> tuple[str, str, str]:
    parsed = urllib.parse.urlsplit(endpoint.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("endpoint must be an http(s) URL with a host.")
    if parsed.query or parsed.fragment:
        raise ValueError("endpoint must not include query parameters or fragments.")
    if parsed.username or parsed.password:
        raise ValueError("endpoint must not embed user credentials.")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("endpoint must include a valid hostname.")
    host_lower = hostname.lower()
    if ":" in host_lower and not host_lower.startswith("["):
        host_lower = f"[{host_lower}]"
    port = parsed.port
    default_port = 443 if parsed.scheme == "https" else 80
    host = f"{host_lower}:{port}" if port is not None and port != default_port else host_lower
    base_path = parsed.path.strip("/")
    return parsed.scheme, host, base_path


def _canonical_uri(base_path: str, bucket: str, key: str) -> str:
    segments: list[str] = []
    if base_path:
        segments.extend(_uri_encode(seg, encode_slash=True) for seg in base_path.split("/"))
    segments.append(_uri_encode(bucket, encode_slash=True))
    segments.extend(_uri_encode(seg, encode_slash=True) for seg in key.split("/"))
    return "/" + "/".join(segments)


def _canonical_headers(headers: dict[str, str]) -> tuple[str, str]:
    normalized = {k.lower(): _validate_header_value(k, v) for k, v in headers.items()}
    sorted_keys = sorted(normalized)
    canonical = "".join(f"{k}:{normalized[k]}\n" for k in sorted_keys)
    signed = ";".join(sorted_keys)
    return canonical, signed


def _compute_sigv4_signature(
    *,
    secret_access_key: str,
    date_stamp: str,
    amz_date: str,
    region: str,
    canonical_request: str,
) -> tuple[str, str]:
    credential_scope = f"{date_stamp}/{region}/{_SERVICE}/aws4_request"
    digest = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = f"{_ALGORITHM}\n{amz_date}\n{credential_scope}\n{digest}"

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, _SERVICE)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return credential_scope, signature


def presign_r2_url(
    method: PresignMethod,
    endpoint: str,
    bucket: str,
    key: str,
    access_key_id: str,
    secret_access_key: str,
    *,
    expires_in: int = 900,
    region: str = "auto",
    now: datetime | None = None,
    content_type: str | None = None,
) -> str:
    """Generate a path-style AWS SigV4 presigned URL compatible with Cloudflare R2."""
    verb = _validate_method(method)
    _validate_credentials(access_key_id, secret_access_key)
    valid_region = _validate_region(region)
    valid_expires = validate_expires_in(expires_in)
    valid_bucket = validate_bucket_name(bucket)
    valid_key = validate_object_key(key)
    scheme, host, base_path = _parse_endpoint(endpoint)

    ts = _to_utc(now)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    credential_scope = f"{date_stamp}/{valid_region}/{_SERVICE}/aws4_request"

    headers: dict[str, str] = {"host": host}
    if content_type is not None:
        headers["content-type"] = content_type
    canonical_headers, signed_headers = _canonical_headers(headers)

    query_params = {
        "X-Amz-Algorithm": _ALGORITHM,
        "X-Amz-Credential": f"{access_key_id}/{credential_scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(valid_expires),
        "X-Amz-SignedHeaders": signed_headers,
    }
    encoded_pairs = sorted(
        (_uri_encode(k), _uri_encode(v)) for k, v in query_params.items()
    )
    canonical_query = "&".join(f"{k}={v}" for k, v in encoded_pairs)
    canonical_uri = _canonical_uri(base_path, valid_bucket, valid_key)

    canonical_request = (
        f"{verb}\n{canonical_uri}\n{canonical_query}\n"
        f"{canonical_headers}\n{signed_headers}\n{_UNSIGNED_PAYLOAD}"
    )
    _, signature = _compute_sigv4_signature(
        secret_access_key=secret_access_key,
        date_stamp=date_stamp,
        amz_date=amz_date,
        region=valid_region,
        canonical_request=canonical_request,
    )
    return f"{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"


def sign_r2_headers(
    method: PresignMethod,
    endpoint: str,
    bucket: str,
    key: str,
    access_key_id: str,
    secret_access_key: str,
    *,
    payload: bytes | None = None,
    region: str = "auto",
    now: datetime | None = None,
    content_type: str | None = None,
) -> dict[str, str]:
    """Build AWS SigV4 Authorization headers for direct path-style httpx requests to R2."""
    verb = _validate_method(method)
    _validate_credentials(access_key_id, secret_access_key)
    valid_region = _validate_region(region)
    valid_bucket = validate_bucket_name(bucket)
    valid_key = validate_object_key(key)
    _, host, base_path = _parse_endpoint(endpoint)

    ts = _to_utc(now)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    payload_hash = (
        hashlib.sha256(payload).hexdigest() if payload is not None else _UNSIGNED_PAYLOAD
    )

    headers_to_sign: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if content_type is not None:
        headers_to_sign["content-type"] = content_type

    canonical_headers, signed_headers = _canonical_headers(headers_to_sign)
    canonical_uri = _canonical_uri(base_path, valid_bucket, valid_key)
    canonical_request = (
        f"{verb}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )
    credential_scope, signature = _compute_sigv4_signature(
        secret_access_key=secret_access_key,
        date_stamp=date_stamp,
        amz_date=amz_date,
        region=valid_region,
        canonical_request=canonical_request,
    )
    result: dict[str, str] = {
        "Authorization": (
            f"{_ALGORITHM} Credential={access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if content_type is not None:
        result["Content-Type"] = _validate_header_value("Content-Type", content_type)
    return result
