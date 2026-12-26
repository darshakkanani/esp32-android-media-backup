"""
r2_storage.py — Cloudflare R2 Object Storage for PixelVault
============================================================
Stores all user backup files (media, documents, APKs, JSON payloads, VCFs,
recovery files) in Cloudflare R2 using the S3-compatible API (`boto3`).

Environment variables:
  R2_ACCOUNT_ID          Cloudflare Account ID (builds default endpoint URL)
  R2_ENDPOINT_URL        Optional override endpoint URL
  R2_ACCESS_KEY_ID       R2 API token Access Key ID
  R2_SECRET_ACCESS_KEY   R2 API token Secret Access Key
  R2_BUCKET_NAME         Target R2 bucket name
  R2_KEY_PREFIX          Optional prefix for all object keys (default: "")

Object key layout (strictly isolated per user & device):
  <prefix>users/<user_id>/<stored_rel>
  <prefix>users/<user_id>/devices/<device_id>/<stored_rel>
"""

from __future__ import annotations

import logging
import mimetypes
import os
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("server.r2")

_LOCK = threading.Lock()
_CLIENT = None
_ENABLED = False
_BUCKET = ""
_ENDPOINT = ""
_PREFIX = ""
_BOTO_AVAILABLE = False

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError
    _BOTO_AVAILABLE = True
except ImportError:
    boto3 = None  # type: ignore[assignment]
    Config = None  # type: ignore[assignment]
    ClientError = Exception  # type: ignore[assignment,misc]


def _clean_prefix(raw: str) -> str:
    p = (raw or "").strip().strip("/")
    return f"{p}/" if p else ""


def init_r2() -> bool:
    """Initialize Cloudflare R2 client from environment variables.

    Returns True if R2 is configured and ready, False otherwise.
    """
    global _CLIENT, _ENABLED, _BUCKET, _ENDPOINT, _PREFIX
    with _LOCK:
        account_id = os.environ.get("R2_ACCOUNT_ID", "").strip()
        endpoint = os.environ.get("R2_ENDPOINT_URL", "").strip()
        access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
        secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
        bucket = os.environ.get("R2_BUCKET_NAME", "").strip()
        prefix = _clean_prefix(os.environ.get("R2_KEY_PREFIX", ""))

        if not endpoint and account_id:
            endpoint = f"https://{account_id}.r2.cloudflarestorage.com"

        _BUCKET = bucket
        _ENDPOINT = endpoint
        _PREFIX = prefix

        if not (bucket and access_key and secret_key and endpoint):
            _CLIENT = None
            _ENABLED = False
            log.info("Cloudflare R2 not configured (missing R2_* env vars); using DB + local disk.")
            return False

        if not _BOTO_AVAILABLE:
            _CLIENT = None
            _ENABLED = False
            log.warning("Cloudflare R2 env vars set, but boto3 is not installed. Run: pip install boto3")
            return False

        _CLIENT = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            region_name="auto",
            config=Config(
                signature_version="s3v4",
                retries={"max_attempts": 3, "mode": "standard"},
            ),
        )
        _ENABLED = True
        log.info("Cloudflare R2 initialized (bucket=%s, endpoint=%s)", bucket, endpoint)
        return True


def is_enabled() -> bool:
    return _ENABLED and _CLIENT is not None


def is_cloud_only() -> bool:
    """Return True when R2 is active and local disk copies should NOT be retained."""
    if not is_enabled():
        return False
    val = os.environ.get("R2_ONLY_STORAGE", "true").strip().lower()
    return val not in ("0", "false", "no", "off")


def get_bucket() -> str:
    return _BUCKET


def user_prefix(user_id: str, device_id: str = "") -> str:
    """Return the R2 key prefix scoped strictly to a user (and optional device)."""
    uid = str(user_id).strip().strip("/")
    did = str(device_id).strip().strip("/")
    if did and did.lower() not in ("default", "primary"):
        return f"{_PREFIX}users/{uid}/devices/{did}/"
    return f"{_PREFIX}users/{uid}/"


def object_key(user_id: str, stored_rel: str, device_id: str = "default") -> str:
    """Build deterministic, user-isolated R2 object key."""
    rel = str(stored_rel).replace("\\", "/").lstrip("/")
    return f"{user_prefix(user_id, device_id)}{rel}"


def upload_file(
    user_id: str,
    stored_rel: str,
    file_path: Path,
    *,
    content_type: Optional[str] = None,
    device_id: str = "default",
    metadata: Optional[dict[str, str]] = None,
) -> Optional[str]:
    """Upload a local file to Cloudflare R2. Returns the object key or None if skipped/failed."""
    if not is_enabled():
        return None
    if not file_path.exists() or not file_path.is_file():
        return None
    key = object_key(user_id, stored_rel, device_id=device_id)
    ctype = content_type or mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    extra: dict[str, Any] = {"ContentType": ctype}
    if metadata:
        extra["Metadata"] = {str(k): str(v) for k, v in metadata.items() if v is not None}
    try:
        _CLIENT.upload_file(str(file_path), _BUCKET, key, ExtraArgs=extra)
        log.info("R2 PUT  %s (%d bytes)", key, file_path.stat().st_size)
        return key
    except Exception as exc:
        log.warning("R2 upload_file failed for %s: %s", key, exc)
        return None


def upload_bytes(
    user_id: str,
    stored_rel: str,
    data: bytes,
    *,
    content_type: str = "application/octet-stream",
    device_id: str = "default",
    metadata: Optional[dict[str, str]] = None,
) -> Optional[str]:
    """Upload raw bytes to Cloudflare R2. Returns the object key or None if skipped/failed."""
    if not is_enabled():
        return None
    key = object_key(user_id, stored_rel, device_id=device_id)
    kwargs: dict[str, Any] = {
        "Bucket": _BUCKET,
        "Key": key,
        "Body": data,
        "ContentType": content_type,
    }
    if metadata:
        kwargs["Metadata"] = {str(k): str(v) for k, v in metadata.items() if v is not None}
    try:
        _CLIENT.put_object(**kwargs)
        log.info("R2 PUT  %s (%d bytes)", key, len(data))
        return key
    except Exception as exc:
        log.warning("R2 upload_bytes failed for %s: %s", key, exc)
        return None


def download_by_key(key: str) -> Optional[bytes]:
    """Download object bytes directly by full R2 key."""
    if not is_enabled():
        return None
    try:
        resp = _CLIENT.get_object(Bucket=_BUCKET, Key=key)
        return resp["Body"].read()
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code not in ("NoSuchKey", "404", "NotFound"):
            log.warning("R2 download_by_key failed for %s: %s", key, exc)
        return None
    except Exception as exc:
        log.warning("R2 download_by_key failed for %s: %s", key, exc)
        return None


def download_bytes(user_id: str, stored_rel: str, device_id: str = "default") -> Optional[bytes]:
    """Download a user's object bytes from Cloudflare R2."""
    return download_by_key(object_key(user_id, stored_rel, device_id=device_id))


def delete_object(user_id: str, stored_rel: str, device_id: str = "default") -> bool:
    if not is_enabled():
        return False
    key = object_key(user_id, stored_rel, device_id=device_id)
    try:
        _CLIENT.delete_object(Bucket=_BUCKET, Key=key)
        return True
    except Exception as exc:
        log.warning("R2 delete_object failed for %s: %s", key, exc)
        return False


def delete_prefix(prefix: str) -> int:
    """Delete all R2 objects under a given prefix (handles pagination). Returns count deleted."""
    if not is_enabled():
        return 0
    deleted = 0
    token: Optional[str] = None
    try:
        while True:
            kwargs: dict[str, Any] = {"Bucket": _BUCKET, "Prefix": prefix, "MaxKeys": 1000}
            if token:
                kwargs["ContinuationToken"] = token
            resp = _CLIENT.list_objects_v2(**kwargs)
            objs = resp.get("Contents") or []
            if objs:
                batch = [{"Key": o["Key"]} for o in objs]
                _CLIENT.delete_objects(Bucket=_BUCKET, Delete={"Objects": batch, "Quiet": True})
                deleted += len(batch)
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")
    except Exception as exc:
        log.warning("R2 delete_prefix failed for %s: %s", prefix, exc)
    return deleted


def list_objects(prefix: str, max_keys: int = 1000) -> list[dict[str, Any]]:
    """List R2 objects under a prefix."""
    if not is_enabled():
        return []
    items: list[dict[str, Any]] = []
    token: Optional[str] = None
    try:
        while len(items) < max_keys:
            page_size = min(1000, max_keys - len(items))
            kwargs: dict[str, Any] = {"Bucket": _BUCKET, "Prefix": prefix, "MaxKeys": page_size}
            if token:
                kwargs["ContinuationToken"] = token
            resp = _CLIENT.list_objects_v2(**kwargs)
            for o in resp.get("Contents") or []:
                items.append({
                    "key": o["Key"],
                    "size": int(o.get("Size", 0)),
                    "last_modified": o["LastModified"].isoformat() if o.get("LastModified") else "",
                })
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")
    except Exception as exc:
        log.warning("R2 list_objects failed for %s: %s", prefix, exc)
    return items


def presigned_download_url(
    user_id: str,
    stored_rel: str,
    expires_in: int = 3600,
    device_id: str = "default",
) -> Optional[str]:
    """Generate a time-limited presigned GET URL for a user's object in R2."""
    if not is_enabled():
        return None
    key = object_key(user_id, stored_rel, device_id=device_id)
    try:
        return _CLIENT.generate_presigned_url(
            "get_object",
            Params={"Bucket": _BUCKET, "Key": key},
            ExpiresIn=max(60, min(int(expires_in), 86400)),
        )
    except Exception as exc:
        log.warning("R2 presigned_download_url failed for %s: %s", key, exc)
        return None


def status(check_connection: bool = False) -> dict[str, Any]:
    """Return R2 configuration and optional live connectivity status (no secrets)."""
    info: dict[str, Any] = {
        "enabled": is_enabled(),
        "cloud_only": is_cloud_only(),
        "boto3_installed": _BOTO_AVAILABLE,
        "bucket": _BUCKET or None,
        "endpoint": _ENDPOINT or None,
        "prefix": _PREFIX or "",
    }
    if not is_enabled():
        info["ok"] = False
        return info
    if check_connection:
        try:
            _CLIENT.head_bucket(Bucket=_BUCKET)
            info["ok"] = True
        except Exception as exc:
            info["ok"] = False
            info["error"] = str(exc)
    else:
        info["ok"] = True
    return info
