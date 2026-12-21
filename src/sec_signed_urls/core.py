"""HMAC-SHA256 expiring signed URLs with scope and IP binding."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlparse

_RESERVED_PARAMS = frozenset({"expires", "scope", "ip", "signature"})


@dataclass(frozen=True, slots=True)
class VerifyResult:
    ok: bool
    reason: str = ""
    expires_at: int = 0
    scope: str = ""

    def to_dict(self):
        return {
            "ok": self.ok,
            "reason": self.reason,
            "expires_at": self.expires_at,
            "scope": self.scope,
        }


def _has_control_chars(*values):
    return any("\r" in v or "\n" in v or "\x00" in v for v in values)


def _canonical(method, scheme, netloc, path, query, expires, scope, ip):
    parts = [
        method.upper(),
        scheme.lower(),
        netloc.lower(),
        path,
        query,
        str(int(expires)),
        scope,
        ip or "",
    ]
    return "\n".join(parts)


def sign_url(secret, method, url, expires_at, scope="", ip=""):
    parsed = urlparse(str(url))
    path = parsed.path or "/"
    exp = int(expires_at)
    base_params = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k not in _RESERVED_PARAMS
    ]
    canonical_query = urlencode(sorted(base_params))
    if _has_control_chars(method, parsed.scheme, parsed.netloc, path, scope, ip or ""):
        raise ValueError("control characters are not allowed in signed URL fields")
    payload = _canonical(
        method,
        parsed.scheme,
        parsed.netloc,
        path,
        canonical_query,
        exp,
        scope,
        ip,
    )
    signature = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    out_params = [*base_params, ("expires", str(exp)), ("scope", scope)]
    if ip:
        out_params.append(("ip", ip))
    out_params.append(("signature", signature))
    return f"{parsed.scheme}://{parsed.netloc}{path}?{urlencode(out_params)}"


def verify_url(secret, method, signed_url, scope="", ip="", now=None):
    now = time.time() if now is None else float(now)
    parsed = urlparse(str(signed_url))
    path = parsed.path or "/"
    if _has_control_chars(method, parsed.scheme, parsed.netloc, path, scope, ip or ""):
        return VerifyResult(False, "invalid control characters")
    raw_params = parse_qsl(parsed.query, keep_blank_values=True)
    reserved: dict[str, str] = {}
    extra_params: list[tuple[str, str]] = []
    for k, v in raw_params:
        if k in _RESERVED_PARAMS:
            if k in reserved:
                return VerifyResult(False, f"duplicate parameter: {k}")
            reserved[k] = v
        else:
            extra_params.append((k, v))
    try:
        expires = int(reserved.get("expires", "0"))
    except ValueError:
        return VerifyResult(False, "invalid expires")
    if expires <= now:
        return VerifyResult(False, "expired", expires, scope)
    if reserved.get("scope", "") != scope:
        return VerifyResult(False, "scope mismatch", expires, reserved.get("scope", ""))
    bound_ip = reserved.get("ip", "")
    if bound_ip and bound_ip != ip:
        return VerifyResult(False, "ip mismatch", expires, scope)
    canonical_query = urlencode(sorted(extra_params))
    payload = _canonical(
        method,
        parsed.scheme,
        parsed.netloc,
        path,
        canonical_query,
        expires,
        scope,
        bound_ip,
    )
    expected = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, reserved.get("signature", "")):
        return VerifyResult(False, "invalid signature", expires, scope)
    return VerifyResult(True, "", expires, scope)
