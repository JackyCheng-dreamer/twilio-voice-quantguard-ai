"""RFC 2104 HMAC-SHA1 X-Twilio-Signature computation and verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Mapping


def build_signature_payload(url: str, params: Mapping[str, str] | None = None) -> str:
    """Concatenate normalized webhook URL with sorted POST key-value pairs."""
    clean_url = (url or "").strip()
    if not params:
        return clean_url
    parts = [clean_url]
    for key in sorted(params.keys()):
        parts.append(str(key))
        parts.append(str(params[key]))
    return "".join(parts)


def compute_twilio_signature(
    auth_token: str,
    url: str,
    params: Mapping[str, str] | None = None,
) -> str:
    """Compute Base64(HMAC-SHA1(auth_token, url + sorted(params)))."""
    if not auth_token or not url:
        raise ValueError("auth_token and url must be non-empty")
    payload = build_signature_payload(url, params).encode("utf-8")
    digest = hmac.new(auth_token.encode("utf-8"), payload, hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def validate_twilio_signature(
    auth_token: str,
    url: str,
    params: Mapping[str, str] | None,
    signature: str,
) -> bool:
    """Constant-time verification of X-Twilio-Signature header."""
    if not auth_token or not url or not signature:
        return False
    expected = compute_twilio_signature(auth_token, url, params)
    return hmac.compare_digest(expected, signature.strip())
