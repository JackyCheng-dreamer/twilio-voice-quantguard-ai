"""Judge-accessible outbound Twilio Calls API client with strict validation & safe dry-run."""
from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping

E164_RE = re.compile(r"^\+[1-9]\d{6,14}$", re.ASCII)
SID_RE = re.compile(r"^AC[0-9a-fA-F]{32}$")


def validate_e164(phone: str) -> str:
    clean = (phone or "").strip()
    if not E164_RE.fullmatch(clean):
        raise ValueError(f"Phone number must be strict E.164 (e.g. +14155550199), got: {phone!r}")
    return clean


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse((url or "").strip())
    if parsed.scheme == "https" and parsed.netloc:
        return url.strip()
    raise ValueError(f"PUBLIC_TWIML_URL must use https:// in live mode, got: {url!r}")


def trigger_outbound_call(
    to_number: str,
    env: Mapping[str, str] | None = None,
    dry_run: bool | None = None,
    http_post: Callable[[str, bytes, dict[str, str]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Initiate a live Twilio outbound call or return a validated dry-run payload."""
    safe_to = validate_e164(to_number)
    cfg = env if env is not None else os.environ
    sid = cfg.get("TWILIO_ACCOUNT_SID", "").strip()
    token = cfg.get("TWILIO_AUTH_TOKEN", "").strip()
    from_num = cfg.get("TWILIO_FROM_NUMBER", "").strip()
    twiml_url = cfg.get("PUBLIC_TWIML_URL", "").strip()

    creds_ready = bool(sid and token and from_num and twiml_url)
    use_dry_run = (not creds_ready) if dry_run is None else dry_run

    form = {
        "To": safe_to,
        "From": validate_e164(from_num) if from_num else "+15005550006",
        "Url": twiml_url or "https://example.invalid/twiml/inbound",
    }

    if use_dry_run:
        return {
            "ok": True,
            "mode": "dry_run",
            "live_call_placed": False,
            "reason": "twilio_credentials_unset" if not creds_ready else "explicit_dry_run",
            "trial_note": "Free Twilio trial accounts support inbound calls to the Twilio number; outbound to unverified numbers throws Error 21219.",
            "endpoint": f"https://api.twilio.com/2010-04-01/Accounts/{sid or 'AC_UNSET'}/Calls.json",
            "form": form,
        }

    if not creds_ready:
        raise RuntimeError("Live Twilio call requested but TWILIO_* env vars are incomplete")
    if not SID_RE.fullmatch(sid):
        raise ValueError("TWILIO_ACCOUNT_SID must match ^AC[0-9a-fA-F]{32}$")
    form["Url"] = _validate_https_url(twiml_url)

    endpoint = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json"
    body = urllib.parse.urlencode(form).encode("utf-8")
    basic = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")
    headers = {
        "Authorization": f"Basic {basic}",
        "Content-Type": "application/x-www-form-urlencoded",
    }

    if http_post is not None:
        resp = http_post(endpoint, body, headers)
    else:
        req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                resp = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw_err = err.read().decode("utf-8", errors="replace")
            try:
                parsed_err = json.loads(raw_err)
            except Exception:
                parsed_err = {"message": raw_err[:300]}
            return {
                "ok": False,
                "mode": "live",
                "live_call_placed": False,
                "http_status": err.code,
                "twilio_error_code": parsed_err.get("code"),
                "error": parsed_err.get("message", f"HTTP {err.code}"),
            }

    return {
        "ok": True,
        "mode": "live",
        "live_call_placed": True,
        "call_sid": resp.get("sid", ""),
        "status": resp.get("status", ""),
    }
