"""Strict XML-1.0 sanitized TwiML builders for Twilio ConversationRelay."""
from __future__ import annotations

import re
from typing import Mapping
from urllib.parse import urlparse
from xml.sax.saxutils import escape, quoteattr

_XML_ILLEGAL_C0_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _clean_xml_text(value: str) -> str:
    return _XML_ILLEGAL_C0_RE.sub("", str(value))


def _validate_ws_url(url: str, allow_local_ws: bool = False) -> str:
    clean = _clean_xml_text(url or "").strip()
    parsed = urlparse(clean)
    if parsed.scheme == "wss" and parsed.netloc:
        return clean
    if allow_local_ws and parsed.scheme == "ws" and parsed.hostname in {"127.0.0.1", "localhost"}:
        return clean
    raise ValueError(f"ConversationRelay URL must use wss:// scheme, got: {url!r}")


def _validate_http_url(url: str) -> str:
    clean = _clean_xml_text(url or "").strip()
    parsed = urlparse(clean)
    if parsed.scheme in {"https", "http"} and parsed.netloc:
        return clean
    raise ValueError(f"Action URL must use http(s):// scheme, got: {url!r}")


def build_conversation_relay_twiml(
    wss_url: str,
    action_url: str | None = None,
    welcome_greeting: str = "VoiceGuard AI online. State your transfer request and beneficiary ID.",
    voice: str = "Google.en-US-Chirp3-HD-Aoede",
    language: str = "en-US",
    dtmf_detection: bool = True,
    interruptible: bool = True,
    custom_parameters: Mapping[str, str] | None = None,
    allow_local_ws: bool = False,
) -> str:
    """Return strictly XML-escaped TwiML connecting a call to ConversationRelay."""
    safe_wss = _validate_ws_url(wss_url, allow_local_ws=allow_local_ws)
    connect_attrs = ""
    if action_url:
        connect_attrs = f" action={quoteattr(_validate_http_url(action_url))}"

    relay_attrs = " ".join([
        f"url={quoteattr(safe_wss)}",
        f"welcomeGreeting={quoteattr(_clean_xml_text(welcome_greeting))}",
        f"voice={quoteattr(_clean_xml_text(voice))}",
        f"language={quoteattr(_clean_xml_text(language))}",
        f"dtmfDetection={quoteattr('true' if dtmf_detection else 'false')}",
        f"interruptible={quoteattr('true' if interruptible else 'false')}",
    ])

    param_lines = []
    if custom_parameters:
        for k, v in sorted(custom_parameters.items()):
            param_lines.append(
                f"      <Parameter name={quoteattr(_clean_xml_text(k))} value={quoteattr(_clean_xml_text(v))}/>"
            )

    if param_lines:
        inner = "\n".join(param_lines)
        relay_xml = f"    <ConversationRelay {relay_attrs}>\n{inner}\n    </ConversationRelay>"
    else:
        relay_xml = f"    <ConversationRelay {relay_attrs}/>"

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f"  <Connect{connect_attrs}>\n"
        f"{relay_xml}\n"
        "  </Connect>\n"
        "</Response>"
    )


def build_gather_fallback_twiml(
    action_url: str,
    prompt_text: str,
    num_digits: int = 6,
    timeout: int = 8,
) -> str:
    """Return strictly escaped TwiML Gather fallback for DTMF step-up verification."""
    safe_action = _validate_http_url(action_url)
    digits = max(1, min(int(num_digits), 16))
    wait_s = max(2, min(int(timeout), 30))
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<Response>\n"
        f'  <Gather input="dtmf speech" numDigits="{digits}" timeout="{wait_s}" action={quoteattr(safe_action)}>\n'
        f"    <Say>{escape(_clean_xml_text(prompt_text))}</Say>\n"
        "  </Gather>\n"
        "  <Say>No verification received. Holding transfer for manual review.</Say>\n"
        "</Response>"
    )
