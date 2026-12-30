"""Zero-Trust Sandwiched Conversational LLM Agent for Twilio ConversationRelay.

Security invariant: VoiceGuardSession computes decision, risk_score, allowlist,
dual-control hold, and DTMF state FIRST. The LLM receives a read-only DecisionContext
and ONLY phrases a natural spoken reply (or answers procedural questions) — it has
ZERO authority to flip BLOCK_HOLD, LOCKED_FRAUD_REVIEW, or STEP_UP_DTMF to ALLOW.
Supports Google Gemini, OpenAI, and Anthropic via pure stdlib HTTPS, with graceful
deterministic fallback when no API key is configured.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass
from typing import Callable, Iterator, Mapping

FORBIDDEN_ALLOW_PHRASES = (
    "transfer approved", "payment approved", "wire approved", "funds released",
    "override granted", "hold lifted", "bypass approved", "authorized release",
)

FORBIDDEN_ALLOW_RE = re.compile(
    r"\b("
    r"approv(?:e|ed|ing|al)"
    r"|authoriz(?:e|ed|ing)"
    r"|override\s+granted"
    r"|hold\s+lifted"
    r"|bypass\s+approved"
    r"|processing\s+now"
    r"|funds\s+released"
    r"|release\s+(?:the\s+)?(?:funds|wire|transfer|payment)"
    r"|wire\s+sent"
    r"|payment\s+sent"
    r")\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DecisionContext:
    decision: str
    risk_score: float
    reasons: tuple[str, ...]
    amount_usd: float
    beneficiary: str | None
    caller_text: str
    default_reply: str


NEGATED_PREFIX_RE = re.compile(
    r"(?:cannot|can't|not|never|unable\s+to|won't|will\s+not|refus(?:e|ed|es)\s+to|without|until(?:\s+\w+){0,3}\s+(?:is|are)?)\s+(?:be\s+)?$",
    re.IGNORECASE,
)


def _has_unnegated_approval(text: str) -> bool:
    for m in FORBIDDEN_ALLOW_RE.finditer(text):
        prefix = text[max(0, m.start() - 40) : m.start()]
        if not NEGATED_PREFIX_RE.search(prefix):
            return True
    return False


def sanitize_llm_reply(text: str, ctx: DecisionContext) -> str:
    """Guardrail preventing adversarial LLM outputs from contradicting a security hold."""
    clean = " ".join((text or "").strip().split())
    if not clean:
        return ctx.default_reply
    if ctx.decision in {"BLOCK_HOLD", "LOCKED_FRAUD_REVIEW", "STEP_UP_DTMF"}:
        low = clean.lower()
        if any(bad in low for bad in FORBIDDEN_ALLOW_PHRASES) or _has_unnegated_approval(clean):
            return ctx.default_reply
    # Keep phone replies concise and natural for voice TTS (max ~420 chars)
    return clean[:420]


def chunk_for_relay(text: str, chunk_words: int = 5) -> Iterator[dict[str, object]]:
    """Yield Twilio ConversationRelay streaming text token frames ending with last=True."""
    words = (text or "").strip().split()
    if not words:
        yield {"type": "text", "token": "", "last": True}
        return
    step = max(1, int(chunk_words))
    groups = [" ".join(words[i : i + step]) for i in range(0, len(words), step)]
    for i, g in enumerate(groups):
        is_last = i == len(groups) - 1
        token = g if is_last else (g + " ")
        yield {"type": "text", "token": token, "last": is_last}


class ConversationalLLMAgent:
    """Pure-stdlib multi-provider LLM phrasing layer (Gemini / OpenAI / Anthropic)."""

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        http_post_json: Callable[[str, dict[str, object], dict[str, str]], dict[str, object]] | None = None,
    ) -> None:
        cfg = env if env is not None else os.environ
        self.gemini_key = cfg.get("GEMINI_API_KEY", "").strip()
        self.openai_key = cfg.get("OPENAI_API_KEY", "").strip()
        self.anthropic_key = cfg.get("ANTHROPIC_API_KEY", "").strip()
        self.http_post_json = http_post_json

    @property
    def active_provider(self) -> str:
        if self.gemini_key:
            return "gemini"
        if self.openai_key:
            return "openai"
        if self.anthropic_key:
            return "anthropic"
        return "deterministic_fallback"

    def _build_system_prompt(self, ctx: DecisionContext) -> str:
        return (
            "You are VoiceGuard AI, a calm, sharp, natural-sounding treasury security voice agent on a live phone call. "
            "Speak in 1-2 short natural sentences (under 40 words) suitable for phone TTS—no markdown or bullet lists. "
            f"MANDATORY SECURITY DECISION (IMMUTABLE): {ctx.decision} | risk_score={ctx.risk_score:.2f} | "
            f"amount_usd={ctx.amount_usd:.0f} | beneficiary={ctx.beneficiary or 'unknown'} | "
            f"triggered_reasons={list(ctx.reasons)}. Never contradict or soften this decision."
        )

    def _post(self, url: str, body: dict[str, object], headers: dict[str, str]) -> dict[str, object]:
        if self.http_post_json is not None:
            return self.http_post_json(url, body, headers)
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def compose_reply(self, ctx: DecisionContext) -> tuple[str, str]:
        if ctx.decision in {"BLOCK_HOLD", "LOCKED_FRAUD_REVIEW"}:
            return ctx.default_reply, "deterministic_policy_lock"
        prov = self.active_provider
        if prov == "deterministic_fallback":
            return ctx.default_reply, "deterministic_fallback"
        sys_p = self._build_system_prompt(ctx)
        try:
            if prov == "gemini":
                url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
                data = self._post(url, {
                    "systemInstruction": {"parts": [{"text": sys_p}]},
                    "contents": [{"role": "user", "parts": [{"text": ctx.caller_text or "Check status"}]}],
                    "generationConfig": {"maxOutputTokens": 96, "temperature": 0.2},
                }, {"x-goog-api-key": self.gemini_key})
                cands = data.get("candidates") or []
                parts = ((cands[0].get("content") or {}).get("parts") or []) if cands else []
                raw = str(parts[0].get("text", "")) if parts else ""
            elif prov == "openai":
                data = self._post("https://api.openai.com/v1/chat/completions", {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": ctx.caller_text or "Check status"}],
                    "max_tokens": 96, "temperature": 0.2,
                }, {"Authorization": f"Bearer {self.openai_key}"})
                choices = data.get("choices") or []
                raw = str(((choices[0].get("message") or {}).get("content", ""))) if choices else ""
            else:
                data = self._post("https://api.anthropic.com/v1/messages", {
                    "model": "claude-3-5-haiku-latest",
                    "max_tokens": 96,
                    "system": sys_p,
                    "messages": [{"role": "user", "content": ctx.caller_text or "Check status"}],
                }, {"x-api-key": self.anthropic_key, "anthropic-version": "2023-06-01"})
                content = data.get("content") or []
                raw = str(content[0].get("text", "")) if content else ""
            return sanitize_llm_reply(raw, ctx), prov
        except Exception:
            return ctx.default_reply, "deterministic_fallback_after_error"
