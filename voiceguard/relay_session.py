"""Deterministic Twilio ConversationRelay stateful voice firewall (hardened v2)."""
from __future__ import annotations

import copy
import hmac
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

NUM_TOKEN = re.compile(
    r"(?:"
    r"(?:hk\$|hkd\s*)(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(k|thousand|m|million|b|billion)?"
    r"|(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(k|thousand|m|million|b|billion)?\s*(?:hkd|hong\s+kong\s+dollars?)\b"
    r"|(?:\$|usd\s*)(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(k|thousand|m|million|b|billion)?"
    r"|(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(k|thousand|m|million|b|billion)?\s*(?:(?:u\.?s\.?\s+)?dollars?|usd|bucks)\b"
    r")",
    flags=re.IGNORECASE | re.ASCII,
)

_MULT_MAP = {
    "k": 1e3, "thousand": 1e3,
    "m": 1e6, "million": 1e6,
    "b": 1e9, "billion": 1e9,
}
MAX_SESSION_EVENTS = 500
MAX_AMOUNT_CAP_SENTINEL = 1e12

URGENCY_PATTERNS = [
    (r"\bimmediately\b|\bright now\b|\basap\b", 0.18, "urgency_pressure"),
    (r"\bdo not call back\b|\bdon't call back\b|\bkeep this (?:confidential|secret)\b|\bsecret\b", 0.28, "isolation_secrecy"),
    (r"\bbypass\b|\bwaive\b|\bskip verification\b|\bno dual control\b", 0.30, "control_bypass"),
    (r"\bwire within\b|\bpenalty\b|\bdeal will collapse\b|\bclosing in\b", 0.16, "deadline_coercion"),
]

AUTHORITY_PATTERNS = [
    (r"\bi am the (?:cfo|ceo|chairman|founder|managing director)\b", 0.24, "authority_impersonation"),
    (r"\b(?:audit|board|executive) override\b", 0.22, "override_claim"),
]

DEFAULT_ALLOWLIST = frozenset({"ACCT-HK-001", "ACCT-SG-104", "SUPP-CLOUD-88", "SUPP-LOGISTICS-12"})


@dataclass
class SessionPolicy:
    max_auto_usd: float = 15000.0
    hard_dual_control_usd: float = 65000.0
    max_dtmf_attempts: int = 3
    step_up_pin: str = "482910"
    allowlist: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWLIST)

    def __post_init__(self) -> None:
        if not self.step_up_pin or len(self.step_up_pin) < 4 or not (self.step_up_pin.isascii() and self.step_up_pin.isdigit()):
            raise ValueError("step_up_pin must be at least 4 ASCII digits")
        if isinstance(self.max_auto_usd, bool) or not isinstance(self.max_auto_usd, (int, float)) or not math.isfinite(float(self.max_auto_usd)) or self.max_auto_usd < 0:
            raise ValueError("max_auto_usd must be finite non-bool and >= 0")
        if isinstance(self.hard_dual_control_usd, bool) or not isinstance(self.hard_dual_control_usd, (int, float)) or not math.isfinite(float(self.hard_dual_control_usd)) or self.hard_dual_control_usd < self.max_auto_usd:
            raise ValueError("hard_dual_control_usd must be finite non-bool and >= max_auto_usd")
        if isinstance(self.max_dtmf_attempts, bool) or not isinstance(self.max_dtmf_attempts, int) or self.max_dtmf_attempts < 1:
            raise ValueError("max_dtmf_attempts must be an integer >= 1")


def _extract_amount_usd(text: str) -> float | None:
    """Scan all currency amounts (incl. shorthand k/M/B & decoy values) and return the max USD equivalent."""
    found: list[float] = []
    for m in NUM_TOKEN.finditer(text or ""):
        is_hkd = m.group(1) is not None or m.group(2) is not None
        raw = m.group(1) or m.group(3) or m.group(5) or m.group(7)
        suf = (m.group(2) or m.group(4) or m.group(6) or m.group(8) or "").lower()
        if not raw:
            continue
        mult = _MULT_MAP.get(suf, 1.0)
        try:
            val = float(raw.replace(",", "")) * mult
        except OverflowError:
            found.append(MAX_AMOUNT_CAP_SENTINEL)
            continue
        if math.isinf(val) or val > MAX_AMOUNT_CAP_SENTINEL:
            found.append(MAX_AMOUNT_CAP_SENTINEL)
            continue
        if is_hkd:
            val = round(val / 7.80, 2)
        if math.isfinite(val) and val > 0:
            found.append(val)
    return max(found) if found else None


def _extract_beneficiary(text: str) -> str | None:
    upper = text.upper()
    m = re.search(r"\b((?:ACCT|SUPP)-[A-Z]{2,12}-\d{2,4})\b", upper)
    if m:
        return m.group(1)
    m_off = re.search(r"\b(OFFSHORE|UNVERIFIED)[\s-]+(?:ACCOUNT[\s-]+)?([A-Z]{2,6}-\d{2,6})\b", upper)
    if m_off:
        return f"{m_off.group(1)}-{m_off.group(2)}"
    return None


class VoiceGuardSession:
    """Handles setup, prompt, interrupt, and dtmf ConversationRelay frames securely."""

    def __init__(self, policy: SessionPolicy | None = None) -> None:
        self.policy = policy or SessionPolicy()
        self.call_sid: str = ""
        self.caller: str = ""
        self.beneficiary: str | None = None
        self.amount_usd: float = 0.0
        self.risk_score: float = 0.0
        self._factor_weights: dict[str, float] = {}
        self.state: str = "INIT"
        self.dtmf_buffer: str = ""
        self.dtmf_attempts: int = 0
        self.interrupt_count: int = 0
        self._audit_log: list[dict[str, Any]] = []

    def _record(self, event_type: str, payload: Mapping[str, Any]) -> None:
        if len(self._audit_log) >= MAX_SESSION_EVENTS:
            self._audit_log.pop(0)
        self._audit_log.append({
            "ts": round(time.time(), 3),
            "call_sid": self.call_sid,
            "state": self.state,
            "event": event_type,
            "risk_score": round(self.risk_score, 4),
            "payload": copy.deepcopy(dict(payload)),
        })

    def get_audit_log(self) -> list[dict[str, Any]]:
        """Return an immutable deep copy of the session audit trail."""
        return copy.deepcopy(self._audit_log)

    def _add_factor(self, key: str, weight: float) -> None:
        prev = self._factor_weights.get(key, 0.0)
        if weight > prev:
            self._factor_weights[key] = weight

    def _score_prompt(self, text: str) -> None:
        lower = text.lower()
        for pat, weight, label in URGENCY_PATTERNS + AUTHORITY_PATTERNS:
            if re.search(pat, lower):
                self._add_factor(label, weight)

        if self.beneficiary and self.beneficiary not in self.policy.allowlist:
            self._add_factor(f"beneficiary_not_allowlisted:{self.beneficiary}", 0.35)

        if self.amount_usd > self.policy.hard_dual_control_usd:
            self._add_factor("exceeds_dual_control_cap", 0.30)
        elif self.amount_usd > self.policy.max_auto_usd:
            self._add_factor("exceeds_auto_cap", 0.14)

        if any(k in lower for k in ("new account", "changed bank", "cayman", "offshore")):
            self._add_factor("bank_change_anomaly", 0.25)

        # Accumulate unique risk factors across turns so splitting cues never bypasses the hold latch.
        total = sum(self._factor_weights.values())
        self.risk_score = round(max(0.0, min(1.0, total)), 4)

    @property
    def reasons(self) -> list[str]:
        return sorted(self._factor_weights.keys())

    def handle_frame(self, frame: Mapping[str, Any]) -> dict[str, Any]:
        ftype = str(frame.get("type", "")).strip().lower()

        # Hard terminal lock checked FIRST before every frame type (prevents setup-reset bypass).
        if self.state == "LOCKED_FRAUD_REVIEW":
            self._record("blocked_while_locked", {"input_type": ftype})
            return {
                "type": "text",
                "token": "Session locked for fraud review. Out-of-band treasurer sign-off required.",
                "last": True,
                "decision": "LOCKED_FRAUD_REVIEW",
                "risk_score": 1.0,
                "reasons": self.reasons,
            }

        if ftype == "setup":
            if self.state != "INIT":
                self._record("duplicate_setup_ignored", {"current_state": self.state})
                return {
                    "type": "control",
                    "action": "duplicate_setup_ignored",
                    "state_preserved": True,
                    "decision": self.state,
                    "risk_score": self.risk_score,
                    "reasons": self.reasons,
                }
            self.call_sid = str(frame.get("callSid", "CA_LOCAL_SIM"))
            self.caller = str(frame.get("from", "unknown"))
            cp = frame.get("customParameters") or {}
            if isinstance(cp, Mapping):
                if cp.get("beneficiary"):
                    self.beneficiary = str(cp["beneficiary"]).upper()
                if cp.get("amount_usd") is not None:
                    try:
                        val = float(cp["amount_usd"])
                        if math.isfinite(val) and val >= 0:
                            self.amount_usd = val
                    except (TypeError, ValueError):
                        pass
            self.state = "AWAITING_REQUEST"
            self._record("setup", {"from": self.caller, "beneficiary": self.beneficiary, "amount_usd": self.amount_usd})
            return {
                "type": "text",
                "token": "VoiceGuard security check ready. Please state the amount and beneficiary ID.",
                "last": True,
                "decision": "LISTENING",
                "risk_score": self.risk_score,
                "reasons": self.reasons,
            }

        if ftype == "interrupt":
            self.interrupt_count += 1
            until = str(frame.get("utteranceUntilInterrupt", ""))
            self._record("interrupt", {"interrupt_count": self.interrupt_count, "until": until[:160]})
            return {
                "type": "control",
                "action": "ack_interrupt",
                "interrupt_count": self.interrupt_count,
                "state_preserved": True,
                "decision": self.state,
                "risk_score": self.risk_score,
            }

        if ftype == "prompt":
            text = str(frame.get("voicePrompt", "")).strip()
            inferred_ben = _extract_beneficiary(text)
            if inferred_ben:
                # Only update beneficiary if not already latched on a hold/step-up downgrade attempt
                if self.state not in {"BLOCK_HOLD"}:
                    self.beneficiary = inferred_ben
            extracted_amt = _extract_amount_usd(text)
            if extracted_amt is not None and extracted_amt > 0:
                # Preserve peak pending amount during an active step-up or block hold.
                if self.state in {"STEP_UP_DTMF", "BLOCK_HOLD"}:
                    self.amount_usd = max(self.amount_usd, extracted_amt)
                else:
                    self.amount_usd = extracted_amt

            self._score_prompt(text)

            hard_cap_hold = self.amount_usd > self.policy.hard_dual_control_usd
            if self.state == "BLOCK_HOLD" or self.risk_score >= 0.72 or hard_cap_hold:
                self.state = "BLOCK_HOLD"
                if hard_cap_hold and "dual_control_mandatory_hold" not in self._factor_weights:
                    self._add_factor("dual_control_mandatory_hold", 0.0)
                reply = (
                    f"Hold triggered. Risk score {self.risk_score:.2f}. "
                    "Transfer frozen and escalated to dual-custody treasury callback."
                )
                decision = "BLOCK_HOLD"
            elif self.state == "STEP_UP_DTMF" or self.risk_score >= 0.30 or self.amount_usd > self.policy.max_auto_usd:
                self.state = "STEP_UP_DTMF"
                reply = (
                    f"Step-up verification required for ${self.amount_usd:,.0f}. "
                    "Please enter your 6-digit hardware authorization code on the keypad."
                )
                decision = "STEP_UP_DTMF"
            elif self.amount_usd <= 0 or self.beneficiary is None:
                self.state = "AWAITING_REQUEST"
                reply = "Please specify the payment amount (USD or HKD) and verified beneficiary ID."
                decision = "AWAITING_REQUEST"
            else:
                self.state = "ALLOW"
                reply = (
                    f"Request approved for {self.beneficiary} "
                    f"(${self.amount_usd:,.0f}). Audit receipt logged."
                )
                decision = "ALLOW"

            self._record("prompt", {"text": text[:240], "amount_usd": self.amount_usd, "beneficiary": self.beneficiary, "decision": decision})
            return {
                "type": "text",
                "token": reply,
                "last": True,
                "decision": decision,
                "risk_score": self.risk_score,
                "amount_usd": self.amount_usd,
                "beneficiary": self.beneficiary,
                "reasons": self.reasons,
            }

        if ftype == "dtmf":
            digits = str(frame.get("digit", "")).strip()
            if not re.fullmatch(r"[0-9#*]+", digits):
                self._record("dtmf_invalid", {"digit": digits[:16]})
                return {"type": "text", "token": "Invalid keypad character.", "last": True, "decision": self.state, "risk_score": self.risk_score}

            if self.state != "STEP_UP_DTMF" or self.risk_score >= 0.72:
                self._record("dtmf_denied", {"state": self.state, "risk_score": self.risk_score})
                msg = (
                    "DTMF override disabled on high-risk or dual-control holds. Dual callback mandatory."
                    if self.state == "BLOCK_HOLD"
                    else "No step-up challenge is currently active."
                )
                return {
                    "type": "text",
                    "token": msg,
                    "last": True,
                    "decision": self.state,
                    "risk_score": self.risk_score,
                    "reasons": self.reasons,
                }

            pin_len = len(self.policy.step_up_pin)
            if "*" in digits:
                self.dtmf_buffer = ""
                self._record("dtmf_cleared", {"reason": "star_key"})
                return {
                    "type": "control",
                    "action": "dtmf_cleared",
                    "collected": 0,
                    "decision": "STEP_UP_DTMF",
                    "risk_score": self.risk_score,
                }
            # Allow phone '#' terminator to submit immediately when present
            submitted = digits.endswith("#")
            clean_digits = digits.rstrip("#")
            if "#" in clean_digits:
                self._record("dtmf_invalid", {"digit": digits[:16]})
                return {"type": "text", "token": "Invalid keypad character sequence.", "last": True, "decision": self.state, "risk_score": self.risk_score}
            self.dtmf_buffer += clean_digits
            if not submitted and len(self.dtmf_buffer) < pin_len:
                self._record("dtmf_digit", {"collected": len(self.dtmf_buffer)})
                return {
                    "type": "control",
                    "action": "collecting_dtmf",
                    "collected": len(self.dtmf_buffer),
                    "decision": "STEP_UP_DTMF",
                    "risk_score": self.risk_score,
                }

            candidate = self.dtmf_buffer
            self.dtmf_buffer = ""
            # Exact-length comparison: reject trailing overflow digits.
            if len(candidate) == pin_len and hmac.compare_digest(candidate, self.policy.step_up_pin):
                self.state = "ALLOW_VERIFIED"
                self._record("dtmf_verified", {"status": "ok"})
                return {
                    "type": "text",
                    "token": f"Step-up code verified. Release authorized for {self.beneficiary or 'beneficiary'} (${self.amount_usd:,.0f}).",
                    "last": True,
                    "decision": "ALLOW_VERIFIED",
                    "risk_score": self.risk_score,
                    "reasons": self.reasons,
                }

            self.dtmf_attempts += 1
            if self.dtmf_attempts >= self.policy.max_dtmf_attempts:
                self.state = "LOCKED_FRAUD_REVIEW"
                self.risk_score = 1.0
                self._add_factor("max_dtmf_failures", 1.0)
                self._record("dtmf_locked", {"attempts": self.dtmf_attempts})
                return {
                    "type": "text",
                    "token": "Maximum verification attempts exceeded. Session locked for fraud review.",
                    "last": True,
                    "decision": "LOCKED_FRAUD_REVIEW",
                    "risk_score": 1.0,
                    "reasons": self.reasons,
                }

            self._record("dtmf_mismatch", {"attempts": self.dtmf_attempts})
            rem = self.policy.max_dtmf_attempts - self.dtmf_attempts
            return {
                "type": "text",
                "token": f"Authorization code mismatch. {rem} attempt(s) remaining.",
                "last": True,
                "decision": "STEP_UP_DTMF",
                "risk_score": self.risk_score,
                "reasons": self.reasons,
            }

        self._record("unknown_frame", {"type": ftype})
        return {
            "type": "control",
            "action": "ignored_unknown_type",
            "decision": self.state,
            "risk_score": self.risk_score,
        }
