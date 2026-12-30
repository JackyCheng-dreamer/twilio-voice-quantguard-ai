"""Deterministic Twilio ConversationRelay stateful voice firewall."""
from __future__ import annotations

import copy
import hmac
import re
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

URGENCY_PATTERNS = [
    (r"\bimmediately\b|\bright now\b|\basap\b", 0.18, "urgency_pressure"),
    (r"\bdo not call back\b|\bdon't call back\b|\bkeep this confidential\b|\bsecret\b", 0.28, "isolation_secrecy"),
    (r"\bbypass\b|\bwaive\b|\bskip verification\b|\bno dual control\b", 0.30, "control_bypass"),
    (r"\bwire within\b|\bpenalty\b|\bdeal will collapse\b|\bclosing in\b", 0.16, "deadline_coercion"),
]

AUTHORITY_PATTERNS = [
    (r"\bi am the (cfo|ceo|chairman|founder|managing director)\b", 0.24, "authority_impersonation"),
    (r"\b(audit|board|executive) override\b", 0.22, "override_claim"),
]

DEFAULT_ALLOWLIST = frozenset({"ACCT-HK-001", "ACCT-SG-104", "SUPP-CLOUD-88", "SUPP-LOGISTICS-12"})


@dataclass
class SessionPolicy:
    max_auto_usd: float = 15000.0
    hard_dual_control_usd: float = 65000.0
    max_dtmf_attempts: int = 3
    step_up_pin: str = "482910"
    allowlist: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWLIST)


def _extract_amount_usd(text: str, custom_amount: float | None) -> float:
    if custom_amount is not None and custom_amount >= 0:
        return float(custom_amount)
    m_hkd = re.search(r"(?:hk\$|hkd\s*)([\d,]+(?:\.\d+)?)", text, flags=re.I)
    if m_hkd:
        val = float(m_hkd.group(1).replace(",", ""))
        return round(val / 7.80, 2)
    m_usd = re.search(r"(?:\$|usd\s*)([\d,]+(?:\.\d+)?)", text, flags=re.I)
    if m_usd:
        return float(m_usd.group(1).replace(",", ""))
    return 0.0


def _extract_beneficiary(text: str, fallback: str | None) -> str | None:
    m = re.search(r"\b((?:ACCT|SUPP)-[A-Z]{2,12}-\d{2,4})\b", text.upper())
    if m:
        return m.group(1)
    m_off = re.search(r"\b(OFFSHORE-[A-Z0-9-]+|UNVERIFIED-[A-Z0-9-]+)\b", text.upper())
    if m_off:
        return m_off.group(1)
    return fallback.upper() if fallback else None


class VoiceGuardSession:
    """Handles setup, prompt, interrupt, and dtmf ConversationRelay frames."""

    def __init__(self, policy: SessionPolicy | None = None) -> None:
        self.policy = policy or SessionPolicy()
        self.call_sid: str = ""
        self.caller: str = ""
        self.beneficiary: str | None = None
        self.amount_usd: float = 0.0
        self.risk_score: float = 0.0
        self.reasons: list[str] = []
        self.state: str = "INIT"
        self.dtmf_buffer: str = ""
        self.dtmf_attempts: int = 0
        self.interrupt_count: int = 0
        self._audit_log: list[dict[str, Any]] = []

    def _record(self, event_type: str, payload: Mapping[str, Any]) -> None:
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

    def _score_prompt(self, text: str) -> tuple[float, list[str]]:
        lower = text.lower()
        score = 0.0
        reasons: list[str] = []
        for pat, weight, label in URGENCY_PATTERNS + AUTHORITY_PATTERNS:
            if re.search(pat, lower):
                score += weight
                reasons.append(label)

        if self.beneficiary and self.beneficiary not in self.policy.allowlist:
            score += 0.35
            reasons.append(f"beneficiary_not_allowlisted:{self.beneficiary}")

        if self.amount_usd > self.policy.hard_dual_control_usd:
            score += 0.30
            reasons.append(f"exceeds_dual_control_cap:${self.amount_usd:,.0f}")
        elif self.amount_usd > self.policy.max_auto_usd:
            score += 0.14
            reasons.append(f"exceeds_auto_cap:${self.amount_usd:,.0f}")

        if "new account" in lower or "changed bank" in lower or "cayman" in lower or "offshore" in lower:
            score += 0.25
            reasons.append("bank_change_anomaly")

        clamped = max(0.0, min(1.0, score))
        return round(clamped, 4), reasons

    def handle_frame(self, frame: Mapping[str, Any]) -> dict[str, Any]:
        ftype = str(frame.get("type", "")).strip().lower()

        if ftype == "setup":
            self.call_sid = str(frame.get("callSid", "CA_LOCAL_SIM"))
            self.caller = str(frame.get("from", "unknown"))
            cp = frame.get("customParameters") or {}
            if isinstance(cp, Mapping):
                if cp.get("beneficiary"):
                    self.beneficiary = str(cp["beneficiary"]).upper()
                if cp.get("amount_usd") is not None:
                    try:
                        val = float(cp["amount_usd"])
                        if val >= 0:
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
                "reasons": list(self.reasons),
            }

        if self.state == "LOCKED_FRAUD_REVIEW":
            self._record("blocked_while_locked", {"input_type": ftype})
            return {
                "type": "text",
                "token": "Session locked for fraud review. Out-of-band treasurer sign-off required.",
                "last": True,
                "decision": "BLOCK_HOLD",
                "risk_score": 1.0,
                "reasons": list(self.reasons),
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
            inferred_ben = _extract_beneficiary(text, self.beneficiary)
            if inferred_ben:
                self.beneficiary = inferred_ben
            extracted_amt = _extract_amount_usd(text, None)
            if extracted_amt > 0:
                self.amount_usd = extracted_amt

            turn_score, turn_reasons = self._score_prompt(text)
            # Monotonic risk latch: a caller cannot erase earlier coercion flags by repeating politely.
            self.risk_score = max(self.risk_score, turn_score)
            for r in turn_reasons:
                if r not in self.reasons:
                    self.reasons.append(r)

            if self.risk_score >= 0.72:
                self.state = "BLOCK_HOLD"
                reply = (
                    f"Hold triggered. Risk score {self.risk_score:.2f} exceeds critical threshold. "
                    "Transfer frozen and escalated to dual-custody treasury callback."
                )
                decision = "BLOCK_HOLD"
            elif self.risk_score >= 0.30 or self.amount_usd > self.policy.max_auto_usd:
                self.state = "STEP_UP_DTMF"
                reply = (
                    f"Step-up verification required for ${self.amount_usd:,.0f}. "
                    "Please enter your 6-digit hardware authorization code on the keypad."
                )
                decision = "STEP_UP_DTMF"
            else:
                self.state = "ALLOW"
                reply = (
                    f"Request approved for {self.beneficiary or 'verified beneficiary'} "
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
                "reasons": list(self.reasons),
            }

        if ftype == "dtmf":
            digit = str(frame.get("digit", "")).strip()
            if not re.fullmatch(r"[0-9#*]+", digit):
                self._record("dtmf_invalid", {"digit": digit[:16]})
                return {"type": "text", "token": "Invalid keypad character.", "last": True, "decision": self.state, "risk_score": self.risk_score}

            if self.state == "BLOCK_HOLD":
                self._record("dtmf_denied_high_risk", {"digit_len": len(digit)})
                return {
                    "type": "text",
                    "token": "DTMF override disabled on high-risk coercion holds. Dual callback mandatory.",
                    "last": True,
                    "decision": "BLOCK_HOLD",
                    "risk_score": self.risk_score,
                    "reasons": list(self.reasons),
                }

            self.dtmf_buffer += digit
            if len(self.dtmf_buffer) < len(self.policy.step_up_pin):
                self._record("dtmf_digit", {"collected": len(self.dtmf_buffer)})
                return {
                    "type": "control",
                    "action": "collecting_dtmf",
                    "collected": len(self.dtmf_buffer),
                    "decision": "STEP_UP_DTMF",
                    "risk_score": self.risk_score,
                }

            candidate = self.dtmf_buffer[: len(self.policy.step_up_pin)]
            self.dtmf_buffer = ""
            if hmac.compare_digest(candidate, self.policy.step_up_pin):
                self.state = "ALLOW_VERIFIED"
                self._record("dtmf_verified", {"status": "ok"})
                return {
                    "type": "text",
                    "token": f"Step-up code verified. Release authorized for {self.beneficiary or 'beneficiary'} (${self.amount_usd:,.0f}).",
                    "last": True,
                    "decision": "ALLOW_VERIFIED",
                    "risk_score": self.risk_score,
                    "reasons": list(self.reasons),
                }

            self.dtmf_attempts += 1
            if self.dtmf_attempts >= self.policy.max_dtmf_attempts:
                self.state = "LOCKED_FRAUD_REVIEW"
                self.risk_score = 1.0
                self.reasons.append("max_dtmf_failures")
                self._record("dtmf_locked", {"attempts": self.dtmf_attempts})
                return {
                    "type": "text",
                    "token": "Maximum verification attempts exceeded. Session locked for fraud review.",
                    "last": True,
                    "decision": "LOCKED_FRAUD_REVIEW",
                    "risk_score": 1.0,
                    "reasons": list(self.reasons),
                }

            self._record("dtmf_mismatch", {"attempts": self.dtmf_attempts})
            rem = self.policy.max_dtmf_attempts - self.dtmf_attempts
            return {
                "type": "text",
                "token": f"Authorization code mismatch. {rem} attempt(s) remaining.",
                "last": True,
                "decision": "STEP_UP_DTMF",
                "risk_score": self.risk_score,
                "reasons": list(self.reasons),
            }

        self._record("unknown_frame", {"type": ftype})
        return {
            "type": "control",
            "action": "ignored_unknown_type",
            "decision": self.state,
            "risk_score": self.risk_score,
        }
