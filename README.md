# VoiceGuard AI — Twilio ConversationRelay Treasury & Deepfake Coercion Firewall

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Interactive Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-10b981.svg)](https://jackycheng-dreamer.github.io/twilio-voice-quantguard-ai/)

Built for the **Twilio Voice AI Hackathon** (`$30,000 USD` prize pool, Devpost).

**VoiceGuard AI** is a zero-trust, real-time **Twilio ConversationRelay** voice defense agent that intercepts urgent treasury wire-approval calls, scores social-engineering & deepfake coercion cues mid-conversation, handles natural barge-in (`interrupt`) events without dropping security state, enforces constant-time 6-digit DTMF step-up verification, and emits an immutable deep-copied audit log.

## Live Interactive Console & Architecture
- **Live Demo (Zero Install):** https://jackycheng-dreamer.github.io/twilio-voice-quantguard-ai/
- **Author:** Jacky Cheng (The University of Hong Kong Graduate) · [LinkedIn](https://www.linkedin.com/in/jacky-cheng-731130193/) · [GitHub](https://github.com/JackyCheng-dreamer)

```
Caller / Judge PSTN Phone
         │
         ▼
Twilio Programmable Voice  ──POST /twiml/inbound──▶  X-Twilio-Signature (HMAC-SHA1)
         │                                            │
         ▼                                            ▼
ConversationRelay (WSS)   ◀───────────────────────  Strict XML-Escaped TwiML
  • setup / prompt / interrupt / dtmf               • Coercion & Urgency Scorer [0,1]
  • Real-time barge-in resilience                   • Allowlist & Threshold Gate
  • 6-digit DTMF constant-time step-up              • Immutable JSON Audit Log
```

## Quick Start (Zero Third-Party Dependencies)
```bash
python3 -m unittest discover -s tests -v
python3 -m voiceguard.server --host 127.0.0.1 --port 8088
```

## Environment Variables for Live Twilio PSTN Call Trigger
```bash
export TWILIO_ACCOUNT_SID="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
export TWILIO_AUTH_TOKEN="your_auth_token"
export TWILIO_FROM_NUMBER="+15005550006"
export PUBLIC_RELAY_WSS_URL="wss://your-tunnel.example.com/ws/relay"
export PUBLIC_TWIML_URL="https://your-tunnel.example.com/twiml/inbound"
export VOICEGUARD_STEP_UP_PIN="482910"
export VOICEGUARD_ADMIN_TOKEN="replace_with_random_token"
```
> When Twilio credentials are unset, `voiceguard/outbound_dialer.py` runs strictly in `dry_run` mode and validates `E.164` numbers honestly (`"live_call_placed": false`).

## Security & Verification Properties
- Exact RFC 2104 `HMAC-SHA1` + Base64 `X-Twilio-Signature` validator using `hmac.compare_digest`.
- Strict XML attribute/text escaping (`xml.sax.saxutils.quoteattr`/`escape`) & `wss://` scheme enforcement.
- Constant-time DTMF verification with `3`-attempt hard fraud lock (`LOCKED_FRAUD_REVIEW`).
- RFC 6454 `Origin` check and optional `X-Admin-Token` guard on `/api/call/trigger`.
- No live credentials or PII stored in this repository.

## License
Apache License 2.0 — see [LICENSE](LICENSE).
