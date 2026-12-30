# VoiceGuard AI — Twilio ConversationRelay Treasury & Deepfake Coercion Firewall

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Interactive Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-10b981.svg)](https://jackycheng-dreamer.github.io/twilio-voice-quantguard-ai/)

Built for the **Twilio Voice AI Hackathon** (`$30,000 USD` prize pool, Devpost).

**VoiceGuard AI** is a zero-trust, real-time **Twilio ConversationRelay** voice defense agent with a **zero-dependency RFC 6455 WebSocket relay server (`/ws/relay`)** that intercepts urgent treasury wire-approval calls, accumulates social-engineering & deepfake coercion cues across turns, enforces mandatory dual-control holds above threshold, survives barge-in (`interrupt`) events without losing state, verifies 6-digit DTMF step-up codes in constant time, and writes an immutable deep-copied audit log.

## Live Interactive Console & Architecture
- **Live Console (Real Client-Side JS Port of `VoiceGuardSession`):** https://jackycheng-dreamer.github.io/twilio-voice-quantguard-ai/
- **Author:** Jacky Cheng (The University of Hong Kong Graduate) · [LinkedIn](https://www.linkedin.com/in/jacky-cheng-731130193/) · [GitHub](https://github.com/JackyCheng-dreamer)

```
Caller / Judge PSTN Phone
         │
         ▼
Twilio Programmable Voice  ──POST /twiml/inbound──▶  X-Twilio-Signature (HMAC-SHA1, fail-closed)
         │                                            │
         ▼                                            ▼
ConversationRelay (WSS /ws/relay) ◀───────────────  Strict XML-Escaped TwiML (C0-stripped)
  • Real RFC 6455 WebSocket handshake & frames        • Cumulative Risk Scorer [0, 1]
  • setup (single-use) / prompt / interrupt / dtmf    • Dual-Control Cap Hard Hold
  • Exact-length 6-digit constant-time DTMF           • Immutable Deep-Copied Audit Log
```

## Zero-Trust Sandwiched Streaming LLM (`voiceguard/llm_agent.py`)
Set `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` for live natural conversational responses streamed token-by-token over `/ws/relay` RFC 6455 frames. `VoiceGuardSession` always computes the security verdict **first**; adversarial LLM replies cannot contradict `BLOCK_HOLD` or `STEP_UP_DTMF`.

## Quick Start (Zero Third-Party Dependencies)
```bash
python3 -m unittest discover -s tests -v
export VOICEGUARD_INSECURE_DEV=1   # local testing only; remove in production!
export VOICEGUARD_ADMIN_TOKEN="replace_with_32byte_random_token"
python3 -m voiceguard.server --host 127.0.0.1 --port 8088
```

## Live Twilio PSTN Deployment & Trial Account Note
```bash
export TWILIO_ACCOUNT_SID="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
export TWILIO_AUTH_TOKEN="your_auth_token"
export TWILIO_FROM_NUMBER="+15005550006"
export PUBLIC_RELAY_WSS_URL="wss://your-tunnel.example.com/ws/relay"
export PUBLIC_TWIML_URL="https://your-tunnel.example.com/twiml/inbound"
export VOICEGUARD_STEP_UP_PIN="482910"
export VOICEGUARD_ADMIN_TOKEN="replace_with_32byte_random_token"
```
> **Important Twilio Trial Caveat:** Free Twilio trial accounts **can receive inbound calls** dialed by judges directly to the trial Twilio number (playing a brief Twilio trial announcement before connecting to `/twiml/inbound` + `/ws/relay`). Outbound API calls via `POST /api/call/trigger` to unverified judge phone numbers are blocked by Twilio (`Error 21219`) until the account is upgraded. Never leave `TWILIO_*` live credentials running without `VOICEGUARD_ADMIN_TOKEN` set — `/api/call/trigger` fails closed with HTTP `503` when unset.

## License
Apache License 2.0 — see [LICENSE](LICENSE).
