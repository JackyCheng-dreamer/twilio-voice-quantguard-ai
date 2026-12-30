"""Zero-dependency HTTP webhook & simulation server for VoiceGuard AI."""
from __future__ import annotations

import argparse
import hmac
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .outbound_dialer import trigger_outbound_call
from .relay_session import SessionPolicy, VoiceGuardSession
from .twilio_security import validate_twilio_signature
from .twiml_relay import build_conversation_relay_twiml


def _allowed_origin(origin: str | None, host: str | None) -> bool:
    if not origin:
        return True
    parsed = urllib.parse.urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    allowed = os.environ.get("VOICEGUARD_ALLOWED_ORIGINS", "").strip()
    if allowed:
        return origin in {o.strip() for o in allowed.split(",") if o.strip()}
    if host and parsed.netloc == host:
        return True
    return parsed.hostname in {"127.0.0.1", "localhost"}


def make_handler() -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_xml(self, code: int, xml_body: str) -> None:
            raw = xml_body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 262_144:
                raise ValueError("Payload too large")
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"ok": True, "service": "voiceguard-ai", "protocol": "Twilio ConversationRelay"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                body = self._read_body()
            except ValueError as exc:
                self._send_json(413, {"error": str(exc)})
                return

            if self.path == "/twiml/inbound":
                params = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True).items()}
                auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
                public_url = os.environ.get("PUBLIC_TWIML_URL", f"http://{self.headers.get('Host', '127.0.0.1')}{self.path}")
                if auth_token:
                    sig = self.headers.get("X-Twilio-Signature", "")
                    if not validate_twilio_signature(auth_token, public_url, params, sig):
                        self._send_json(403, {"error": "invalid_twilio_signature"})
                        return
                wss_url = os.environ.get("PUBLIC_RELAY_WSS_URL", "wss://example.invalid/ws/relay")
                xml = build_conversation_relay_twiml(
                    wss_url=wss_url,
                    custom_parameters={"caller": params.get("From", "unknown")},
                )
                self._send_xml(200, xml)
                return

            if not _allowed_origin(self.headers.get("Origin"), self.headers.get("Host")):
                self._send_json(403, {"error": "origin_forbidden"})
                return

            if self.path == "/api/relay/simulate":
                try:
                    data = json.loads(body.decode("utf-8"))
                    frames = data.get("frames", [])
                except Exception:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                pin = os.environ.get("VOICEGUARD_STEP_UP_PIN", "482910")
                sess = VoiceGuardSession(SessionPolicy(step_up_pin=pin))
                responses = [sess.handle_frame(f) for f in frames if isinstance(f, dict)]
                self._send_json(200, {"ok": True, "responses": responses, "audit_log": sess.get_audit_log()})
                return

            if self.path == "/api/call/trigger":
                admin_token = os.environ.get("VOICEGUARD_ADMIN_TOKEN", "").strip()
                if admin_token:
                    provided = self.headers.get("X-Admin-Token", "")
                    if not hmac.compare_digest(provided, admin_token):
                        self._send_json(401, {"error": "admin_token_required"})
                        return
                try:
                    data = json.loads(body.decode("utf-8"))
                    result = trigger_outbound_call(str(data.get("to", "")))
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)})
                    return
                self._send_json(200, result)
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="VoiceGuard AI Twilio Webhook Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler())
    print(f"VoiceGuard AI listening on http://{args.host}:{args.port}")
    httpd.serve_forever()


if __name__ == "__main__":
    main()
