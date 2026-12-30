"""Zero-dependency HTTP webhook & RFC 6455 WebSocket ConversationRelay server."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

from .llm_agent import ConversationalLLMAgent, DecisionContext, chunk_for_relay
from .outbound_dialer import trigger_outbound_call
from .relay_session import SessionPolicy, VoiceGuardSession
from .twilio_security import validate_twilio_signature
from .twiml_relay import build_conversation_relay_twiml

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_BODY_BYTES = 262_144
MAX_WS_FRAME_BYTES = 65_536
MAX_WS_FRAGMENTS = 64
MAX_SIMULATE_FRAMES = 200
WS_SEMAPHORE = threading.BoundedSemaphore(64)


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    try:
        p = urllib.parse.urlparse(url)
        port_raw = p.port
    except ValueError:
        return None
    if p.scheme not in {"http", "https"} or not p.hostname:
        return None
    port = port_raw if port_raw is not None else (443 if p.scheme == "https" else 80)
    return (p.scheme, p.hostname.lower(), port)


def make_relay_token(secret: str, ts: int | None = None) -> str:
    t = int(time.time()) if ts is None else int(ts)
    sig = hmac.new(secret.encode("utf-8"), f"ws-relay:{t}".encode("ascii"), hashlib.sha256).hexdigest()
    return f"{t}.{sig}"


def verify_relay_token(secret: str, token: str, max_age_sec: int = 300) -> bool:
    if not secret or not token or "." not in token:
        return False
    ts_s, sig = token.split(".", 1)
    if not (ts_s.isascii() and ts_s.isdigit()):
        return False
    ts = int(ts_s)
    if abs(int(time.time()) - ts) > max_age_sec:
        return False
    expected = hmac.new(secret.encode("utf-8"), f"ws-relay:{ts}".encode("ascii"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def _allowed_origin(origin: str | None, host: str | None, env_map: Mapping[str, str] | None = None) -> bool:
    if not origin:
        return False
    orig_t = _origin_tuple(origin)
    if orig_t is None:
        return False
    env = env_map if env_map is not None else os.environ
    allowed = (env.get("VOICEGUARD_ALLOWED_ORIGINS") or "").strip()
    if allowed:
        return any(_origin_tuple(o.strip()) == orig_t for o in allowed.split(",") if o.strip())
    if host:
        host_t = _origin_tuple(f"{orig_t[0]}://{host}")
        if host_t is not None and orig_t == host_t:
            return True
    return False


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("WebSocket closed mid-frame")
        buf.extend(chunk)
    return bytes(buf)


def ws_recv_frame(
    sock: socket.socket,
    require_masked: bool = False,
    on_ping: Callable[[bytes], None] | None = None,
) -> tuple[int, bytes]:
    """Read a WebSocket message, reassembling RFC 6455 fragmented frames & handling interleaved control frames."""
    full_opcode = None
    chunks: list[bytes] = []
    total = 0
    while True:
        hdr = _read_exact(sock, 2)
        fin = bool(hdr[0] & 0x80)
        opcode = hdr[0] & 0x0F
        masked = bool(hdr[1] & 0x80)
        if require_masked and not masked:
            raise ValueError("Unmasked WebSocket client frame rejected (RFC 6455 §5.1)")
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", _read_exact(sock, 2))[0]
        elif length == 127:
            length = struct.unpack("!Q", _read_exact(sock, 8))[0]
        if opcode >= 0x8:  # RFC 6455 §5.5 control frames MUST NOT be fragmented and <= 125 bytes
            if not fin or length > 125:
                raise ValueError("Invalid RFC 6455 control frame")
        total += length
        if total > MAX_WS_FRAME_BYTES:
            raise ValueError("WebSocket frame too large")
        mask = _read_exact(sock, 4) if masked else b""
        payload = _read_exact(sock, length) if length else b""
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if opcode >= 0x8:
            if opcode == 0x9 and chunks:
                # Interleaved Ping mid-fragmentation: answer inline without dropping chunks
                if on_ping is not None:
                    on_ping(payload)
                continue
            return opcode, payload
        if full_opcode is None:
            if opcode == 0x0:
                raise ValueError("Unexpected continuation frame (RFC 6455 §5.4)")
            full_opcode = opcode
        elif opcode != 0x0:
            raise ValueError("Expected RFC 6455 continuation frame")
        if len(chunks) >= MAX_WS_FRAGMENTS:
            raise ValueError("Too many WebSocket continuation fragments")
        chunks.append(payload)
        if fin:
            return full_opcode, b"".join(chunks)


def ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", n))
    sock.sendall(bytes(hdr) + payload)


def make_handler(env: dict[str, str] | None = None) -> type[BaseHTTPRequestHandler]:
    def cfg(key: str, default: str = "") -> str:
        return (env.get(key, default) if env is not None else os.environ.get(key, default)).strip()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(15.0)

        def _cors_headers(self) -> None:
            origin = self.headers.get("Origin")
            if origin and _allowed_origin(origin, self.headers.get("Host"), env_map=env):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2, allow_nan=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._cors_headers()
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_xml(self, code: int, xml_body: str) -> None:
            raw = xml_body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> tuple[bytes | None, tuple[int, str] | None]:
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                return None, (411, "chunked_encoding_unsupported")
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return b"", None
            try:
                length = int(raw_len)
            except ValueError:
                return None, (400, "invalid_content_length")
            if length < 0:
                return None, (400, "negative_content_length")
            if length > MAX_BODY_BYTES:
                return None, (413, "payload_too_large")
            return (self.rfile.read(length) if length > 0 else b""), None

        def _serve_ws_relay(self) -> None:
            auth_token = cfg("TWILIO_AUTH_TOKEN")
            insecure_dev = cfg("VOICEGUARD_INSECURE_DEV") == "1"
            if auth_token and not insecure_dev:
                parsed_req = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed_req.query)
                rt = (qs.get("rt") or [""])[0]
                sig = self.headers.get("X-Twilio-Signature", "")
                pub_ws = cfg("PUBLIC_RELAY_WSS_URL", "")
                sig_url = f"{pub_ws}?{parsed_req.query}" if (pub_ws and parsed_req.query and "?" not in pub_ws) else pub_ws
                sig_ok = bool(pub_ws and sig and (validate_twilio_signature(auth_token, sig_url, {}, sig) or validate_twilio_signature(auth_token, pub_ws, {}, sig)))
                if not verify_relay_token(auth_token, rt) and not sig_ok:
                    self._send_json(403, {"error": "relay_auth_required"})
                    return
            ws_key = self.headers.get("Sec-WebSocket-Key", "").strip()
            if self.headers.get("Upgrade", "").lower() != "websocket" or not ws_key or not ws_key.isascii():
                self._send_json(400, {"error": "websocket_upgrade_required"})
                return
            if not WS_SEMAPHORE.acquire(blocking=False):
                self._send_json(503, {"error": "ws_capacity_reached"})
                return
            accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()

            pin = cfg("VOICEGUARD_STEP_UP_PIN", "482910")
            sess = VoiceGuardSession(SessionPolicy(step_up_pin=pin))
            llm_agent = ConversationalLLMAgent(env=env)
            sock = self.connection
            sock.settimeout(60.0)
            try:
                while True:
                    opcode, payload = ws_recv_frame(
                        sock,
                        require_masked=True,
                        on_ping=lambda p: ws_send_frame(sock, 0xA, p),
                    )
                    if opcode == 0x8:  # Close
                        ws_send_frame(sock, 0x8, b"")
                        break
                    if opcode == 0x9:  # Ping
                        ws_send_frame(sock, 0xA, payload)
                        continue
                    if opcode != 0x1:  # Text JSON only
                        continue
                    try:
                        frame = json.loads(payload.decode("utf-8"))
                    except Exception:
                        ws_send_frame(sock, 0x1, json.dumps({"type": "text", "token": "Malformed frame ignored.", "last": True}).encode("utf-8"))
                        continue
                    if not isinstance(frame, dict):
                        continue
                    resp = sess.handle_frame(frame)
                    # Twilio ConversationRelay accepts only official server messages (never internal type:"control")
                    if resp.get("type") != "text":
                        continue
                    if frame.get("type") == "prompt":
                        ctx = DecisionContext(
                            decision=str(resp.get("decision", sess.state)),
                            risk_score=float(resp.get("risk_score", sess.risk_score)),
                            reasons=tuple(resp.get("reasons", [])),
                            amount_usd=float(resp.get("amount_usd", sess.amount_usd)),
                            beneficiary=resp.get("beneficiary", sess.beneficiary),
                            caller_text=str(frame.get("voicePrompt", "")),
                            default_reply=str(resp.get("token", "")),
                        )
                        spoken, _llm_mode = llm_agent.compose_reply(ctx)
                        for tok_frame in chunk_for_relay(spoken):
                            out_msg = {"type": "text", "token": str(tok_frame["token"]), "last": bool(tok_frame["last"])}
                            ws_send_frame(sock, 0x1, json.dumps(out_msg, allow_nan=False).encode("utf-8"))
                    else:
                        wire = {"type": "text", "token": str(resp.get("token", "")), "last": bool(resp.get("last", True))}
                        ws_send_frame(sock, 0x1, json.dumps(wire, allow_nan=False).encode("utf-8"))
            except (ConnectionError, TimeoutError, socket.timeout, OSError, ValueError):
                return
            finally:
                WS_SEMAPHORE.release()
                self.close_connection = True

        def do_OPTIONS(self) -> None:  # noqa: N802
            origin = self.headers.get("Origin")
            if not _allowed_origin(origin, self.headers.get("Host"), env_map=env):
                self._send_json(403, {"error": "origin_forbidden"})
                return
            self.send_response(204)
            self._cors_headers()
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Admin-Token")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            route = urllib.parse.urlsplit(self.path).path
            if route == "/healthz":
                self._send_json(200, {"ok": True, "service": "voiceguard-ai", "protocol": "Twilio ConversationRelay RFC6455"})
                return
            if route == "/ws/relay":
                self._serve_ws_relay()
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            route = urllib.parse.urlsplit(self.path).path
            body, err = self._read_body()
            if err is not None:
                self._send_json(err[0], {"error": err[1]})
                return
            assert body is not None

            if route == "/twiml/inbound":
                try:
                    decoded = body.decode("utf-8")
                except UnicodeDecodeError:
                    self._send_json(400, {"error": "invalid_utf8"})
                    return
                parsed_qs = urllib.parse.parse_qs(decoded, keep_blank_values=True)
                params = {k: (v[0] if len(v) == 1 else v) for k, v in parsed_qs.items()}
                auth_token = cfg("TWILIO_AUTH_TOKEN")
                insecure_dev = cfg("VOICEGUARD_INSECURE_DEV") == "1"
                public_url = cfg("PUBLIC_TWIML_URL")
                if not auth_token and not insecure_dev:
                    self._send_json(503, {"error": "twilio_auth_token_required"})
                    return
                if auth_token:
                    if not public_url:
                        self._send_json(503, {"error": "public_twiml_url_required"})
                        return
                    sig = self.headers.get("X-Twilio-Signature", "")
                    if not validate_twilio_signature(auth_token, public_url, params, sig):
                        self._send_json(403, {"error": "invalid_twilio_signature"})
                        return
                raw_wss = cfg("PUBLIC_RELAY_WSS_URL")
                if auth_token and not insecure_dev and (not raw_wss or "example.invalid" in raw_wss):
                    self._send_json(503, {"error": "public_relay_wss_url_required"})
                    return
                wss_url = raw_wss or "wss://example.invalid/ws/relay"
                if auth_token:
                    sep = "&" if "?" in wss_url else "?"
                    wss_url = f"{wss_url}{sep}rt={make_relay_token(auth_token)}"
                caller_val = params.get("From", "unknown")
                caller = caller_val[0] if isinstance(caller_val, list) else str(caller_val)
                xml = build_conversation_relay_twiml(
                    wss_url=wss_url,
                    custom_parameters={"caller": caller},
                    allow_local_ws=insecure_dev,
                )
                self._send_xml(200, xml)
                return

            origin = self.headers.get("Origin")
            if origin is not None and not _allowed_origin(origin, self.headers.get("Host"), env_map=env):
                self._send_json(403, {"error": "origin_forbidden"})
                return

            if route == "/api/relay/simulate":
                try:
                    data = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(data, dict) or not isinstance(data.get("frames"), list):
                    self._send_json(400, {"error": "expected_object_with_frames_list"})
                    return
                if len(data["frames"]) > MAX_SIMULATE_FRAMES:
                    self._send_json(413, {"error": f"too_many_frames_max_{MAX_SIMULATE_FRAMES}"})
                    return
                pin = cfg("VOICEGUARD_STEP_UP_PIN", "482910")
                sess = VoiceGuardSession(SessionPolicy(step_up_pin=pin))
                responses = [sess.handle_frame(f) for f in data["frames"] if isinstance(f, dict)]
                self._send_json(200, {"ok": True, "responses": responses, "audit_log": sess.get_audit_log()})
                return

            if route == "/api/call/trigger":
                admin_token = cfg("VOICEGUARD_ADMIN_TOKEN")
                insecure_dev = cfg("VOICEGUARD_INSECURE_DEV") == "1"
                if not admin_token:
                    if not insecure_dev:
                        self._send_json(503, {"error": "voiceguard_admin_token_required"})
                        return
                else:
                    provided = self.headers.get("X-Admin-Token", "")
                    if not hmac.compare_digest(provided, admin_token):
                        self._send_json(401, {"error": "admin_token_invalid"})
                        return
                try:
                    data = json.loads(body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(data, dict):
                    self._send_json(400, {"error": "expected_json_object"})
                    return
                try:
                    result = trigger_outbound_call(str(data.get("to", "")), env=env)
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(502, {"error": str(exc)})
                    return
                self._send_json(200 if result.get("ok") else 502, result)
                return

            self._send_json(404, {"error": "not_found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="VoiceGuard AI Twilio HTTP + WebSocket Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler())
    httpd.daemon_threads = True
    print(f"VoiceGuard AI listening on http://{args.host}:{args.port} (WS: /ws/relay)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
