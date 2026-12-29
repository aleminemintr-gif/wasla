#!/usr/bin/env python3
"""وصلة مشفّرة: وسيط محلي بين العميل (هرمس) والجسر.

العميل يتكلّم OpenAI مع هذا الوسيط على 127.0.0.1، والوسيط يختم الدور إلى المفتاح
العام للعقل ويرسله إلى الجسر، ثم يفتح الجواب ويعيده نصّاً إلى العميل.

    python3 tools/wasla_shim.py --upstream https://acp.alamin.nl --listen 127.0.0.1:4102

ثم ضع في إعداد العميل:  base_url = http://127.0.0.1:4102/v1

ما يمرّ على الجسر: ظرف معتم وحجمه وبصمته. ما لا يمرّ عليه: نصّ الدور ولا نصّ الجواب.
المفتاح المؤقت لكل رسالة يبقى في ذاكرة هذه العملية، ويُنسى بعد الجواب.
"""

import argparse
import json
import sys
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import wasla_seal as seal  # noqa: E402

UPSTREAM = ""
KEYS = {}          # kid -> raw public key
KEYS_LOCK = threading.Lock()


def http(method, url, body=None, headers=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode()
            return response.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw}


def agent_key(refresh=False):
    """المفتاح العام للعقل من الجسر. عام، لا سرّ فيه."""
    with KEYS_LOCK:
        if KEYS and not refresh:
            return next(iter(KEYS.items()))
    status, data = http("GET", UPSTREAM.rstrip("/") + "/keys", timeout=20)
    if status != 200 or not data.get("keys"):
        raise seal.SealError(f"the gateway published no sealing key (status {status})")
    with KEYS_LOCK:
        KEYS.clear()
        for entry in data["keys"]:
            KEYS[entry["kid"]] = seal.b64d(entry["public_key"])
        return next(iter(KEYS.items()))


class Shim(BaseHTTPRequestHandler):
    server_version = "wasla-shim/1.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # لا نصّ في السجل: المسار والحالة فقط.
        sys.stderr.write("shim %s\n" % (fmt % args))

    def _send(self, status, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.rstrip("/") in ("/v1/models", "/models"):
            status, data = http("GET", UPSTREAM.rstrip("/") + "/v1/models", timeout=20)
            return self._send(status, data)
        if self.path.rstrip("/") in ("/health", "/healthz"):
            return self._send(200, {"status": "ok", "shim": "wasla/1.1", "upstream": UPSTREAM})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        if self.path.rstrip("/") not in ("/v1/chat/completions", "/chat/completions"):
            return self._send(404, {"error": "not_found"})
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length).decode() or "{}")
        except Exception:
            return self._send(400, {"error": "bad_json"})
        if body.get("stream"):
            # البثّ يتعارض مع ختم الدور الواحد؛ نرفضه صراحة بدل أن نكذب.
            return self._send(400, {"error": "streaming_unavailable_on_sealed_channel",
                                    "detail": "أرسل stream=false؛ الدور يُختم كاملاً ثم يُفتح كاملاً."})

        auth = self.headers.get("Authorization") or ""
        try:
            kid, public_raw = agent_key()
            plaintext = json.dumps(body, ensure_ascii=False).encode()
            envelope, ephemeral_private = seal.seal_with_ephemeral(public_raw, plaintext, kid=kid)
        except seal.SealError as exc:
            return self._send(502, {"error": "seal_failed", "detail": str(exc)})

        meta = {"messages": len(body.get("messages") or []),
                "tools": len(body.get("tools") or []),
                "fingerprint": seal.fingerprint(envelope)}

        headers = {"Authorization": auth} if auth else {}
        status, data = http("POST", UPSTREAM.rstrip("/") + "/v1/chat/completions",
                            {"wasla_sealed": envelope, "wasla_meta": meta}, headers=headers)
        if status != 200:
            return self._send(status, data)
        reply_envelope = data.get("wasla_sealed")
        if not reply_envelope:
            return self._send(502, {"error": "reply_not_sealed",
                                    "detail": "الجسر أعاد جواباً بلا ظرف؛ لا نقبل نصّاً صريحاً."})
        try:
            message = seal.open_json(ephemeral_private, reply_envelope)
        except seal.SealError as exc:
            return self._send(502, {"error": "reply_did_not_open", "detail": str(exc)})
        acp = data.get("acp") or {}
        return self._send(200, {
            "id": data.get("id") or "chatcmpl-" + uuid.uuid4().hex[:24],
            "object": "chat.completion",
            "created": data.get("created"),
            "model": data.get("model") or "acp-sealed",
            "choices": [{"index": 0, "message": message,
                         "finish_reason": data.get("finish_reason") or "stop"}],
            "usage": data.get("usage") or {},
            "acp": dict(acp, sealed=True),
        })


def main():
    global UPSTREAM
    parser = argparse.ArgumentParser(description="وسيط وصلة المشفّر")
    parser.add_argument("--upstream", required=True, help="عنوان الجسر، مثال https://acp.alamin.nl")
    parser.add_argument("--listen", default="127.0.0.1:4102", help="عنوان الاستماع المحلي")
    args = parser.parse_args()
    UPSTREAM = args.upstream.rstrip("/")
    host, _, port = args.listen.rpartition(":")
    server = ThreadingHTTPServer((host or "127.0.0.1", int(port)), Shim)
    server.daemon_threads = True
    sys.stderr.write(f"wasla shim on {args.listen} -> {UPSTREAM}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
