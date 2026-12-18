"""Local mock API demonstrating nonce + timestamp + HMAC + hash-chain validation."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib, hmac, json, threading, time

SECRET = b"q2-demo-secret-change-me"
NONCE_TTL_SECONDS = 300

class State:
    def __init__(self):
        self.used_nonces = set()
        self.chain_head = "GENESIS"
        self.lock = threading.Lock()

STATE = State()

def canonical_payload(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

def make_signature(body):
    return hmac.new(SECRET, canonical_payload(body), hashlib.sha256).hexdigest()

def next_chain_hash(body, signature):
    raw = (STATE.chain_head + "|" + canonical_payload(body).decode() + "|" + signature).encode()
    return hashlib.sha256(raw).hexdigest()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[API]", fmt % args)

    def send_json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            return self.send_json(200, {"status": "ok", "service": "Q2 mock API"})
        return self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/api/transfer":
            return self.send_json(404, {"error": "not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self.send_json(400, {"error": "invalid_json"})

        body = data.get("body", {})
        signature = data.get("signature", "")
        nonce = body.get("nonce")
        timestamp = body.get("timestamp")
        supplied_prev_hash = body.get("prev_hash")

        if not nonce or not isinstance(timestamp, (int, float)):
            return self.send_json(400, {"error": "missing_nonce_or_timestamp"})
        if abs(time.time() - timestamp) > NONCE_TTL_SECONDS:
            return self.send_json(401, {"error": "stale_timestamp"})
        expected = make_signature(body)
        if not hmac.compare_digest(signature, expected):
            return self.send_json(401, {"error": "invalid_signature"})

        with STATE.lock:
            if nonce in STATE.used_nonces:
                return self.send_json(409, {"error": "replay_detected"})
            if supplied_prev_hash != STATE.chain_head:
                return self.send_json(409, {"error": "hash_chain_mismatch"})
            STATE.used_nonces.add(nonce)
            chain_hash = next_chain_hash(body, signature)
            STATE.chain_head = chain_hash

        return self.send_json(200, {"status": "accepted", "chain_hash": chain_hash})

def run_server(host="127.0.0.1", port=8000):
    server = HTTPServer((host, port), Handler)
    print(f"Q2 mock API running at http://{host}:{port}")
    server.serve_forever()

if __name__ == "__main__":
    run_server()
