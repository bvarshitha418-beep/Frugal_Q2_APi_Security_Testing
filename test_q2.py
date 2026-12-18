"""Automated security tests for replay, nonce, signature, timestamp and hash chain."""
import json, secrets, subprocess, sys, threading, time, unittest, urllib.error, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import mock_server

class Q2SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = mock_server.HTTPServer(("127.0.0.1", 0), mock_server.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.port}/api/transfer"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        with mock_server.STATE.lock:
            mock_server.STATE.used_nonces.clear()
            mock_server.STATE.chain_head = "GENESIS"

    def request(self, body, signature=None):
        if signature is None:
            signature = mock_server.make_signature(body)
        payload = json.dumps({"body": body, "signature": signature}).encode()
        req = urllib.request.Request(self.url, data=payload, headers={"Content-Type":"application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def make_body(self, prev_hash="GENESIS", **updates):
        body = {"transaction_id": "TX-1001", "amount": 250, "nonce": secrets.token_hex(12),
                "timestamp": time.time(), "prev_hash": prev_hash}
        body.update(updates)
        return body

    def test_valid_request_is_accepted(self):
        status, result = self.request(self.make_body())
        self.assertEqual(status, 200)
        self.assertEqual(result["status"], "accepted")
        self.assertIn("chain_hash", result)

    def test_reusing_nonce_is_rejected_as_replay(self):
        body = self.make_body()
        self.assertEqual(self.request(body)[0], 200)
        status, result = self.request(body)
        self.assertEqual(status, 409)
        self.assertEqual(result["error"], "replay_detected")

    def test_modified_payload_with_old_signature_is_rejected(self):
        body = self.make_body()
        signature = mock_server.make_signature(body)
        body["amount"] = 9999
        status, result = self.request(body, signature)
        self.assertEqual(status, 401)
        self.assertEqual(result["error"], "invalid_signature")

    def test_stale_timestamp_is_rejected(self):
        body = self.make_body(timestamp=time.time() - 600)
        status, result = self.request(body)
        self.assertEqual(status, 401)
        self.assertEqual(result["error"], "stale_timestamp")

    def test_wrong_previous_hash_is_rejected(self):
        body = self.make_body(prev_hash="WRONG-PREVIOUS-HASH")
        status, result = self.request(body)
        self.assertEqual(status, 409)
        self.assertEqual(result["error"], "hash_chain_mismatch")

    def test_hash_chain_accepts_sequential_requests(self):
        first = self.make_body()
        status1, result1 = self.request(first)
        self.assertEqual(status1, 200)
        second = self.make_body(prev_hash=result1["chain_hash"])
        status2, result2 = self.request(second)
        self.assertEqual(status2, 200)
        self.assertNotEqual(result1["chain_hash"], result2["chain_hash"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
