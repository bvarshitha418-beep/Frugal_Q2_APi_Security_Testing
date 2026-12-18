# Q2 – Cryptographic Replay Testing, Stateful Nonces & Hash-Chain API Chaining

## Objective
This local mock API demonstrates security checks for replay prevention and request integrity:
- Stateful nonce tracking rejects reuse of a previously accepted nonce.
- Timestamp freshness rejects stale requests.
- HMAC-SHA256 verifies request integrity/authenticity in this controlled demo.
- Hash-chain chaining requires each accepted request to reference the previous accepted chain hash.

## Requirements
- Python 3.9 or later
- No third-party packages required (Python standard library only)

## Run automated tests
Open Terminal in this project folder and run:
```bash
python -m unittest discover -s tests -v
```
The test suite starts an isolated local mock API automatically and shuts it down after testing. Expected: 6 tests pass.

## Optional: run the mock API manually
```bash
python src/mock_server.py
```
It starts at `http://127.0.0.1:8000`; open `http://127.0.0.1:8000/health` to check the service.

## Test coverage
1. Valid signed request is accepted.
2. Reusing the same nonce is rejected (`replay_detected`).
3. Payload changed after signing is rejected (`invalid_signature`).
4. Old timestamp is rejected (`stale_timestamp`).
5. Incorrect previous hash is rejected (`hash_chain_mismatch`).
6. Two sequential requests linked by the returned chain hash are accepted.

## Evidence to capture
Record one continuous workflow video showing:
1. Project directory and all source files.
2. `src/mock_server.py` and `tests/test_q2.py` opened in the editor.
3. Start the API and run the tests in the terminal.
4. Final output showing all tests passing.

Upload the source folder and video into a Google Drive folder named `Q2 - API Security Testing`. Set General access to “Anyone with the link” / Viewer. Paste that folder's share link into the Q2 field in the assessment PDF.

## Important limitations
This is an educational local mock API, not a production payment API. It uses an in-memory nonce store and a demonstration secret. Restarting the server clears replay state. Production systems need persistent, distributed nonce storage, key management/rotation, TLS, rate limiting, and carefully defined canonical request formats.
