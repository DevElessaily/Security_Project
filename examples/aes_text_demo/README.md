# Legacy AES text demo

These two files are the original classroom AES examples. They are kept for
reference only and are **not** part of the documented audio system.

Known limitations:

- Uses `localhost:5000` instead of port `12347` / `0.0.0.0`.
- Sends a short text message, not audio.
- Uses a fixed key and IV.
- `AES_client.py` imports `cryptography.Cipher` instead of `Crypto.Cipher`.
- `AES_server.py` calls `.decode()` twice and assumes block-aligned input.

For the complete project use `python main.py`, `sender.py`, `receiver.py`, and
`mitm_runner.py` from the repository root.
