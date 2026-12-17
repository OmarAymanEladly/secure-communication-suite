# Secure Communication Suite

A messaging application in Python that encrypts, signs and verifies every
message. Project for CSE461: Cryptography and Security, Ain Shams University.

## Setup

You need Python 3.11 or later. Run every command from the project folder.

```
python -m venv .venv
.venv\Scripts\activate            (Windows)
source .venv/bin/activate         (Linux and macOS)

pip install -r requirements.txt
python scripts/generate_certificate.py
streamlit run main.py
```

Open **https://localhost:8501**, with `https`. The browser warns that the
certificate is not trusted because it is self-signed. This is expected on your
own computer: choose "Advanced" and continue.

- The app does not start without the certificate files, so that passwords are
  never sent over plain HTTP by accident.
- To open the app from another computer, include this computer's address when
  you create the certificate, for example
  `python scripts/generate_certificate.py 192.168.1.20`.
- If you have a `database.db` from before December 17, 2026, delete it. Its
  messages lack the fields that are now signed and cannot be verified, and
  accounts whose names break the new username rules cannot log in.

**If something goes wrong**

- *A long error ending in `'Server' object has no attribute 'servers'`:* the
  certificate files are missing. Run `python scripts/generate_certificate.py`.
- *"The server could not prove its identity":* the certificate was created again
  while the app was running. Restart the app.
- *`ConnectionResetError` in the terminal on Windows:* a browser tab was closed.
  It does not affect the app.

## Demonstration with two users

1. Open the app in a normal window and in a private window.
2. Register `alice` in one and `bob` in the other, then log in.
3. Select each other as contacts. Alice sends a message, and it appears for Bob
   within about three seconds.
4. Bob opens **My keys**. Alice opens **Verify bob's keys**. The two
   fingerprints are the same.
5. Alice opens **Secure delivery (TLS)** and sends a message. The page shows the
   TLS version, the cipher and the encrypted data that the server received.
6. Modify a stored message as an attacker would:

   ```
   python -c "import sqlite3; c = sqlite3.connect('database.db'); c.execute('UPDATE messages SET created_at = ? WHERE id = 1', ('2001-01-01 00:00:00',)); c.commit()"
   ```

   Both users now see "Integrity check failed" in place of message 1.

## Modules

| Required module | File | What it does |
|---|---|---|
| Block cipher | `modules/aes_module.py` | AES-256-GCM with a new key and nonce for each message |
| Public key cryptosystem | `modules/rsa_module.py`, `modules/signature_module.py` | RSA-2048: OAEP to share AES keys, PSS for signatures |
| Hashing | `modules/hashing_module.py` | SHA-256 for message integrity and key fingerprints |
| Key management | `modules/key_management.py` | Creates key pairs, encrypts private keys with a key derived from the password, and computes fingerprints |
| Authentication | `modules/authentication.py`, `modules/password_module.py` | Registration and login with Argon2id, and a check that stored keys were not replaced |
| Internet services security | `modules/internet_services.py` | Client and server that deliver encrypted messages over TLS 1.3 |

`modules/communication.py` combines AES and RSA. `modules/messaging.py` prepares,
stores and reads messages. `modules/database.py` is the SQLite storage, and
`main.py` is the Streamlit interface.

## How a message is protected

**Sending**

1. A new AES-256 key encrypts the message with AES-GCM. The sender, receiver,
   time and message ID are authenticated with it.
2. RSA-OAEP encrypts the AES key twice: once for the receiver, and once for the
   sender, who can then read their own sent messages.
3. SHA-256 hashes the encrypted message together with those details.
4. RSA-PSS signs the same data with the sender's private key.

**Receiving**

1. The SHA-256 hash is checked. It detects any change to the stored message.
2. The signature is checked. It proves who sent the message, as long as the
   sender's stored public key is genuine. A hash alone cannot prove this, because
   an attacker could calculate a new one.
3. AES-GCM checks its tag and decrypts.

| Attack | What stops it |
|---|---|
| Changing the content, sender, receiver or time | SHA-256 hash and RSA-PSS signature |
| Signing someone else's message as your own | AES-GCM, because the original sender is part of the authenticated data |
| Sending the same message again | Unique message ID |
| Replacing a user's public key | Not prevented, but detected by comparing fingerprints or when that user next logs in (see Known limitations) |
| Registering another user's name with foreign letters, invisible characters or different capitals | Usernames allow only English letters, digits, `.`, `_` and `-`, and ignore case |
| Reading the network traffic | HTTPS for the app and TLS 1.3 for the delivery service |
| Stealing the database file | Message text and private keys are encrypted, and passwords are hashed with Argon2id. Usernames, and who wrote to whom and when, are readable |

## Tests

```
pytest
```

The tests use temporary databases and do not touch `database.db`. Results are in
[docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Known limitations

- **This is not end-to-end encryption.** Encryption happens in the Streamlit
  application, so the computer that runs it handles passwords, private keys and
  message text. HTTPS protects the path from the browser to that computer.
- The delivery server runs inside the same application for demonstration. It
  receives only encrypted messages, but it is not a separate machine.
- The certificate is self-signed. A public service would need one from a
  certificate authority.
- Public keys are stored in the database without a certificate. Someone who can
  write to it can replace a user's public key, and can then forge that user's
  messages or read new messages sent to them. This works until the fingerprints
  are compared or the user logs in. If the attacker puts the original key back
  first, the login check finds nothing, but the forged messages stop verifying.
- Someone who can write to the database can also delete messages. The
  application does not detect a missing message.
- Similar names in English letters, such as `alice` and `a1ice`, are allowed.
  Compare fingerprints to be sure who a contact is.
- Normal chat messages are stored directly by the application. Only the "Secure
  delivery" page sends them through the TLS delivery service.
- Refreshing the browser page logs the user out.

## Future work

- Key rotation that keeps the old keys, so that earlier messages stay readable
- Changing the password
- A limit on login attempts and a session timeout
- Certificates for users, signed by a certificate authority

## Changes since the Phase 1 design

| Phase 1 design | Final version | Reason |
|---|---|---|
| Encryption on the sender's side, before the server | Encryption in the Streamlit application | Streamlit runs Python on the server, not in the browser. HTTPS protects the path between them |
| One RSA key pair per user | Separate pairs for encryption and signing | A problem with one use does not affect the other |
| The sender signs the message | The sender signs the encrypted message and its sender, receiver, time and ID | Prevents changes to who sent it, to whom and when |
| Decrypt the AES key, then verify the signature | Verify the hash and signature first | Modified data is rejected before any private key is used |
| `message_hash` is a SHA-256 digest of the message | It is calculated over the encrypted message | A hash of a short plaintext could be guessed |
| `key_manager.py` with `rotate_key()` | `key_management.py`, without rotation | Rotation is future work, as described above |
| Key management interface | "My keys" and "Verify keys" panels | Shows fingerprints; keys are created automatically at registration |
| `send_message()` in `communication.py` | Moved to `messaging.py` | Keeps encryption separate from storage |
| No network module | `internet_services.py` and HTTPS | Covers the Internet Services Security requirement |
