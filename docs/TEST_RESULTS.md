# Test Results

**131 tests passed, 0 failed** on December 17, 2026, in 3 minutes 21 seconds
(Python 3.14.7, Windows 11). The complete output is in
[test_results.txt](test_results.txt). To repeat the run:

```
pytest -v
```

## Types of tests

| Type | Files | Tests |
|---|---|---|
| Unit tests of each cryptographic module | `test_aes`, `test_rsa`, `test_hashing`, `test_signature`, `test_password`, `test_key_management` | 37 |
| Integration of encryption, login, storage and messaging | `test_communication`, `test_authentication`, `test_database`, `test_messaging` | 29 |
| Attacks on stored messages and keys | `test_message_protection`, `test_key_integrity` | 32 |
| Network delivery over TLS | `test_internet_services` | 20 |
| User interface, run without a browser | `test_app` | 13 |

## Test cases from the Phase 1 plan

| ID | Test | Evidence | Result |
|---|---|---|---|
| TC-01 | AES encryption and decryption | `test_aes.py::test_encryption_decryption` | Pass |
| TC-02 | Invalid AES key | `test_aes.py::test_invalid_key_size`, `test_wrong_key` | Pass |
| TC-03 | Modified ciphertext | `test_aes.py::test_modified_ciphertext` | Pass |
| TC-04 | RSA key generation | `test_rsa.py::test_key_pair_generation` | Pass |
| TC-05 | RSA key distribution | `test_rsa.py::test_encryption_decryption` | Pass |
| TC-06 | SHA-256 hashing | `test_hashing.py::test_known_sha256_hash` | Pass |
| TC-07 | Modified message hash | `test_message_protection.py::test_wrong_message_hash_is_rejected` | Pass |
| TC-08 | Digital signature | `test_signature.py::test_valid_signature` | Pass |
| TC-09 | Modified signed message | `test_signature.py::test_modified_message` | Pass |
| TC-10 | Valid login | `test_authentication.py::test_login_success` | Pass |
| TC-11 | Invalid password | `test_authentication.py::test_login_wrong_password` | Pass |
| TC-12 | Unauthorized message access | `test_messaging.py::test_unauthorized_message_access` | Pass |
| TC-13 | Complete communication | `test_app.py::test_two_users_exchange_a_message` | Pass |

## Attacks tested

The attacker in these tests can write to the database or connect to the
delivery server.

| Attack | Result |
|---|---|
| Change the sender, receiver, time or ID of a stored message | Hash check fails |
| The same, with a recalculated hash | Signature check fails |
| Sign another user's message as your own | AES-GCM authentication fails |
| Deliver the same message twice | Second delivery refused |
| Copy a message into a second database row | Copy is marked as repeated, and the app keeps working |
| Replace a user's public key | That user's login is blocked with a warning. Until then, forged messages are accepted (see Known limitations in the README) |
| Register a name with a lookalike letter or an invisible character | Registration refused |
| Submit a message in another user's name | Delivery refused |
| Present a certificate that is untrusted or for another host | Client disconnects before sending the message |
| Connect to the delivery server with TLS 1.2 | Connection refused |

## Not covered by automated tests

- The automatic refresh every three seconds. It was checked with two
  users in a scripted Microsoft Edge session over HTTPS.
- Linux, macOS and Python versions other than 3.14.7.
- Many users at the same time.
