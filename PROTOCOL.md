# Secure protocol

Existing control framing: UTF-8 `COMMAND|arg1|arg2\n`. Binary data is transferred in 4096-byte chunks after a handshake. Fields cannot contain literal pipes or line breaks. A shared buffer preserves bytes across text and binary reads. All wire traffic is carried in verified TLS.

| Request | Response / behavior |
|---|---|
| `LOGIN|REGISTER|username|pbkdf2_hash|public_key_b64` | `LOGIN_OK` or `ERROR|code` |
| `LOGIN|username` | `OK|nonce_b64|salt_b64` |
| `LOGIN|proof_b64|public_key_b64` | `LOGIN_OK` or `ERROR|code` |
| `LIST` | `OK|LIST|user1|user2...` |
| `FILES` | `OK|FILES|filename1|filename2...` (new GUI browsing command) |
| `GET_PUBLIC_KEY|username` | `OK|GET_PUBLIC_KEY|username|public_key_b64` |
| `MSG|username|wrapped_key_b64:nonce_b64:ciphertext_b64` | `OK|MSG`; receiver gets `MSG|sender|payload` |
| `BROADCAST|message` | `OK|BROADCAST`; others receive `BROADCAST|sender|message` |
| `UPLOAD|filename|size|sha256` | `READY`, exact binary bytes, then `OK|UPLOAD` or `ERROR|INTEGRITY_ERROR` |
| `DOWNLOAD|filename|SHA256` | `OK|DOWNLOAD|size|sha256`; client sends `READY`, then receives exact binary bytes |
| `SEND|recipient|staged_filename|plaintext_sha256|display_filename` | `OK|SEND`; receiver gets `SEND|sender|display_filename|size|plaintext_sha256` |
| `READY|SEND` | `OK|SEND|size`, then exact encrypted bytes |
| `REGISTER_KEY|public_key_b64` | `OK|REGISTER_KEY` or `ERROR|code` |
| `LOGOUT` | `OK|LOGOUT`, then disconnect |

The client encrypts the file locally and uploads it under a random staging name before requesting relay. The `display_filename` ends in `.enc`; the verified decrypted file is saved without that extension. The digest returned by the encryption function is computed over the exact plaintext being encrypted. The sender only gets a queue acknowledgement; the receiving client validates the AES-GCM tag and compares the decrypted plaintext digest before saving.

Compared with the original A2 implementation, `FILES`, optional upload/download digests, optional peer display filenames, and the explicit `READY|SEND` response header are small wire extensions. The server still accepts legacy two-argument uploads, one-argument downloads and bare peer `READY`, but the new client always uses the verified variants. Plaintext password login is not supported. Use the updated client and server together; legacy clients do not receive the new integrity guarantees.

Server writes are serialized per connection; control headers and associated binary transfers are sent as a unit. Client networking is handled by a single background worker to prevent competing readers and overlapping requests. Notifications can arrive during a request, and file reception is queued until the request has finished.
