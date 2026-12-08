# Secure Protocol Specification

## 1. Protocol Overview

The Secure Multi-Client File Transfer System implements a custom application-layer protocol over TCP with TLS-secured communication. It supports secure authentication, concurrent client connections, private messaging, broadcasting, file uploads, downloads, and end-to-end encrypted peer file transfers.

Control messages use UTF-8 encoding with the following format:

```text
COMMAND|arg1|arg2|...\n
```

- Fields are separated by the pipe (`|`) character.
- Control messages are terminated by a newline (`\n`).
- Fields cannot contain literal pipes or line breaks.
- Binary data is transferred in 4096-byte chunks following a protocol handshake.
- A shared buffer preserves data across text and binary reads.
- All network communication is protected by verified TLS.

## 2. Protocol Commands

| Request | Response / Behavior |
|---|---|
| `LOGIN\|REGISTER\|username\|pbkdf2_hash\|public_key_b64` | `LOGIN_OK` or `ERROR\|code` |
| `LOGIN\|username` | `OK\|nonce_b64\|salt_b64` |
| `LOGIN\|proof_b64\|public_key_b64` | `LOGIN_OK` or `ERROR\|code` |
| `LIST` | `OK\|LIST\|user1\|user2...` |
| `FILES` | `OK\|FILES\|filename1\|filename2...` |
| `GET_PUBLIC_KEY\|username` | `OK\|GET_PUBLIC_KEY\|username\|public_key_b64` |
| `MSG\|username\|wrapped_key_b64:nonce_b64:ciphertext_b64` | `OK\|MSG`; receiver receives `MSG\|sender\|payload` |
| `BROADCAST\|message` | `OK\|BROADCAST`; other clients receive `BROADCAST\|sender\|message` |
| `UPLOAD\|filename\|size\|sha256` | `READY`, followed by binary data and `OK\|UPLOAD` or `ERROR\|INTEGRITY_ERROR` |
| `DOWNLOAD\|filename\|SHA256` | `OK\|DOWNLOAD\|size\|sha256`; client sends `READY` and receives binary data |
| `SEND\|recipient\|staged_filename\|plaintext_sha256\|display_filename` | `OK\|SEND`; receiver receives `SEND\|sender\|display_filename\|size\|plaintext_sha256` |
| `READY\|SEND` | `OK\|SEND\|size`, followed by encrypted binary data |
| `REGISTER_KEY\|public_key_b64` | `OK\|REGISTER_KEY` or `ERROR\|code` |
| `LOGOUT` | `OK\|LOGOUT`, followed by disconnection |

## 3. Authentication

The system uses challenge-response authentication to verify user credentials without transmitting plaintext passwords.

- Passwords are processed using PBKDF2-HMAC-SHA256 with a unique salt and 600,000 iterations.
- The server stores password hashes and registered public keys.
- Authentication uses a server-generated challenge nonce and an HMAC-SHA256 proof.
- Each client maintains an RSA-2048 key pair.
- Invalid authentication attempts and duplicate active sessions are rejected.
- Plaintext password authentication is not supported.

## 4. Secure Communication

All client-server connections are protected using TLS.

- The server uses an X.509 certificate and corresponding private key.
- Clients verify the server certificate and hostname before establishing a connection.
- Invalid or untrusted certificates result in connection rejection.
- Independent TLS sessions support concurrent client connections.
- Private messages and peer file transfers additionally use application-layer end-to-end encryption.

## 5. Secure Messaging

### Private Messages

Private messages use hybrid encryption combining RSA-OAEP and AES-256-GCM.

The sender encrypts the message locally using a randomly generated AES key. The AES key is encrypted using the recipient's RSA public key. The server relays the encrypted payload, and the recipient decrypts it using their private key.

### Broadcast Messages

Broadcast messages are transmitted to other connected clients through the server. Communication is protected by TLS.

## 6. Secure File Transfer

### File Upload

The client calculates the SHA-256 digest before transmission. The server receives the binary data, recalculates the digest, and verifies file integrity before accepting the upload.

### File Download

The server provides the file size and SHA-256 digest. The client receives the specified binary data and verifies its integrity before accepting the downloaded file.

### Peer File Transfer

The client encrypts the file locally using AES-256-GCM and uploads it under a randomly generated staging filename before requesting relay.

The AES encryption key is protected using the recipient's RSA public key.

The `display_filename` ends with `.enc`. After successful decryption and integrity verification, the received file is saved without this extension.

The SHA-256 digest is calculated over the exact plaintext being encrypted. The receiving client verifies both the AES-GCM authentication tag and the plaintext digest before saving the file.

The sender receives a queue acknowledgement, while successful decryption and integrity verification are reported by the receiving client.

## 7. File Integrity Verification

SHA-256 is used to detect corruption or unauthorized modification during file transfers.

- A cryptographic digest is calculated before transmission.
- The digest is recalculated after reception.
- Both digests are compared to verify integrity.
- AES-GCM authentication provides additional tamper detection for encrypted peer transfers.
- Corrupted or unverified files are rejected.
- Verification results are displayed through the client interface.

## 8. Concurrency and Synchronization

The server supports multiple simultaneous client connections through a multithreaded architecture.

- Server writes are serialized per connection.
- Control headers and associated binary transfers are transmitted as a single synchronized unit.
- Shared resources are protected against concurrent access conflicts.
- Client networking is managed by a dedicated background worker.
- Notifications can arrive while a request is being processed.
- Incoming peer file transfers are queued until the active request has completed.
- Background processing keeps the graphical user interface responsive during network operations.

## 9. Error Handling

The protocol uses standardized error responses:

```text
ERROR|code
```

Error handling covers authentication failures, duplicate sessions, invalid commands, unavailable recipients, missing files, connection failures, certificate verification failures, and file integrity errors.

The graphical interfaces provide feedback through error dialogs, connection status indicators, activity logs, and transfer verification messages.

## 10. Security Summary

| Mechanism | Purpose |
|---|---|
| TLS | Encrypted client-server communication |
| X.509 certificates | Server identity verification |
| PBKDF2-HMAC-SHA256 | Secure password hashing |
| HMAC-SHA256 | Challenge-response authentication |
| RSA-2048 | Asymmetric cryptography |
| RSA-OAEP | Secure AES key wrapping |
| AES-256-GCM | Authenticated end-to-end encryption |
| SHA-256 | File integrity verification |
| Thread synchronization | Safe concurrent network operations |

The protocol provides secure, authenticated, and integrity-verified communication across multiple concurrent clients, with support for both graphical and command-line interfaces.
