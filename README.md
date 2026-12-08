# Secure Multi-Client File Transfer

A secure, multi-threaded TCP client–server application for file sharing and messaging, built with Python and Tkinter. It combines TLS-secured connections, challenge-response authentication, hybrid RSA/AES encryption and SHA-256 integrity verification with dedicated client and server graphical interfaces.

## Table of contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Installation and setup](#installation-and-setup)
- [Using the application](#using-the-application)
- [Certificate management](#certificate-management)
- [Running over a LAN](#running-over-a-lan)
- [Command-line interface](#command-line-interface)
- [Security implementation](#security-implementation)
- [Testing](#testing)
- [Resetting the application](#resetting-the-application)
- [Troubleshooting](#troubleshooting)
- [Runtime data and repository hygiene](#runtime-data-and-repository-hygiene)
- [Limitations](#limitations)
- [License](#license)

## Features

- Concurrent client connections using TCP sockets and multithreading.
- User registration, secure login and duplicate-session prevention.
- TLS 1.2+ communication with certificate and hostname verification.
- Private messaging using RSA-2048 and AES-256-GCM hybrid encryption.
- TLS-protected broadcast messaging to online users.
- File upload, download and encrypted client-to-client file relay.
- SHA-256 file integrity verification and corrupted-file rejection.
- Separate Tkinter dashboards for clients and server administration.
- Background networking, activity logs and user-friendly error feedback.
- Command-line interfaces and isolated automated integration tests.

### Client GUI

The client dashboard provides account registration and login, an online-user list, private and broadcast messaging, file browsing, upload/download controls, peer file transfers, and transfer results with integrity feedback. The online-user list and server file list refresh automatically.

### Server GUI

The server dashboard provides host and port configuration, server start/stop controls, initial TLS certificate generation, registered and connected user information, storage inspection and live server activity logs. Passwords and plaintext message payloads are not displayed in the logs.

## Architecture

```mermaid
flowchart LR
    A[Client A: GUI / CLI] <-->|TLS| S[Multi-threaded TCP server]
    B[Client B: GUI / CLI] <-->|TLS| S
    C[Client C: GUI / CLI] <-->|TLS| S
    S --- U[(User database)]
    S --- F[(File storage)]
    A -.->|End-to-end encrypted payload via server| B
```

The server accepts concurrent connections and relays messages and files through a custom application-layer protocol. Private messages and peer files are encrypted on the sender's client and decrypted by the recipient. The server supplies registered public keys and acts as a relay for these encrypted payloads. Broadcasts and ordinary server uploads/downloads are protected in transit by TLS.

The GUI and CLI share the same networking/session implementation. Background workers prevent blocking network operations from freezing the graphical interface.

See [PROTOCOL.md](PROTOCOL.md) for protocol commands, framing and security mechanisms.

## Technology stack

| Technology | Purpose |
| --- | --- |
| Python 3.10+ | Application development |
| Tkinter / ttk | Desktop graphical interfaces |
| `socket`, `ssl` | TCP communication and TLS |
| `threading`, `queue` | Concurrent connections and background operations |
| `cryptography` | RSA, AES-GCM and X.509 certificates |
| `hashlib`, `hmac` | SHA-256, PBKDF2 and authentication proofs |
| JSON | Local user credential and public-key database |
| `unittest` | Automated integration testing |

## Project structure

```text
Secure-Multi-Client-File-Transfer/
├── certificates/
│   └── generate.py         # TLS certificate generator
├── client/
│   ├── client.py           # CLI entry point
│   ├── gui.py              # Client GUI
│   ├── session.py          # Secure session and network operations
│   ├── worker.py           # Background networking worker
│   ├── client_keys.py      # RSA key management
│   ├── downloads/          # Received files (runtime)
│   └── keys/               # Client key pairs (runtime)
├── server/
│   ├── server.py           # Multi-threaded server
│   ├── gui.py              # Server GUI
│   ├── auth.py             # Authentication and user database
│   ├── create_users.py     # Optional CLI account provisioning
│   ├── users.json          # Generated user database (runtime)
│   └── storage/            # Server files (runtime)
├── shared/
│   ├── crypto.py           # Encryption and integrity functions
│   ├── protocol.py         # Application protocol and framing
│   ├── security.py         # TLS and password utilities
│   ├── paths.py            # Paths and filename validation
│   └── ui.py               # Shared GUI helpers
├── tests/
│   ├── test_integration.py
│   └── benchmark.py
├── .gitignore
├── LICENSE
├── Makefile
├── PROTOCOL.md
├── requirements.txt
└── README.md
```

Runtime directories and the user database are initialized as needed. Generated credentials, certificates and transfer data are not required in a fresh clone.

## Installation and setup

### 1. Prerequisites

- Python 3.10 or later, with pip and Tkinter installed.
- Git (if cloning the repository).
- Windows PowerShell or a terminal on the host operating system.

Verify the Python installation:

```powershell
python --version
python -m pip --version
python -m tkinter
```

The last command opens a small Tkinter test window. Tkinter is normally bundled with the standard Windows Python installer. On Debian/Ubuntu, install `python3-tk` if it is missing. On Windows, use `py -3` instead of `python` if necessary.

### 2. Clone the repository

```powershell
git clone https://github.com/satyajeet-byte/Secure-Multi-Client-File-Transfer.git
cd Secure-Multi-Client-File-Transfer
```

Alternatively, download and extract the repository ZIP. Run all commands from the project root, which contains `requirements.txt`.

### 3. Install dependencies

Optional but recommended: create a virtual environment on Windows.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

On Linux/macOS, activate it with `source .venv/bin/activate` instead. If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in place of `python` for subsequent commands.

```powershell
python -m pip install -r requirements.txt
```

The external dependency is `cryptography>=44.0`. Tkinter is provided by the Python installation, not pip.

### 4. Launch the server GUI

```powershell
python -m server.gui
```

For a fresh installation:

1. Click **Generate certificate**. The application creates `certificates/server.crt` and `certificates/server.key` locally.
2. Keep the default bind host `127.0.0.1` and port `5000` for local testing.
3. Click **Start server**.

The generated certificate is self-signed, valid for 365 days, and covers `localhost` and `127.0.0.1`. No existing certificate or account data is required from GitHub.

On subsequent starts, use **Start server** directly if the existing certificate/key pair is valid.

### 5. Launch the client GUI

Open a second terminal in the same project directory, activate the same virtual environment if used, and run:

```powershell
python -m client.gui
```

| Connection setting | Default value |
| --- | --- |
| Host | `127.0.0.1` |
| Port | `5000` |
| Trusted certificate | `certificates/server.crt` |

Enter a username, password and password confirmation, then click **Create account**. Usernames must have 3–32 ASCII letters, numbers, underscores or hyphens; passwords must have at least 8 characters. RSA keys are generated locally during account setup. The server user database is created when needed if absent.

Returning users can enter their username and password and click **Sign in**. Keep their existing local RSA keys and certificate.

### 6. Connect multiple clients

Open additional terminals and repeat:

```powershell
python -m client.gui
```

Create a different account in each window (for example, Alice and Bob). The names are examples only; no preconfigured credentials are supplied. The same username cannot be signed in concurrently.

## Using the application

| Operation | Steps |
| --- | --- |
| Private message | In **Messages**, select an online recipient, enter a message and click **Send private**. |
| Broadcast | Enter a message and click **Broadcast** to send to other online clients. |
| Upload | In **Files & transfers**, click **Upload file...** and select a local file. |
| Download | Select a server file (or enter its filename) and click **Download**. |
| Peer file transfer | Select an online peer recipient and click **Send to recipient...** to choose the file. |
| Integrity verification | Review the transfer results log; the receiving client reports its own peer-file verification result. |
| Received files | Click **Downloads folder** to open the signed-in user's local download directory. |
| Sign out | Click **Sign out** to end the client session. |
| Stop server | Click **Stop** in the server GUI to disconnect clients and stop listening. |

Files received by clients are saved in `client/downloads/<username>/`. Server uploads reside in `server/storage/`. A peer-send acknowledgement indicates that the server queued the transfer, not that the recipient has successfully verified it.

## Certificate management

The server certificate and private key are independent of client RSA keys and user credentials.

| File | Purpose |
| --- | --- |
| `certificates/server.crt` | Public X.509 certificate trusted by clients |
| `certificates/server.key` | Private TLS key used by the server; never share or commit it |

### Generate a certificate from the terminal

As an alternative to the GUI button, run from the project root:

```powershell
python -m certificates.generate
```

This creates an RSA-2048 self-signed certificate using the open-source `cryptography` library. The GUI and default CLI command refuse to overwrite existing certificate/key files.

### Regenerate an existing certificate

Stop the server and close all clients first. To explicitly replace the existing pair:

```powershell
python -m certificates.generate --force
```

Regenerate when the certificate expires, the pair is missing or compromised, or the server address changes to a name/IP not covered by the certificate. The replacement changes the server's TLS identity. Clients must trust the new certificate before reconnecting; update separate copies via a trusted channel. Local clients using the default certificate path can reopen the application with the newly generated certificate.

Routine restarts, new account registration and user-data resets do not require certificate regeneration. Replacing TLS certificates does not reset accounts or client RSA keys.

## Running over a LAN

For a trusted local network, the server and clients may run on different computers.

1. Determine the server's LAN IP address (for example, `192.168.1.10`). On Windows, use `ipconfig`.
2. Stop the server and generate a certificate that includes the actual LAN address. Replace the example IP below with the server’s LAN address:

   ```powershell
   python -m certificates.generate --name 192.168.1.10 --force
   ```

3. Start the server GUI, set **Bind host** to the LAN IP and use port `5000`.
4. If necessary, allow inbound TCP traffic on that port through the server firewall for the trusted private network.
5. Securely distribute only `server.crt` to the client computers. Do not distribute `server.key` or other users' keys.
6. Launch each client, enter the server LAN IP and port, and select the trusted public certificate using **Browse...**.

The host entered in the client must match a DNS name or IP included in the certificate. Never disable certificate verification to resolve a connection failure. The application is intended for trusted local networks, not direct public internet exposure.

## Command-line interface

The application can also be run without its graphical interfaces. From the project root, generate a certificate if one does not already exist, then start the server and client in separate terminals:

```powershell
python -m certificates.generate
python -m server.server
```

```powershell
python -m client.client
```

Optional server-side account provisioning:

```powershell
python -m server.create_users
```

Normal GUI registration does not require this utility.

| Command | Purpose |
| --- | --- |
| `LIST` | List online users |
| `FILES` | List server files |
| `MSG <user> <message>` | Send a private encrypted message |
| `BROADCAST <message>` | Broadcast to other online users |
| `UPLOAD <path>` | Upload a local file |
| `DOWNLOAD <filename>` | Download a server file |
| `SEND <user> <path>` | Send an encrypted peer file |
| `LOGOUT` | End the session |

File paths can contain spaces. Broadcast text cannot contain protocol separators (`|` or line breaks).

## Security implementation

| Mechanism | Implementation |
| --- | --- |
| Transport encryption | TLS 1.2 or later with certificate and hostname verification |
| Password derivation | PBKDF2-HMAC-SHA256, 600,000 iterations and random salt |
| Authentication | HMAC-SHA256 challenge-response bound to username, nonce and RSA public key |
| Asymmetric encryption | RSA-2048 with OAEP/SHA-256 key wrapping |
| Symmetric encryption | AES-256-GCM with fresh ephemeral keys for private messages and peer files |
| File integrity | SHA-256 digest computation and comparison |
| Key storage | Password-encrypted client private keys on disk |
| Protocol reliability | Buffered framing, binary length handling and synchronized writes |

### Authentication

Passwords are not stored or transmitted in plaintext. Registration sends a derived credential and public key over TLS. During login the server issues a challenge, and the client computes a proof using the password-derived key. Invalid proofs are rejected. The server stores password-derived verifiers and registered public keys in `server/users.json`.

### Secure messaging and file relay

The sender obtains the recipient's public key from the server, generates an ephemeral AES key, encrypts the payload using AES-GCM and wraps the AES key with RSA-OAEP. The recipient unwraps the key using their private key and decrypts the payload. The server relays the encrypted payload without needing the recipient's private key. This depends on trusting the server's public-key directory.

### File integrity

SHA-256 digests are calculated and compared during file transfer. Peer files also undergo AES-GCM authentication. Files that fail integrity or decryption checks are rejected instead of being published as successful downloads. Ordinary server uploads are not automatically encrypted at rest; their protection in transit comes from TLS.

## Testing

Run the integration suite from the repository root:

```powershell
python -m unittest discover -v
```

Run the networking benchmark:

```powershell
python -m tests.benchmark
```

The integration suite covers registration/login, duplicate sessions, wrong passwords, untrusted TLS certificates, private messages and broadcasts, file transfers (including 100 KiB, 1 MiB and 10 MiB), concurrent transfers, server restart, binary framing, tampered ciphertext and incorrect SHA-256 digests. The benchmark measures LIST command round-trip time, broadcast delivery and file-transfer performance. Tests use isolated temporary users, certificates and files rather than the main runtime database.

For manual verification, launch two clients and test messaging, uploading, downloading and encrypted peer transfers. Compare the source and downloaded file hashes in PowerShell using `Get-FileHash -Algorithm SHA256` on each file. For network inspection, capture the appropriate loopback or LAN interface in Wireshark and use `tcp.port == 5000`; established application traffic should appear as TLS-encrypted records rather than plaintext messages or file contents.

Run the integration suite on the target platform before relying on the application.

## Resetting the application

Close all clients and stop the server before resetting data. Back up any files, credentials or private keys that must be retained.

### Reset registered users and local client keys

From the project root in PowerShell:

```powershell
Set-Content -Path .\server\users.json -Value '{}' -Encoding ascii
Get-ChildItem .\client\keys -Directory -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
```

This removes all registered accounts and local client key pairs. Previously encrypted content that needs those private keys may become permanently unreadable. Other client computers must separately clear their own old keys if re-registering from scratch.

### Clear transferred files (optional)

```powershell
Get-ChildItem .\client\downloads -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
Get-ChildItem .\server\storage -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
```

These commands permanently delete local downloads and server uploads/relay files while preserving the runtime directories. The source code and TLS certificate remain unchanged. Restart the server, then register fresh accounts with the client GUI. Certificate regeneration is optional and separate.

## Troubleshooting

| Problem | Solution |
| --- | --- |
| `python` not recognized | Install Python/add it to PATH, or use `py -3` on Windows. |
| `ModuleNotFoundError: cryptography` | Install dependencies using the same Python interpreter used to launch the GUI. |
| Tkinter not available | Check `python -m tkinter` and install the OS-specific Tk package if needed. |
| Connection refused | Start the server and confirm the client host and port match. |
| Port already in use | Stop the conflicting process or choose another port in both GUIs. |
| TLS certificate verification failed | Check the trusted certificate, its validity and the server address; replace stale certificate copies. |
| Certificate already exists | Reuse it or deliberately regenerate with `--force` while stopped. |
| Invalid login | Verify the credentials and the corresponding local key pair. Do not delete existing keys merely because login failed. |
| Username already in use | Sign out the existing session or use another account. |
| Recipient unavailable | Refresh the online user list and select an online peer. |
| Integrity check failed | Reject the corrupted file and retry the transfer from the original source. |

## Runtime data and repository hygiene

The `.gitignore` excludes runtime user data, private keys, generated TLS certificates, uploaded/downloaded files, Python caches and virtual environments. A fresh clone should not contain real accounts, credentials, certificates or transfer data. `server/users.json` is intentionally ignored and may be absent until registration.

Keep server private keys, client private keys, populated user databases and transferred files local. The public server certificate may be distributed to clients through a trusted channel.

## Limitations

- Designed for trusted local/LAN environments, not production hosting.
- The server is trusted to supply authentic peer public keys; independent peer identity verification is not implemented.
- Server storage is shared and has no per-user access-control lists, quotas or rate limiting.
- Ordinary server uploads/downloads are protected by TLS, not automatically encrypted at rest.
- Streamed uploads/downloads are limited to 2 GiB; encrypted peer sends are limited to 100 MiB because the hybrid file cipher uses in-memory encryption.
- Uploading the same server filename replaces the previous file. Local downloads use numbered filenames to avoid overwriting.
- Encrypted relay staging files are retained in server storage and hidden from the normal client file list.
- No public certificate authority or certificate revocation infrastructure is configured.

## License

This project is licensed under the [MIT License](LICENSE).
