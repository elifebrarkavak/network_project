# Architecture

This is the architecture of the implemented project (Stages 1 to 10). The three protocols of the PDF, the
Certificate Authority, both clients and the windows exist and are covered by automated tests; the
messaging layer of Stage 9 is an extension that is not in the PDF. Items marked "proposed" or "working
design" are not decided by the instructor's PDF (see [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md)). Only a
single computer has been used so far: nothing is verified on Windows or on three computers yet.

## 1. The three entities

| Entity | Role in the PDF | Runs on |
|---|---|---|
| Certificate Authority (CA) | Issues certificates | Laptop 1 |
| Client 1 | Initiator A | Laptop 2 |
| Client 2 | Responder B | Laptop 3 |

```mermaid
flowchart LR
    subgraph L1["Laptop 1"]
        CA["Certificate Authority"]
    end
    subgraph L2["Laptop 2"]
        A["Client 1 (Initiator A)"]
    end
    subgraph L3["Laptop 3"]
        B["Client 2 (Responder B)"]
    end
    A <-->|"Protocol 1: PU_a and C_A"| CA
    B <-->|"Protocol 1: PU_b and C_B"| CA
    A <-->|"Protocol 1: C_A and C_B, then Protocols 2 and 3"| B
```

## 2. Connections

The CA is a server for both clients (client-server). Client 1 and Client 2 talk to each other directly
(peer-to-peer).

| Connection | Type | Opened by | Listens | Used for |
|---|---|---|---|---|
| Client 1 to CA | Client-server | Client 1 | CA | Protocol 1: send PU<sub>a</sub>, receive C<sub>A</sub> |
| Client 2 to CA | Client-server | Client 2 | CA | Protocol 1: send PU<sub>b</sub>, receive C<sub>B</sub> |
| Client 1 to Client 2 | Peer-to-peer | Client 1 | Client 2 | Protocol 1 exchange, Protocol 2, Protocol 3 and, in the windows, secure messaging (all on one connection) |

Decided by the owner: the initiator opens the connection and the responder listens. The PDF does not say
who opens the connection (OQ-10).

## 3. Layers

```mermaid
flowchart TB
    apps["apps: entry points and services without Qt"]
    ui["ui: PySide6 windows"]
    protocols["core/protocols: Protocols 1, 2 and 3, secure messaging"]
    certificates["core/certificates: certificate model, signing, verification"]
    networking["core/networking: TCP, framing, JSON messages"]
    crypto["core/crypto: RSA, AES-GCM, SHA-256, random"]
    apps --> ui
    apps --> protocols
    ui --> apps
    ui --> protocols
    protocols --> certificates
    protocols --> networking
    protocols --> crypto
    certificates --> crypto
```

Rules for the dependencies:

- An arrow means "may import". A lower layer never imports a higher layer.
- `core` never imports PySide6. Protocol logic must run and be tested without a GUI.
- `ui` shows state and forwards user actions. It contains no cryptography. It calls the services of
  `apps` (`CAService`, `Client`), which run the protocols, and shows what they report.
- `apps` has the entry points, the settings and these services. They never import Qt; an entry point
  imports its window only when `--gui` is given.
- Algorithms (RSA, AES-GCM, SHA-256, HKDF, signatures) are called only in `core/crypto`, and X.509
  certificates are built and verified only in `core/certificates`. Other layers use the types of the
  `cryptography` library to hold or display a certificate or key, nothing more.

## 4. Module responsibilities

| Package | Responsibility | Stage |
|---|---|---|
| `core/crypto` | RSA key generation, public key PEM, RSA-OAEP, RSA-PSS, AES-256-GCM, SHA-256, HKDF-SHA256, secure random values | 2, 9 |
| `core/networking` | TCP server and client, length-prefixed framing, JSON message codec, size limits, deadlines, keepalive | 3, 9, 10 |
| `core/certificates` | X.509 certificates and PKCS #10 requests (`cryptography.x509`, minimal fields, RSA-PSS), CA signing, certificate verification, the enrollment policy | 4, 5, 10 |
| `core/protocols` | State machines of Protocol 1 (exchange), 2 (Master Key) and 3 (Session Key) for the initiator and the responder; the secure messaging channel (extension) | 5, 6, 7, 9 |
| `ui/common` | Theme, shared widgets (cards, logs, tables) and the worker threads | 8 |
| `ui/certificate_authority` | CA window | 8 |
| `ui/client` | Client window with the Secure Messaging tab, used by both clients | 8, 9 |
| `apps/certificate_authority` | Entry point and settings of the CA, `CAService` (enrollment, start and stop, events) | 4, 8 |
| `apps/client_common` | `Client` service (certificate, protocols, secure session), settings, terminal flow, events for the windows | 5 to 9 |
| `apps/client_a`, `apps/client_b` | Entry points of Client 1 and Client 2 | 5, 8 |
| `config` | Example settings. The real settings file is ignored by Git. | 1, 3 |
| `scripts` | Developer tools, for example `check_environment.py` | 1 |

### Wire format

Every message is one frame: a 4-byte big-endian payload length (1 byte to 1 MiB), then UTF-8 JSON
`{"version": 1, "type": "PING", "payload": {}}`. Binary data goes into the payload as strict Base64. A
connection is closed after any framing, timeout or message error. `core/networking` knows nothing about
cryptography or protocols. A TCP connection is neither encrypted nor authenticated by itself.

CA messages: `CERTIFICATE_REQUEST {"csr": Base64 DER}`, `CERTIFICATE_RESPONSE {"certificate": Base64 DER}`,
`ERROR {"code": "INVALID_REQUEST" | "REFUSED"}`. One request is served per connection.
Client messages on the connection of A to B, in this order: `CERTIFICATE_EXCHANGE` (2 messages, sent by A
first and answered by B only after B has verified the certificate of A), `MASTER_KEY_1` to `MASTER_KEY_4`,
`SESSION_KEY_REQUEST`, `SESSION_KEY_RESPONSE`, `SESSION_KEY_CONFIRMATION` and then, in the windows only,
`SECURE_SESSION_READY`, `SECURE_MESSAGE` and `SECURE_SESSION_CLOSE` (extension). See
[PROTOCOL_SPECIFICATION.md](PROTOCOL_SPECIFICATION.md).

### CA trust model

The CA creates a new key pair and a self-signed certificate at every start; the private key stays in
memory. A client must trust the CA certificate (or its fingerprint) before it is used, received over a
trusted channel, never from the network. The CA certifies only enrolled clients: the operator checks
each client's public key fingerprint over a trusted channel and writes it into `[enrolled_clients]`.
The request signature proves possession of the key. The fingerprint check ties the key to the client ID.
The clients load the trusted CA certificate from a local file, check it against the fingerprint from
`[trust]` and verify every certificate (their own and the one of the peer) against it
(`core/certificates/verification.py`). The certificate exchange alone does not prove that the sender owns
the private key.

### Client 1 and Client 2 share their code

Client 1 and Client 2 differ only in their role (initiator or responder) and in their default settings.
The protocol code, the networking code and the client window are written once. `apps/client_a` and
`apps/client_b` are two thin entry points that start the shared code with a different role.

Commands (add `--gui` to open the window; without it they run in the terminal, and the terminal programs
stop after the three protocols):

```text
python -m apps.certificate_authority
python -m apps.client_a
python -m apps.client_b
```

## 5. Configuration

- `config/settings.example.toml` is committed. It lists the address and port of the CA and of Client 2.
- Each computer copies it to `config/settings.toml`, which is ignored by Git, and edits the addresses.
- `.env.example` lists optional environment variables for the same purpose.
- The CA and the clients read `config/settings.toml` (`apps/certificate_authority/settings.py`,
  `apps/client_common/settings.py`). With `--gui` the file is optional: its values only fill the fields,
  and every address and port can be entered in the window. The `.env` variables are not read by anything;
  `.env.example` is kept only as a template that the hygiene tests expect.
- Addresses and ports are settings. The only constant address in the code is the loopback default
  `127.0.0.1`. Paths are built with `pathlib` from the project root.

Ports 5000 and 7000 are not used because macOS uses them for AirPlay Receiver.

## 6. Runtime data

Private keys, Km, Ks, the application keys and the message history live in memory only and are never
written to disk. The only file a program writes is the public CA certificate (`--export-ca-certificate`
or the Export button) to a path the user chooses; `runtime/` is ignored by Git for such output.
See [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md).

## 7. macOS and Windows compatibility

| Topic | Plan |
|---|---|
| Python | 3.11 or newer. 3.12 is preferred. |
| Dependencies | PySide6 and `cryptography` publish wheels for macOS (arm64, x86_64) and Windows (x86_64). Windows on ARM was not checked. No compiler is needed. |
| Paths | `pathlib` only. No absolute paths and no hard-coded separators. |
| Commands | Always `python -m ...`, so the same command works in both shells. |
| Line endings | `.gitattributes` stores text files with LF on both systems. |
| Virtual environment | macOS: `source .venv/bin/activate`. Windows PowerShell: `.venv\Scripts\Activate.ps1`. |
| Firewall | Windows Defender Firewall and the macOS firewall ask to allow incoming connections. The CA laptop and the Client 2 laptop must allow them. |
| Check | `python scripts/check_environment.py` runs on both systems. |

Status: macOS arm64 has been tested (the automated suite and the owner's manual run on one computer, Stage 11A).
**Windows has not been tested** (Stage 11B is postponed). The Windows branch of the TCP keepalive code
and the Windows setup commands are unverified. The `.venv.nosync` arrangement in the README is only for
a macOS development folder that iCloud syncs.

## 8. Three-computer plan

All three laptops are on the same Wi-Fi or LAN. Every laptop has the project and its own `.venv`.

| Laptop | Entity | Setting to edit | Firewall |
|---|---|---|---|
| 1 | CA | Listen on its LAN address and the CA port | Allow incoming on the CA port |
| 2 | Client 1 | CA address (LAN IP of laptop 1) and Client 2 address | None needed |
| 3 | Client 2 | CA address and its own listening port | Allow incoming on the Client 2 port |

Steps (**not yet carried out**: Stage 11C is postponed until three computers are available):

1. Find the LAN IP of laptops 1 and 3. Enter them in the windows (or in `config/settings.toml`): the CA
   listens on its LAN IP or `0.0.0.0`; Client 2 listens on its LAN IP or `0.0.0.0`; the clients use the
   LAN IP of the CA; Client 1 uses the real LAN IP of Client 2 (never `0.0.0.0`).
2. Check that the laptops can reach each other and that `check_environment.py` passes on each.
3. Start the CA, then Client 2 (Start Listening), then Client 1 (Establish Secure Session).
4. The three protocols run in this order on one connection; the Secure Messaging tab then becomes active.

Single-computer mode (all entities on `127.0.0.1`) is the default and is used for development and as a
backup for the presentation.
