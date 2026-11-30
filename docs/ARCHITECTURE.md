# Architecture

This is the planned architecture. At the end of Stage 1 only the folder structure exists. No module
contains an implementation yet. Items marked "proposed" are not decided by the instructor's PDF.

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
| Client 1 to Client 2 | Peer-to-peer | Client 1 | Client 2 | Protocol 1 exchange, Protocol 2, Protocol 3 |

Proposed: the initiator opens the connection and the responder listens. The PDF does not say who opens
the connection (OQ-10).

## 3. Layers

```mermaid
flowchart TB
    apps["apps: entry points"]
    ui["ui: PySide6 windows"]
    protocols["core/protocols: Protocols 1, 2 and 3"]
    certificates["core/certificates: certificate model, signing, verification"]
    networking["core/networking: TCP, framing, JSON messages"]
    crypto["core/crypto: RSA, AES-GCM, SHA-256, random"]
    apps --> ui
    apps --> protocols
    ui --> protocols
    protocols --> certificates
    protocols --> networking
    protocols --> crypto
    certificates --> crypto
```

Rules for the dependencies:

- An arrow means "may import". A lower layer never imports a higher layer.
- `core` never imports PySide6. Protocol logic must run and be tested without a GUI.
- `ui` shows state and forwards user actions. It contains no cryptography.
- `apps` only selects the role, reads the configuration and starts the window.
- Only `core/crypto` and `core/certificates` import the `cryptography` library.

## 4. Module responsibilities

| Package | Responsibility | Planned stage |
|---|---|---|
| `core/crypto` | RSA key generation, public key PEM, RSA-OAEP, RSA-PSS, AES-256-GCM, SHA-256, secure random values | 2 |
| `core/networking` | TCP server and client, length-prefixed framing, JSON message codec, size limits and timeouts | 3 |
| `core/certificates` | Simplified X.509 certificate model, canonical serialization, CA signing, certificate verification | 4, 5 |
| `core/protocols` | State machines of Protocol 1, 2 and 3 for the initiator and the responder | 5, 6, 7 |
| `ui/common` | Widgets shared by all windows, for example the message log | 8 |
| `ui/certificate_authority` | CA window | 8 |
| `ui/client` | Client window, used by both clients | 8 |
| `apps/certificate_authority` | Entry point of the CA | 4, 8 |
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
Client messages: `CERTIFICATE_EXCHANGE {"certificate": Base64 DER}`, sent by A first and answered by B
only after B has verified the certificate of A.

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

Planned commands (not implemented yet):

```text
python -m apps.certificate_authority
python -m apps.client_a
python -m apps.client_b
```

## 5. Configuration

- `config/settings.example.toml` is committed. It lists the address and port of the CA and of Client 2.
- Each computer copies it to `config/settings.toml`, which is ignored by Git, and edits the addresses.
- `.env.example` lists optional environment variables for the same purpose.
- The CA reads `config/settings.toml` (`apps/certificate_authority/settings.py`). Nothing reads the `.env` variables yet.
- No address, port or path is written in the code. Paths are built with `pathlib` from the project root.

Ports 5000 and 7000 are not used because macOS uses them for AirPlay Receiver.

## 6. Runtime data

Everything the programs create at run time (keys, certificates, logs) goes into `runtime/`, which is
ignored by Git as a whole. Private keys, Km and Ks must never leave this folder.
See [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md).

## 7. macOS and Windows compatibility

| Topic | Plan |
|---|---|
| Python | 3.11 or newer. 3.12 is preferred. |
| Dependencies | PySide6 and `cryptography` publish wheels for macOS (arm64, x86_64) and Windows (x86_64, arm64). No compiler is needed. |
| Paths | `pathlib` only. No absolute paths and no hard-coded separators. |
| Commands | Always `python -m ...`, so the same command works in both shells. |
| Line endings | `.gitattributes` stores text files with LF on both systems. |
| Virtual environment | macOS: `source .venv/bin/activate`. Windows PowerShell: `.venv\Scripts\Activate.ps1`. |
| Firewall | Windows Defender Firewall and the macOS firewall ask to allow incoming connections. The CA laptop and the Client 2 laptop must allow them. |
| Check | `python scripts/check_environment.py` runs on both systems. |

Only macOS arm64 has been tested so far. Windows is planned, not tested.

## 8. Three-computer plan

All three laptops are on the same Wi-Fi or LAN. Every laptop has the project and its own `.venv`.

| Laptop | Entity | Setting to edit | Firewall |
|---|---|---|---|
| 1 | CA | Listen on its LAN address and the CA port | Allow incoming on the CA port |
| 2 | Client 1 | CA address (LAN IP of laptop 1) and Client 2 address | None needed |
| 3 | Client 2 | CA address and its own listening port | Allow incoming on the Client 2 port |

Steps (planned for Stage 11):

1. Find the LAN IP of laptops 1 and 3 and write it into `config/settings.toml` on all three laptops.
2. Check that the laptops can reach each other and that `check_environment.py` passes on each.
3. Start the CA, then Client 2, then Client 1.
4. Run Protocol 1, 2 and 3 in this order.

Single-computer mode (all entities on `127.0.0.1`) is the default and is used for development and as a
backup for the presentation.
