# BIM 437 Network Security Term Project

A Python application that lets two clients obtain certificates from a Certificate Authority and then
establish a master key and a session key, following the three protocols given by the instructor.

> **Status: Stage 9 of 12.** The repository contains the documentation, the development environment,
> the tests, the cryptographic primitives (`core/crypto`), the TCP infrastructure (`core/networking`),
> X.509 certificates, the Certificate Authority, certificate request, exchange and verification between
> Client A and Client B, the Master Key protocol (Protocol 2) and the Session Key protocol (Protocol 3),
> all on one connection, as terminal applications and as graphical windows (`--gui`), and encrypted text
> messaging between the two clients in the windows (an extension that is not in the PDF).

## Purpose

The project has three entities. Each one runs on its own laptop at the presentation.

| Entity | Job |
|---|---|
| Certificate Authority (CA) | Creates and signs simplified X.509 certificates for the clients |
| Client 1 (Initiator A) | Obtains a certificate, exchanges certificates with Client 2, starts the master key and session key protocols |
| Client 2 (Responder B) | Obtains a certificate, exchanges certificates with Client 1, answers the master key and session key protocols |

The three protocols come from the instructor's PDF and are described in
[docs/PROTOCOL_SPECIFICATION.md](docs/PROTOCOL_SPECIFICATION.md):

1. Obtaining and exchanging public key certificates.
2. Obtaining the symmetric master key Km using public keys.
3. Obtaining the symmetric session key Ks using the master key Km.

## Technologies

| Area | Choice |
|---|---|
| Language | Python (3.12 preferred, 3.11 or newer required) |
| GUI | PySide6 |
| Network | TCP sockets, JSON messages |
| Cryptography | `cryptography`: RSA-2048 with OAEP, RSA-PSS signatures, AES-256-GCM, SHA-256 |
| Tests | pytest, pytest-cov |
| Code quality | Ruff |

These are the team's choices. How they compare with the PDF is in
[docs/PROJECT_REQUIREMENTS.md](docs/PROJECT_REQUIREMENTS.md), section 11.

## Project structure

```text
apps/                 Entry points: certificate_authority, client_a, client_b
core/                 Logic without GUI
  crypto/               RSA, AES-GCM, SHA-256, random values
  certificates/         Simplified X.509 certificates
  networking/           TCP, framing, JSON messages
  protocols/            Protocols 1, 2 and 3
ui/                   PySide6 windows: common, certificate_authority, client
config/               Example settings
scripts/              check_environment.py
tests/                unit/ and integration/
docs/                 Requirements, architecture, protocols, security, roadmap, stage reports
```

## Setup

You need Python 3.11 or newer and Git.

### macOS

```bash
git clone https://github.com/elifebrarkavak/network_project.git
cd network_project
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

### Windows (PowerShell)

```powershell
git clone https://github.com/elifebrarkavak/network_project.git
cd network_project
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
```

A computer that only runs the application needs `requirements.txt` instead of `requirements-dev.txt`.

Only macOS on Apple Silicon has been tested (the automated suite and a manual run on one computer). **Windows has not been tested, and the three-computer LAN setup has not been tried yet.**

## Using the virtual environment

Install packages only inside `.venv`. Activate it in every new terminal (see above). Leave it with
`deactivate`. The versions in `requirements.txt` and `requirements-dev.txt` are pinned. After changing a
dependency, update both files.

## Checks and tests

```bash
python scripts/check_environment.py
python -m pytest -v
python -m pip check
python -m ruff check .
python -m ruff format --check .
```

`check_environment.py` only reads: it checks Python, the system, the libraries, a loopback TCP socket,
Git and the project files. It prints PASS, WARNING or FAIL and exits with a non-zero code on FAIL. It
installs nothing and connects to no external server.

## Current development status

The status of every stage is in [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md). The Stage 1
report is in [docs/stages/STAGE_01_REPORT.md](docs/stages/STAGE_01_REPORT.md).

## Running

The Certificate Authority runs from the terminal (stop it with Ctrl+C):

```bash
cp config/settings.example.toml config/settings.toml   # then edit host, port and [enrolled_clients]
python -m apps.certificate_authority --export-ca-certificate runtime/ca.pem
```

It prints its address and the fingerprint of its certificate. The CA key and certificate are new at
every start. A client is certified only when its public key fingerprint is listed in
`[enrolled_clients]`, which is empty in the example (so nobody is certified); a fingerprint can be enrolled for one client ID only. Options: `--config`, `--host`, `--port`.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Clients and the manual enrollment flow

Run everything from the project root, each program in its own terminal, with the same
`config/settings.toml` on a single computer.

1. `python -m apps.client_b` and `python -m apps.client_a`. Each creates its key pair (kept in memory only),
   prints its public key fingerprint and waits. Do not restart them.
2. The CA operator checks the fingerprints over a trusted channel and adds them to `[enrolled_clients]`.
3. `python -m apps.certificate_authority --export-ca-certificate runtime/ca.pem`. It prints the CA fingerprint.
4. Put the CA certificate path and fingerprint into `[trust]` (`ca_fingerprint = "..."`). In a real setting
   they reach the clients over a trusted channel.
5. Press Enter in the Client B terminal: it requests and verifies its certificate and then listens.
6. Press Enter in the Client A terminal to request its certificate, then Enter again to exchange
   certificates with Client B. Both clients verify the certificate of the other against the trusted CA.
   The Master Key protocol (four messages) and then the Session Key protocol (three messages) run on the
   same connection. A prints "Master key sent" and "Session key confirmation sent", B prints "Master key
   accepted" and "Session key accepted". No key or nonce is printed. Failed steps can be repeated with
   Enter. Client A ends after the protocols; stop the others with Ctrl+C.

The CA creates a new key every time it starts, so after a CA restart the `[trust]` values must be replaced.
Messaging is available in the windows only (the terminal programs stop after the three protocols).

### Graphical windows

Each program also opens a window (dark theme, English) with `--gui`. No Enter key and no settings file
are needed; the settings file, if present, only fills in the first values.

```bash
python -m apps.certificate_authority --gui
python -m apps.client_a --gui
python -m apps.client_b --gui
```

The flow on one computer: both clients generate their keys and show the fingerprints; the CA operator
enrolls both fingerprints and starts the server (a new CA key is created at every start, so enrollment is
locked while it runs); the CA certificate is exported; each client selects the file and **types** the CA
fingerprint, verifies it, requests its certificate; Client B starts listening; Client A establishes the
secure session; the **Secure Messaging** tab then lets the clients exchange encrypted text (AES-256-GCM,
keys derived from the Session Key; the history is not saved). Enrollments live in memory for the session. No private key, Master Key, Session Key or
nonce is ever shown.

**macOS note.** If the project is in an iCloud-synced folder (for example the Desktop), iCloud can mark the
files in `.venv` as hidden. Qt does not list hidden files and then stops with `Could not find the Qt
platform plugin`. The programs and `scripts/check_environment.py` only detect this and print the fix; they
change no files. Fix the environment once: keep it in `.venv.nosync` (iCloud does not sync that name) and
clear the flag:

```bash
mv .venv .venv.nosync && ln -s .venv.nosync .venv
chflags -R nohidden .venv.nosync
```

## Documentation

| Document | Content |
|---|---|
| [PROJECT_REQUIREMENTS.md](docs/PROJECT_REQUIREMENTS.md) | Every requirement of the PDF with an ID |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Entities, layers, three-computer plan |
| [PROTOCOL_SPECIFICATION.md](docs/PROTOCOL_SPECIFICATION.md) | The three protocols and the proposed implementation |
| [SECURITY_REQUIREMENTS.md](docs/SECURITY_REQUIREMENTS.md) | Security rules of the project |
| [OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md) | Problems in the PDF and decisions still open |
| [DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md) | The twelve stages |

## Rules for working on this project

These rules are for team members and for AI coding assistants.

1. Read the documents above before changing anything. Start with the requirements and the open questions.
2. Work only on the stage whose status is `IN_PROGRESS`. Do not start the next stage, and do not mark a
   stage `COMPLETED`, without the approval of the repository owner.
3. The instructor's protocols are the reference. Do not replace them with TLS, Diffie-Hellman or any
   other protocol. Write every deviation into `docs/OPEN_QUESTIONS.md` and wait for approval.
4. Record technical decisions and open problems in `docs/`, so that the next person has the context.
5. Do not commit, push or open a pull request unless the repository owner asks for it. Do not add
   `Co-authored-by` lines for AI tools to commits.
6. Never create or commit real keys. Private keys, Km and Ks must not appear in the repository, in logs or
   in the GUI. See [docs/SECURITY_REQUIREMENTS.md](docs/SECURITY_REQUIREMENTS.md).
7. Write code in English, with type hints, without magic numbers and without placeholder
   implementations. Write only what a student can explain in the presentation.
8. Run the five checks above before reporting that a stage is ready.
9. Keep the documentation short. Update the existing documents instead of repeating information, and do
   not create new stage report files.
