# Development Roadmap

The project is built in twelve stages. Work on one stage at a time. A stage is never marked `COMPLETED`
without the approval of the repository owner.

Status values: `PLANNED`, `IN_PROGRESS`, `READY_FOR_MANUAL_VERIFICATION`, `COMPLETED`, `BLOCKED`.

| Stage | Name | Status |
|---|---|---|
| 1 | Project Analysis and Environment Setup | COMPLETED |
| 2 | Cryptographic Infrastructure | COMPLETED |
| 3 | TCP Networking Infrastructure | COMPLETED |
| 4 | Certificate Authority | COMPLETED |
| 5 | Certificate Exchange and Verification | COMPLETED |
| 6 | Master Key Establishment Protocol | COMPLETED |
| 7 | Session Key Establishment Protocol | COMPLETED |
| 8 | Graphical User Interface | COMPLETED |
| 9 | Encrypted Messaging — Optional Extension | COMPLETED |
| 10 | Security and Negative Testing | COMPLETED |
| 11 | Three-Computer Integration and Live Testing | IN_PROGRESS |
| 12 | Documentation, Presentation and Submission | IN_PROGRESS |

The status line of each stage below is the one that counts. Keep this table in sync with it.

## Stage 1: Project Analysis and Environment Setup

**Status:** COMPLETED

**Objective:** Understand the PDF, prepare the repository, the Python environment, the documentation and
the first tests.

**Scope:**
- Analysis of the PDF and the documents in `docs/`.
- Folder structure, virtual environment, pinned dependencies.
- `scripts/check_environment.py` and the first tests.
- No cryptography, networking or GUI code.

**Dependencies:** None.

**Expected deliverables:**
- `docs/PROJECT_REQUIREMENTS.md`, `ARCHITECTURE.md`, `PROTOCOL_SPECIFICATION.md`,
  `SECURITY_REQUIREMENTS.md`, `OPEN_QUESTIONS.md`, this roadmap, `README.md`.
- `.gitignore`, `.gitattributes`, `.env.example`, `config/settings.example.toml`, `pyproject.toml`,
  `requirements.txt`, `requirements-dev.txt`.
- `docs/stages/STAGE_01_REPORT.md`.

**Acceptance criteria:**
- The report `STAGE_01_REPORT.md` lists every acceptance criterion with evidence.
- All automated checks pass.
- Nothing from a later stage is implemented.

**Automated tests:** Imports of the packages, folder structure, environment script, development
configuration, documentation consistency, repository hygiene.

**Manual verification:** The owner reads the requirements and the open questions, runs
`python scripts/check_environment.py` and approves the stage.

**Security considerations:** No key is generated. `.gitignore` protects secrets. A test scans for private
key material.

## Stage 2: Cryptographic Infrastructure

**Status:** COMPLETED

**Objective:** Provide small, tested wrappers around the `cryptography` library for the primitives the
protocols need.

**Scope:**
- `core/crypto`: RSA-2048 key generation, public key PEM, RSA-OAEP, RSA-PSS, AES-256-GCM,
  SHA-256, secure random values.
- No networking and no protocol logic.

**Dependencies:** Stage 1 completed. OQ-11 and OQ-12 decided; OQ-02 and OQ-14 have working assumptions.

**Expected deliverables:**
- The modules of `core/crypto` and their unit tests in `tests/unit/crypto/`.
- A short description of every function in the docstrings or in `docs/`.

**Acceptance criteria:**
- Encryption and signature round trips work.
- Tampered data and wrong keys are rejected.
- Private keys exist only in memory: there is no private key serialization and nothing is written to disk.

**Automated tests:** Round trips, tampered ciphertext, tampered tag, wrong key, wrong signature, OAEP size
limit, uniqueness of random values.

**Manual verification:** The owner reads the API and checks that the parameters match the proposal in
PROTOCOL_SPECIFICATION.md.

**Security considerations:** SEC-001 to SEC-005, SEC-016, SEC-017, SEC-025, SEC-026, SEC-033, SEC-042,
SEC-043. No custom cryptography.

## Stage 3: TCP Networking Infrastructure

**Status:** COMPLETED

**Objective:** Send and receive framed JSON messages over TCP between processes.

**Scope:**
- `core/networking`: server, client connection, length-prefixed framing, JSON message codec, limits, timeouts.
- No cryptography, no protocol logic and no settings loader (that moves to Stage 4).

**Dependencies:** Stage 1 completed.

**Expected deliverables:** The networking modules and loopback tests.

**Acceptance criteria:**
- Messages of different sizes arrive intact, also when TCP splits them.
- Oversized, truncated and malformed messages are rejected without a crash.
- Addresses and ports are parameters. Port 0 lets the system choose a free port.

**Automated tests:** Loopback integration tests, framing unit tests, timeout test, oversized length test,
malformed JSON test.

**Manual verification:** Run an echo server and client on two terminals, then on two computers.

**Security considerations:** SEC-032, SEC-034, SEC-035 to SEC-039.

## Stage 4: Certificate Authority

**Status:** COMPLETED

**Objective:** Build the CA: its key pair, the certificate format and the certificate service.

**Scope:**
- `core/certificates`: real X.509 certificates and PKCS #10 requests (`cryptography.x509`, RSA-PSS with
  SHA-256), the CA, enrollment check, PEM/DER.
- `core/protocols/certificate_request.py`: CERTIFICATE_REQUEST, CERTIFICATE_RESPONSE and ERROR messages.
- `apps/certificate_authority`: settings loader (`config/settings.toml`), server and
  `python -m apps.certificate_authority`.
- No GUI, no client application, no persistent keys.

**Dependencies:** Stages 2 and 3. OQ-04, OQ-05, OQ-06, OQ-09 and OQ-15 have a decision (see OPEN_QUESTIONS.md).

**Expected deliverables:** The certificate modules, the CA application and their tests.

**Acceptance criteria:**
- The CA issues a certificate with all fields of REQ-010 and only to enrolled clients.
- The signature verifies with the CA public key.
- Serial numbers are positive and unique.

**Automated tests:** Unit tests of requests, certificates, enrollment, settings and the command line;
loopback tests of the CA server and of the real CA process.

**Manual verification:** Run the CA, fill in the enrolled fingerprints and request a certificate with a test client.

**Security considerations:** SEC-002, SEC-007, SEC-011, SEC-012, SEC-014, SEC-015.

## Stage 5: Certificate Exchange and Verification

**Status:** COMPLETED

**Objective:** Complete Protocol 1: clients obtain certificates and exchange and verify them.

**Scope:**
- `core/certificates/verification.py`: verification of the trusted CA certificate and of client certificates.
- `core/protocols/certificate_exchange.py`: messages (1) and (2), initiator and responder.
- `apps/client_common` (settings, `Client`, terminal flow) and the entry points `apps/client_a`, `apps/client_b`.
- No Master Key protocol, no GUI, no persistent keys.

**Dependencies:** Stage 4.

**Expected deliverables:** The verification module, the exchange protocol, the client applications and the tests.

**Acceptance criteria:**
- Both clients obtain a verified certificate, exchange certificates and keep the verified public key of the peer in memory.
- Wrong CA, wrong fingerprint, expired, not yet valid, wrong subject or key, CA flag, wrong key usage, other algorithms and critical extensions are rejected.
- The exchange alone does not prove that the sender owns the private key. That is part of the next protocols.

**Automated tests:** Unit tests of verification, settings and the terminal flow; loopback tests of the full exchange and its failures; the real programs driven through their standard input.

**Manual verification:** Run the CA and two clients in three terminals (see README).

**Security considerations:** SEC-006 to SEC-010, SEC-013.

## Stage 6: Master Key Establishment Protocol

**Status:** COMPLETED

**Objective:** Implement Protocol 2 and obtain Km.

**Scope:**
- `core/protocols/master_key_exchange.py`: the four messages, the initiator and the responder state machines and the I/O functions. Helpers: `encoding.py`, `exceptions.py`.
- `apps/client_common`: the Master Key protocol runs on the connection of the certificate exchange.
- No Session Key protocol, no fifth message, no key confirmation (Stage 7).

**Dependencies:** Stage 5. OQ-01, OQ-02, OQ-03 and OQ-08 have working designs (not confirmed by the instructor).

**Expected deliverables:** The Protocol 2 state machines, the client integration and tests.

**Acceptance criteria:**
- Both clients hold the same 32-byte Km. A reports "sent", B reports "accepted" (separate states).
- B accepts Km only after RSA-OAEP, AES-GCM tag and AAD, RSA-PSS signature and session context are all valid.
- Wrong nonce, identity, order, repeated or replayed message, tampered data and a failed certificate check stop the run and close the connection.

**Automated tests:** State machines in memory, loopback runs with CA, Client A and Client B, wire-level misbehaviour, timeouts, concurrent connections, the real programs.

**Manual verification:** Run the CA and two clients in three terminals (see README). The key is never printed, so compare nothing by eye: look for "Master key sent" (A) and "Master key accepted" (B).

**Security considerations:** SEC-018 to SEC-024, SEC-029 to SEC-031.

## Stage 7: Session Key Establishment Protocol

**Status:** COMPLETED

**Objective:** Implement Protocol 3 and obtain Ks.

**Scope:**
- `core/protocols/session_key_exchange.py`: the three messages, the initiator and responder state machines, `SessionKeyResult` and `EstablishedKeys` (Km and Ks of one connection). `MasterKeyResult` also carries the digest of its handshake.
- `apps/client_common`: certificate exchange, Master Key and Session Key protocols run in this order on one connection.
- No GUI, no encrypted messaging, no key renewal.

**Dependencies:** Stage 6. OQ-07 decided (team decision, not confirmed by the instructor).

**Expected deliverables:** The Protocol 3 state machines, the client integration and tests.

**Acceptance criteria:**
- Both clients hold the same 32-byte Ks, which differs from Km. A ends in CONFIRMATION_SENT, B in KEY_ACCEPTED (separate states).
- The protocol starts only from the finished Master Key handshake of the same connection.
- A wrong Km, Ks, f(N<sub>1</sub>), f(N<sub>2</sub>), identity, tag, associated data, order, repeated or replayed message stops the run and closes the connection.
- Km and Ks of different connections never mix.

**Automated tests:** State machines in memory, loopback runs (9 peer messages on one connection), wire-level misbehaviour, timeouts, concurrent connections, the real programs.

**Manual verification:** Run the CA and two clients in three terminals (see README). Keys are never printed: look for "Session key confirmation sent" (A) and "Session key accepted" (B).

**Security considerations:** SEC-024, SEC-027, SEC-028.

## Stage 8: Graphical User Interface

**Status:** COMPLETED

**Objective:** Meet REQ-001 with PySide6 windows for the CA and the clients.

**Scope:**
- `ui/common` (theme, widgets, worker threads), `ui/certificate_authority`, `ui/client` (one window for Client A and B).
- Qt-free backend helpers: `apps/certificate_authority/service.py` (enrollment, start and stop, counters, events), `apps/client_common/events.py` (messages and progress to stage updates). Small backend additions: an event observer in the CA handler, `Client.verify_ca_certificate`, `Client.cancel`, `Client.trace`.
- `--gui` option for the three programs. The windows call the existing backend in `QThread` workers and show what it reports. They contain no cryptography and show no secret.

**Dependencies:** Stages 5 to 7.

**Expected deliverables:** The windows, the `--gui` entry points and headless GUI tests.

**Acceptance criteria:**
- A user can run enrollment, certificate request, certificate exchange, Master Key and Session Key from the windows only.
- Certificate fields, verification results, the message flow and fingerprints are visible. Client A shows "sent", Client B shows "accepted".
- No private key, Master Key, Session Key or nonce is displayed.
- The GUI never blocks; closing a window stops its server, sockets and workers.

**Automated tests:** Headless (Qt `offscreen`) tests with the real backend: the whole flow through three windows, input checks, button states, failures, cancel, entry points, resource cleanup.

**Manual verification:** Click through the whole flow on macOS and on Windows (see README, "Graphical windows"). The owner moved the visual and manual verification to Stage 11; the automated headless tests and a native macOS rendering were done in this stage.

**Security considerations:** SEC-040, SEC-041.

## Stage 9: Encrypted Messaging — Optional Extension

**Status:** COMPLETED

**Objective:** Let the clients exchange messages encrypted with Ks. This is not in the PDF (DEC-015).

**Scope:**
- `core/protocols/secure_messaging.py` (channel, HKDF keys per direction, AES-256-GCM messages with counters, ready and close messages), `core/crypto/kdf.py`, an `idle` receive in `Connection`.
- `Client.open_secure_session` (A) and the `on_secure_session` callback of `start_responder` (B): the connection stays open. The default behaviour of the earlier stages is unchanged.
- A "Secure Messaging" tab in the client window. No files, no history on disk, no CA involvement.
- It does not change the three protocols of the PDF.

**Dependencies:** Stages 7 and 8.

**Expected deliverables:** The messaging code, the window part and tests.

**Acceptance criteria:**
- Messages are readable only by the two clients.
- A replayed, reordered or altered message is rejected.

**Automated tests:** Round trip in both directions, Unicode, size limits, wrong key, tampered ciphertext, tag, associated data, replay, reorder, other session, lost connection, concurrent senders, nonce policy, plaintext absent on a recorded connection, the window flow.

**Manual verification:** Send messages between two computers and capture the traffic to see that it is
unreadable (moved to Stage 11 by the owner).

**Security considerations:** SEC-025 to SEC-028, SEC-040.

## Stage 10: Security and Negative Testing

**Status:** COMPLETED

**Objective:** Attack the finished system on purpose and fix what is found.

**Scope:**
- Replay, tampering, wrong keys, expired and foreign certificates, oversized and malformed input,
  slow peers.
- A review of logs and GUI for secrets. Ruff security rules and a secret scan.

**Dependencies:** Stages 5 to 8.

**Expected deliverables:** A set of negative tests. The findings are reported in the chat (no new document).

**Acceptance criteria:**
- Every attack in the list is rejected and the program keeps running.
- No secret appears in any log.

**Automated tests:** The negative test suite.

**Manual verification:** The owner reviews the report and tries two attacks by hand.

**Security considerations:** All SEC items are checked against their stage.

## Stage 11: Three-Computer Integration and Live Testing

**Status:** IN_PROGRESS

**Objective:** Run the system on three laptops.

**Scope:**
- LAN settings, firewall, start order and a run book.
- A rehearsal of the presentation.
- Three sub-stages, run in this order. Nothing counts as verified until the owner has done it by hand.
  - **11A, manual verification on the MacBook (three windows on one computer): COMPLETED.** The owner reported 18 of 18 manual checks passed: opening the three windows, key generation, enrollment, CA start, CA certificate export, CA trust verification, certificates, Client B listening, Client A connecting, certificate exchange, Master Key, Session Key, two-way encrypted messaging with Turkish characters and emoji, disconnect and reconnect, the negative tests (wrong peer ID, connecting to a client that does not listen, wrong CA fingerprint, sending without a session), the visual design and usability, and closing the applications. No problem was found and no design change was asked for.
  - 11B, Windows compatibility verification: postponed until the owner has access to a Windows computer. Not started; nothing on Windows is verified.
  - 11C, three-computer LAN integration: postponed until three physical computers are available. Not started; nothing on a LAN is verified.

**Dependencies:** Stages 8 and 10.

**Expected deliverables:** A run book with the exact steps, and a list of problems found and fixed.

**Acceptance criteria:**
- The three protocols work across three physical computers.
- A backup plan on one computer exists.

**Automated tests:** `check_environment.py` passes on each laptop. The automated suite passes on each.

**Manual verification:** At least two full rehearsals.

**Security considerations:** SEC-011, SEC-012. The firewall opens only the needed ports.

## Stage 12: Documentation, Presentation and Submission

**Status:** IN_PROGRESS

**Objective:** Prepare the presentation and the submission.

**Scope:**
- Final documentation, slides, a demonstration script, a walkthrough of the code.
- Upload to LMS (OYS).

**Dependencies:** Stage 11. OQ-13 answered.

**Expected deliverables:** Slides, the final repository state, the uploaded package.

**Acceptance criteria:**
- Every `REQ` is traced to the code and to a test or a demonstration.
- Every group member can explain every part of the code (REQ-023).
- The same code is uploaded by every member (REQ-022).

**Automated tests:** The complete suite.

**Manual verification:** A full dry run of the presentation.

**Security considerations:** The repository contains no key. History and the package are checked.
