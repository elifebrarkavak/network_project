# Security Requirements

These are the security requirements of this project. They come from good practice. The instructor's PDF
does not list them, so they are not extra grading requirements. They are the rules the team follows
while implementing the PDF's protocols.

Status after Stage 10: the requirements are implemented and covered by automated tests, with these
decisions: private keys are kept in memory only and never stored (SEC-003, SEC-004); there is no cache of
old nonces, because every nonce lives in one handshake and the state machines reject repeats (SEC-023);
the GUI shows no key fingerprint of Km or Ks (SEC-041). Messaging (Stage 9) is an extension of the
project, not a PDF requirement. Nothing here has been verified on Windows or on three computers yet.

Stages refer to [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md).

## 1. Core principle

Secret keys are never shown. Private keys, Km and Ks must not appear in a log, in the GUI, in an error
message, in a screenshot or in the repository. Where equality of keys must be shown, a short fingerprint
is used (section 12).

## 2. Private key protection

| ID | Requirement | Stage |
|---|---|---|
| SEC-001 | Every entity generates its own key pair locally. A private key is never sent over the network. | 2 |
| SEC-002 | The CA private key never leaves the CA laptop. It is the most sensitive key of the system. | 4 |
| SEC-003 | Private keys are stored only below `runtime/`. On macOS they get permission `0600`. On Windows the folder keeps the permissions of the user profile. | 2 |
| SEC-004 | Whether private keys are kept between runs or created again at every start, and whether they are protected with a passphrase, is decided before Stage 2 ends (OQ-14). | 2 |
| SEC-005 | Classes that hold key material do not print it. Dataclass fields that contain keys use `repr=False`. | 2 |

## 3. Certificate signature verification

| ID | Requirement | Stage |
|---|---|---|
| SEC-006 | A client accepts a public key only from a certificate whose CA signature has been verified with the trusted CA public key. | 5 |
| SEC-007 | The signed bytes are the canonical serialization of the unsigned certificate. The same bytes are rebuilt by the verifier. | 4 |
| SEC-008 | The Subject ID of the certificate must equal the identity the client expects for the peer. | 5 |
| SEC-009 | A certificate with an unknown algorithm ID, or with a key shorter than the minimum, is rejected. | 5 |
| SEC-010 | A failed verification stops the protocol. The data of the failed certificate is not used. | 5 |

## 4. Trusted CA public key distribution

| ID | Requirement | Stage |
|---|---|---|
| SEC-011 | The CA public key is the trust anchor. A client must obtain it over a path that an attacker on the network cannot change, or must check its fingerprint by hand. | 4 |
| SEC-012 | A client never accepts a CA public key that arrives over the same unauthenticated connection as the certificate it is supposed to check, without a fingerprint check. | 4 |

How the key is distributed is open (OQ-05). Options: copy the public key file to each laptop by hand, or
send it on first contact and confirm the displayed fingerprint on both screens.

## 5. Certificate validity period

| ID | Requirement | Stage |
|---|---|---|
| SEC-013 | A certificate is accepted only when the current time is inside its validity period. A small clock tolerance is allowed because the laptops' clocks differ. | 5 |
| SEC-014 | The CA gives every certificate a new serial number that it has not used before. | 4 |
| SEC-015 | The validity period is short, enough for the demo. | 4 |

## 6. Secure random number generation

| ID | Requirement | Stage |
|---|---|---|
| SEC-016 | Nonces, Km, Ks and AES-GCM nonces come from `secrets` or `os.urandom`. Key pairs come from the `cryptography` library. | 2 |
| SEC-017 | The `random` module is never used for security values. Ruff rule S311 is enabled and reports it. | 2 |

## 7. Nonce freshness

| ID | Requirement | Stage |
|---|---|---|
| SEC-018 | N<sub>1</sub> and N<sub>2</sub> are random 32-byte values, new for every protocol run. | 6 |
| SEC-019 | A nonce is used once. A reply must contain the exact nonce that was sent, compared in constant time. | 6 |
| SEC-020 | A protocol step has a time limit. A late reply is rejected. | 6 |

## 8. Replay attack prevention

| ID | Requirement | Stage |
|---|---|---|
| SEC-021 | Each protocol is a state machine. A message that is not the expected next one is rejected. | 6 |
| SEC-022 | Recorded messages from an old run must not be accepted in a new run. The nonces of the new run provide this. Message 4 of Protocol 2 must be bound to the run (OQ-03, option 1). | 6 |
| SEC-023 | A responder remembers recently seen nonces for a limited time and rejects a repeated one. | 6 |
| SEC-024 | The identities of both parties are part of the authenticated data, so a message cannot be moved to a different pair of clients. | 6, 7 |

## 9. Message integrity and authenticated encryption

| ID | Requirement | Stage |
|---|---|---|
| SEC-025 | Symmetric encryption uses AES-256-GCM only. ECB and unauthenticated CBC are not used. | 2 |
| SEC-026 | An AES-GCM nonce is never used twice with the same key. | 2 |
| SEC-027 | The associated data contains the protocol name, the message number and the identities. | 7 |
| SEC-028 | If the GCM tag check fails, the message is dropped and the protocol stops. | 7 |
| SEC-029 | RSA-OAEP gives confidentiality but does not prove who sent the message. Sender authentication comes from the nonce checks and from the signature in Protocol 2 message 4. | 6 |
| SEC-030 | OAEP and signature failures are reported to the peer in one uniform way. The reason is only written to the local log. | 6 |

## 10. Secure error handling

| ID | Requirement | Stage |
|---|---|---|
| SEC-031 | Any failure ends the current protocol run and deletes its partial state. There is no automatic retry with the same nonce. | 6 |
| SEC-032 | Error messages to the peer are generic. Local logs may be more specific but never contain secret values. | 3 |
| SEC-033 | An exception never exposes a key in its text. | 2 |
| SEC-034 | The program does not crash on malformed input. It rejects the input and keeps running. | 3, 10 |

## 11. TCP message framing and size limits

Implemented in Stage 3 with these values: maximum message 1 MiB, timeout 10 seconds, at most 8 connections.

| ID | Requirement | Stage |
|---|---|---|
| SEC-035 | Every message has a 4-byte big-endian length prefix. TCP is a byte stream, so the receiver reads exactly that many bytes. | 3 |
| SEC-036 | A maximum message size (1 MiB) is checked before memory is reserved. A zero or oversized length closes the connection. | 3 |
| SEC-037 | Receiving one frame and sending one message each have a total deadline (default 10 seconds), so a silent or slow peer cannot block the program. | 3 |
| SEC-038 | The JSON is parsed strictly. The message type, the field names, the field types and the length of every base64 field are checked. Unknown message types are rejected. | 3 |
| SEC-039 | The number of simultaneous connections of the CA and of the responder is limited. | 3 |

## 12. Sensitive data protection

| ID | Requirement | Stage |
|---|---|---|
| SEC-040 | Logs and the GUI never contain private keys, Km, Ks or decrypted message text. | 8 |
| SEC-041 | To compare keys on two screens, the GUI may show a fingerprint: the first 4 to 8 bytes of SHA-256 over a fixed label and the key, written in hexadecimal. For public keys, the SHA-256 of the encoded public key. | 8 |
| SEC-042 | Secrets are not passed as command-line arguments or environment variables, because other programs on the computer can read them. | 2 |
| SEC-043 | Demo or test keys are generated while the program or the test runs. No key is saved in the repository, even a "test" key. | 2 |

## 13. Known limits of the PDF protocols

These come from the design in the PDF and are accepted for this coursework. The protocols are not
changed because of them.

- **No forward secrecy.** Km is sent encrypted under PU<sub>b</sub>. If PR<sub>b</sub> is ever stolen, a
  recorded run reveals Km and then Ks.
- **Protocol 3 message 1 is not protected.** It can be altered or replayed. A replay costs the responder
  a fresh Ks and N<sub>2</sub>, but gives the attacker nothing without Km.
- **No revocation.** A certificate is valid until it expires.
- **Message 4 of Protocol 2 as drawn** does not mention the nonces or both identities (OQ-03).
- **Metadata is visible.** Addresses, ports, message sizes and timing are not hidden.
- **Denial of service** is only limited by SEC-036, SEC-037 and SEC-039.

## 14. Protecting the repository from secrets

Active in Stage 1:

| Measure | Where |
|---|---|
| `.gitignore` ignores `.env`, `config/settings.toml`, `/runtime/`, `/secrets/`, `/keys/`, `*.key`, `*private*.pem`, `*.p12`, `*.pfx`, `*master_key*`, `*session_key*` and logs | `.gitignore` |
| Source and documentation files named `master_key.py` or `session_key.md` stay tracked | `.gitignore` |
| Public certificates and public keys are not ignored by extension, because they are not secret and may be committed on purpose after a review. Generated ones live in `/runtime/`. | `.gitignore` |
| A test checks that sensitive paths are ignored and source paths are not | `tests/unit/test_repository_hygiene.py` |
| A test scans every file Git would commit for PEM private key headers | `tests/unit/test_repository_hygiene.py` |

Recommended before the first commit that contains key-handling code:

- Install a pre-commit hook that runs a secret scanner (for example `gitleaks`) or a small script that
  looks for private key headers.
- Turn on GitHub secret scanning and push protection in the repository settings.
- Run `git status` and `git diff --staged` before every commit. Do not use `git add .` blindly.
- If a private key is ever committed: treat it as stolen, generate new keys (all keys of this project
  can be regenerated), and ask the repository owner before rewriting history.
