# Open Questions

This file has two parts.

- **Part 1** lists inconsistencies and gaps found in the instructor's PDF. They are findings, not
  decisions.
- **Part 2** lists the decisions that are still open. Each one has a status. "Suggestion" is an opinion,
  not a decision. No question here is decided.

Status values: `OPEN`, `PROPOSED`, `DECIDED`. When a question is decided, change its status and write
who decided and when.

## Part 1: Findings in the PDF

| ID | Where | Finding | Handling |
|---|---|---|---|
| F-01 | p.1, item 3 | The description of Client 2 says "with Client 2" where Client 1 is meant. It is a copy of item 2. | Treated as a typo. The Turkish version has the same typo. |
| F-02 | p.1 and p.3 | The text says the clients "derive" Km and Ks "together". The figures show one side choosing the key: A chooses Km, B chooses Ks. This is key transport, not key agreement. | OQ-08 |
| F-03 | p.3, Protocol 2, message 4 | The key is named K<sub>s</sub>, but the section title and Protocol 3 call it Km. Protocol 3 uses Ks for a different key. | OQ-01 |
| F-04 | p.2 and p.3 | "Encrypt with the private key" (certificate signature, message 4) is the textbook notation for a signature. Modern RSA libraries do not offer it as encryption. | OQ-02 |
| F-05 | p.2 | The formula C<sub>A</sub> = E(PR<sub>auth</sub>, [T ‖ ID ‖ PU]) encrypts the content. The drawing below it signs a hash and keeps the content readable. | OQ-02 |
| F-06 | p.2 | The formula uses a timestamp T<sub>1</sub>, T<sub>2</sub>. The field list uses a Validity Period and a Serial Number. | OQ-09 |
| F-07 | p.3, message 4 | The payload does not fit into one RSA-OAEP block of RSA-2048. | OQ-03 |
| F-08 | p.2 and p.3 | The PDF does not say how clients get the CA public key or how the CA checks who asks for a certificate. | OQ-05, OQ-06 |
| F-09 | p.3 | The function f is used but not defined. | OQ-07 |
| F-10 | p.1 | Spelling mistakes ("Ceritificate", "Programmin") and the phrase "public certificate". No effect. | None |
| F-11 | Turkish PDF, p.1 | "her kurum için bir tane" means "one for each institution". The English text says "one for each entity". | The English text is used. |
| F-12 | p.1 and p.3 | The PDF names no key sizes, cipher mode, hash, message format, deadline or GUI content. | Recorded in PROJECT_REQUIREMENTS.md section 10. Decided by the team under REQ-020. |

## Part 2: Open questions

### OQ-01: Km or Ks in message 4 of Protocol 2

**Status:** PROPOSED

**Working assumption (owner, Stage 2, used in Stage 6):** Km for the master key, Ks for the session key.
Confirmation by the instructor is still open.

**Source:** p.3, Protocol 2 figure and title; F-03.

**Problem:** The figure writes E(PU<sub>b</sub>, E(PR<sub>a</sub>, K<sub>s</sub>)). The section is called
"Obtaining the symmetric master key Km". In Protocol 3, Ks is a different key that is protected by Km.
If the code followed the figure, one name would mean two keys.

**Options**

1. Read the key in message 4 as Km everywhere in Protocol 2.
2. Keep K<sub>s</sub> as drawn. This confuses the two protocols.

**Suggestion:** Option 1, and ask the instructor to confirm. The documents already write Km.

**Decides:** Team, with the instructor's confirmation.

### OQ-02: "Encrypt with a private key" and modern RSA signatures

**Status:** PROPOSED

**Working assumption (owner, Stage 2):** The notation is evaluated as modern RSA signing. Stage 2
implements RSA-PSS only. The final approval is still open.

**Source:** p.2 (certificate signature) and p.3 (message 4); F-04, F-05.

**Problem:** The figures encrypt a hash, or a key, with a private key and let the receiver "decrypt" it
with the public key. The `cryptography` library does not offer private-key encryption. RSA-OAEP only
encrypts with a public key. Using the raw private-key operation by hand is insecure.

**Options**

1. RSA-PSS signature with SHA-256. This is the modern recommendation. The receiver verifies the
   signature. It does not recover the hash.
2. RSA PKCS#1 v1.5 signature. It is the closest to the figure ("decrypt the signature, compare the hash")
   and is still used in real certificates. It is older.
3. Textbook RSA with the private key. Not acceptable.

**Suggestion:** Option 1 (already DEC-006), explained in the presentation as "the modern form of
encrypting the hash with the private key". Option 2 is the fallback if the instructor wants the figure
followed literally.

**Decides:** Team and instructor.

### OQ-03: RSA size limits in Protocol 2

**Status:** DECIDED

**Decision (owner, Stage 6, approved by the owner; not yet confirmed by the instructor):** Messages 1 to 3 use raw
bytes inside RSA-OAEP (at most 96 bytes with the longest IDs, far below 190). Message 4 is a hybrid
construction (option 2 of PROTOCOL_SPECIFICATION.md section 5). It is a modern adaptation of the
four-message structure of the PDF, not the literal E(PU<sub>b</sub>, E(PR<sub>a</sub>, Km)). A signs the
context and Km with RSA-PSS, encrypts Km and the signature (288 bytes) with AES-256-GCM under a
one-time key Kt, and wraps Kt with RSA-OAEP. Kt is independent of Km and is never used as Km or Ks.
Nothing is split into RSA blocks. The responder identity ID<sub>B</sub> is also added to message 2
(security adaptation). This resolves OQ-03 for the working design only: the instructor has not
confirmed it, and OQ-01 and OQ-02 stay open for confirmation.

**Source:** p.3; F-07; sizes in PROTOCOL_SPECIFICATION.md section 5.

**Problem:** RSA-2048 with OAEP and SHA-256 encrypts at most 190 bytes. Message 4 needs 256 bytes for
E(PR<sub>a</sub>, Km) and 288 bytes for Km plus a PSS signature. It cannot be built as drawn.

### OQ-04: Is the "simplified X.509" a real X.509 certificate?

**Status:** DECIDED

**Decision (owner, Stage 4):** Real X.509 certificates and PKCS #10 requests from `cryptography.x509`,
with a minimal field set, RSA-PSS and SHA-256. Client certificates carry Basic Constraints (not a CA)
and Key Usage (digital signature, key encipherment).

**Source:** p.2 heading and text.

**Options**

1. A custom JSON structure with the required fields, signed over a canonical serialization. It is easy
   to show in a GUI and easy to explain.
2. A real X.509 certificate built with `cryptography.x509`. It can be opened with standard tools, but it
   uses ASN.1/DER and many more fields than "the most important".
3. A custom JSON structure that uses the X.509 field names.

**Suggestion:** Option 1 or 3. Also decide which optional fields are added (Version, Signature Algorithm
ID, Issuer name). The Signature Algorithm ID is useful for the verifier.

**Decides:** Team. Must be decided before Stage 4.

### OQ-05: How the clients get the CA public key

**Status:** DECIDED

**Decision (owner, Stage 5):** The CA certificate (a local file) and its expected fingerprint reach the
clients over a trusted channel and are set in `[trust]`. A client loads the file and checks it against the
fingerprint; nothing is taken from the network and there is no trust on first use. A restarted CA has a new
key, so the old trust no longer matches it.

**Source:** p.2 (the verification step uses "CA's public key"); F-08.

**Problem:** A certificate can only be checked with a CA public key that the client already trusts. If
that key arrives over an unprotected connection, an attacker can replace it.

**Options**

1. Copy the CA public key file to each client by hand and compare its fingerprint.
2. The CA sends the key on the first connection, and the user compares the fingerprint shown on both
   screens.
3. Put the key into the repository. Not possible: keys are generated at run time and a committed key
   would be shared by everyone.

**Suggestion:** Option 1 or 2. See SEC-011 and SEC-012.

**Decides:** Team. Must be decided before Stage 4.

### OQ-06: How the CA checks who requests a certificate

**Status:** DECIDED

**Decision (owner, Stage 4):** A signed PKCS #10 request proves possession of the key. The operator checks
each client's key fingerprint over a trusted channel and lists it per client ID in `[enrolled_clients]`.
Other keys and IDs are refused (fail closed).

**Source:** p.2 figure (A sends PU<sub>a</sub> to the CA); F-08.

**Problem:** The figure shows no proof that the requester is A or that it owns PR<sub>a</sub>. Anybody
could ask for a certificate with the name of another client, or with someone else's public key.

**Options**

1. No check. Accept it as a simplification and write it down.
2. The CA operator approves each request in the CA window after reading the identity and the key
   fingerprint.
3. Proof of possession: the request is signed with the private key that belongs to the submitted public
   key.
4. A shared registration token. It needs a secret and a way to share it.

**Suggestion:** Options 3 and 2 together. Option 1 only if the simplification is stated openly.

**Decides:** Team. Must be decided before Stage 4.

### OQ-07: The function f(N) in Protocol 3

**Status:** OPEN

**Source:** p.3, Protocol 3; F-09.

**Problem:** f is not defined. It must be computed the same way by both sides and the result must not
simply equal N.

**Options**

1. f(N) = N + 1, computed on the nonce as a 128-bit integer. Easy to present.
2. f(N) = SHA-256 of a fixed label followed by N. One-way and still short.

**Suggestion:** Option 2. Both are acceptable because f(N) is sent inside an encrypted message.

**Decides:** Team. Must be decided before Stage 7.

### OQ-08: Key transport or key agreement

**Status:** OPEN

**Source:** p.1 text against p.3 figures; F-02.

**Problem:** "Derive together" suggests both parties contribute. The figures show that A chooses Km and B
chooses Ks.

**Options**

1. Follow the figures: one party chooses the key and sends it.
2. Let both parties contribute and derive the key with a key-derivation function. This changes the
   protocol.

**Suggestion:** Option 1. Explain in the presentation that "together" means "through the protocol". Ask
the instructor if both parties must contribute.

**Decides:** Instructor.

### OQ-09: Timestamp T or validity period in the certificate

**Status:** DECIDED

**Decision (Stage 4):** Validity period (not before = issue time minus 5 minutes, not after = issue time
plus 30 days by default) and a random serial number. No separate timestamp.

**Source:** p.2 formula and text; F-06.

**Options**

1. Use T as the start of the validity period and add an end date and a serial number.
2. Keep a separate "issued at" field besides the validity period.

**Suggestion:** Option 1.

**Decides:** Team. Must be decided before Stage 4.

### OQ-10: Roles and who opens the connection

**Status:** DECIDED

**Decision (owner, Stage 5):** Client 1 is Initiator A and opens the connection. Client 2 is Responder B and
listens on a configurable address.

**Source:** p.1 and p.3.

**Problem:** The PDF names Client 1 and Client 2 on p.1 and Initiator A and Responder B on p.3, but never
says that they are the same. It also does not say who opens the TCP connection.

**Options**

1. Client 1 is always A and opens the connection. Client 2 is always B and listens.
2. Either client can start the exchange.

**Suggestion:** Option 1 for the first version. The code is written so that the role is a parameter and
option 2 stays possible.

**Decides:** Team.

### OQ-11: Python 3.11 or 3.12

**Status:** DECIDED

**Decision (owner, Stage 2):** Stay on Python 3.11.17 with the existing `.venv`. Python 3.12 is not
installed.

**Source:** The task description prefers Python 3.12.

**Problem:** Python 3.12 is not installed on this computer. Installed: Python 3.11.17 (Homebrew, arm64)
and the system Python 3.9.6. All dependencies work with 3.11, so the virtual environment uses 3.11 and
`scripts/check_environment.py` reports a WARNING that 3.12 is preferred. The pinned versions in
`requirements*.txt` were created with 3.11.

**Options**

1. Stay on 3.11. No installation is needed.
2. Install 3.12 with Homebrew, recreate `.venv` and pin again. It changes the system, so the owner has
   to do it or approve it.

**Suggestion:** Option 1, unless the other laptops of the group already have 3.12.

**Decides:** Repository owner.

### OQ-12: Name of the package `core/cryptography`

**Status:** DECIDED

**Decision (owner, Stage 2):** Renamed to `core/crypto`.

**Source:** The proposed folder structure.

**Problem:** The package has the same name as the third-party library. It works with absolute imports
but can break if `core/` is put on `sys.path` (see ARCHITECTURE.md section 4).

**Options**

1. Keep `core/cryptography`. A test guards against shadowing.
2. Rename it to `core/crypto`. The cost is zero today because the package is empty.

**Suggestion:** Option 2, before Stage 2.

**Decides:** Repository owner.

### OQ-13: Presentation and submission details

**Status:** OPEN

**Source:** p.3 notes; F-12.

**Problem:** The PDF names no deadline, upload format, written report, presentation duration, language of
the GUI or demonstration script.

**Suggestion:** Ask the instructor. Stage 12 depends on the answers.

**Decides:** Instructor.

### OQ-14: Storage of keys between runs

**Status:** PROPOSED

**For now (owner, Stage 2):** All secret keys stay in memory. Nothing is written to disk. Persistent
storage is not decided.

**Source:** Not covered by the PDF. SEC-004.

**Options**

1. Create new keys at every start. No key file exists, but the CA public key must be distributed again
   after every CA restart.
2. Keep the keys in `runtime/` with restricted permissions.
3. Keep the keys in `runtime/` encrypted with a passphrase.

**Suggestion:** Option 2 for the CA and option 1 or 2 for the clients. Option 3 as an extra.

**Decides:** Team. Must be decided before Stage 2 ends.

### OQ-15: Format and length of identities

**Status:** PROPOSED

**Implemented in Stage 4:** 1 to 32 ASCII characters: letters, digits, `_` and `-`, starting with a letter
or digit (for example `client-a`).

**Source:** ID<sub>A</sub>, ID<sub>B</sub> and the Subject ID in the PDF.

**Problem:** The identity appears in the certificate and inside the RSA-encrypted messages. It must be
the same string everywhere and short enough for the 190-byte limit.

**Suggestion:** ASCII text of 1 to 32 characters, for example `client-1` and `client-2`. The CA refuses a
second certificate request for a name that is already in use.

**Decides:** Team. Must be decided before Stage 4.
