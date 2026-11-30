# Project Requirements

This document lists every requirement extracted from the instructor's project description. It is the
reference for deciding what is mandatory, what is optional and what the team decided on its own.

## 1. Source and conventions

| Item | Value |
|---|---|
| Authoritative source | `BIM 437 - Bilgisayar ve Ağ Güvenliği-Bitirme Projesi.pdf` (English, 3 pages) |
| Course | BIM 437 Computer and Network Security, İstanbul Sabahattin Zaim University |
| Instructor | Dr. Artrim Kjamilji |
| Translation | `... - TUR.pdf` is a Turkish translation. Its text and its diagrams match the English file. The English file is used when they differ. |
| Page references | `p.1`, `p.2`, `p.3` are the page numbers printed in the PDF. |
| Concatenation | `‖` means concatenation, written `\|\|` in the PDF. |

### ID prefixes

| Prefix | Meaning | Is it mandatory? |
|---|---|---|
| `REQ-nnn` | Stated by the PDF in text or in a figure | Yes |
| `OPT-nnn` | Explicitly allowed by the PDF ("you can") | No |
| `INF-nnn` | Course context in the PDF that is not something to build | No |
| `DEC-nnn` | Decision made by the team, not required by the PDF | No |

A statement that the PDF does not make is never given a `REQ` ID. Missing information is recorded in
section 10 and in [OPEN_QUESTIONS.md](OPEN_QUESTIONS.md).

## 2. Mandatory requirements

"Source type" tells whether the requirement is written in the text or only drawn in a figure.

### 2.1 General

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-001 | The term project must contain a GUI. | p.1, first paragraph | Text |
| REQ-002 | The project must contain the code of three entities: Certificate Authority (CA), Client 1 and Client 2. | p.1 | Text |
| REQ-003 | The three entities must be shown on three laptops, one laptop for each entity. | p.1 | Text |

### 2.2 Protocol 1: public key certificates

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-004 | The CA must provide digital certificates to the clients for their public keys. | p.1 item 1 | Text |
| REQ-005 | Client 1 must obtain a certificate from the CA for its public key. | p.1 item 2, p.2 figure | Text, figure |
| REQ-006 | Client 2 must obtain a certificate from the CA for its public key. | p.1 item 3, p.2 figure | Text, figure |
| REQ-007 | Client 1 must send its certificate C<sub>A</sub> to Client 2 (message 1). | p.1 item 2, p.2 figure | Text, figure |
| REQ-008 | Client 2 must send its certificate C<sub>B</sub> to Client 1 (message 2). | p.1 item 3, p.2 figure | Text, figure |
| REQ-009 | The certificates must be "oversimplified X.509" certificates. | p.2 heading | Text |
| REQ-010 | A certificate must contain at least: Subject ID, Subject Public Key Info (Algorithm ID, Public Key Value), Validity Period, Serial Number and CA Digital Signature. | p.2 text | Text |
| REQ-011 | The CA must sign a certificate by hashing the unsigned certificate and encrypting the hash code with the CA's private key. | p.2 figure, "Create signed digital certificate" | Figure |
| REQ-012 | A client that receives a certificate must be able to verify it with the CA's public key by comparing hash code values. | p.2 figure, "Use certificate to verify Bob's public key" | Figure |
| REQ-013 | The message flow of Protocol 1 must follow the figure: A sends PU<sub>a</sub> to the CA, the CA returns C<sub>A</sub> = E(PR<sub>auth</sub>, [T<sub>1</sub> ‖ ID<sub>A</sub> ‖ PU<sub>a</sub>]); B does the same with PU<sub>b</sub> and C<sub>B</sub>; then (1) A sends C<sub>A</sub> to B and (2) B sends C<sub>B</sub> to A. | p.2 figure | Figure |

### 2.3 Protocol 2: master key Km

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-014 | Client 1 and Client 2 must obtain a symmetric master key Km using their public keys. | p.1, p.3 section 2 | Text |
| REQ-015 | The message flow of Protocol 2 must follow the figure: (1) A to B: E(PU<sub>b</sub>, [N<sub>1</sub> ‖ ID<sub>A</sub>]); (2) B to A: E(PU<sub>a</sub>, [N<sub>1</sub> ‖ N<sub>2</sub>]); (3) A to B: E(PU<sub>b</sub>, N<sub>2</sub>); (4) A to B: E(PU<sub>b</sub>, E(PR<sub>a</sub>, K)). The figure names the key in message 4 K<sub>s</sub>; this project reads it as Km (see OQ-01). | p.3 figure | Figure |

### 2.4 Protocol 3: session key Ks

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-016 | Client 1 and Client 2 must obtain a symmetric session key Ks (called "secret key" on p.1) using Km. | p.1, p.3 section 3 | Text |
| REQ-017 | The message flow of Protocol 3 must follow the figure: (1) A to B: ID<sub>A</sub> ‖ N<sub>1</sub>; (2) B to A: E(Km, [Ks ‖ ID<sub>A</sub> ‖ ID<sub>B</sub> ‖ f(N<sub>1</sub>) ‖ N<sub>2</sub>]); (3) A to B: E(Ks, f(N<sub>2</sub>)). | p.3 figure | Figure |

### 2.5 Decisions the PDF leaves to the team

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-018 | The team must decide on and generate the public key cryptosystem of the CA and the CA's public and secret key. | p.3 | Text |
| REQ-019 | The team must decide on and generate the public key cryptosystems of the clients and their public and secret keys. | p.3 | Text |
| REQ-020 | The team must decide on and generate all other details (for example the symmetric cipher, the hash function, nonce format, the function f, identifiers and message format). | p.3, "other details" | Text |

### 2.6 Presentation and submission

| ID | Requirement | Source | Source type |
|---|---|---|---|
| REQ-021 | The project must be presented in front of the class during the last week of the semester. | p.3 note 2 | Text |
| REQ-022 | Every group member must upload the same project code to LMS (OYS). | p.3 note 1 | Text |
| REQ-023 | The presenters must understand all the code at the presentation. | p.3 note 4 | Text |

## 3. Entity responsibilities

| Entity | Responsibilities | Requirements |
|---|---|---|
| Certificate Authority | Owns a public/private key pair. Receives the public key of a client. Builds the simplified X.509 certificate. Signs it with its private key. Returns it to the client. | REQ-004, REQ-009, REQ-010, REQ-011, REQ-013, REQ-018 |
| Client 1 (Initiator A) | Owns a key pair. Obtains its certificate from the CA. Sends it to Client 2 and receives Client 2's certificate. Verifies the received certificate. Starts Protocol 2 and Protocol 3. | REQ-005, REQ-007, REQ-012, REQ-014 to REQ-017, REQ-019 |
| Client 2 (Responder B) | Owns a key pair. Obtains its certificate from the CA. Sends it to Client 1 and receives Client 1's certificate. Verifies the received certificate. Answers Protocol 2 and Protocol 3. | REQ-006, REQ-008, REQ-012, REQ-014 to REQ-017, REQ-019 |

The mapping Client 1 = Initiator A and Client 2 = Responder B is the natural reading of the PDF, but
the PDF never states it in one sentence (see OQ-10).

## 4. Certificate fields

p.2 shows the full X.509 field table and says that only the most important fields must be used.

| Field in the PDF figure | PDF status | Note |
|---|---|---|
| Subject ID (figure: "Subject X.500 Name") | Required (p.2 text) | Must equal ID<sub>A</sub> / ID<sub>B</sub> used in Protocols 2 and 3 |
| Subject Public Key Info: Algorithm ID | Required (p.2 text) | |
| Subject Public Key Info: Public Key Value | Required (p.2 text) | |
| Validity Period | Required (p.2 text) | The figure formula uses a timestamp T<sub>1</sub>, T<sub>2</sub> instead (see OQ-09) |
| Serial Number | Required (p.2 text) | |
| CA Digital Signature | Required (p.2 text) | |
| Version | Optional | Allowed by OPT-001 |
| Signature Algorithm ID | Optional | Allowed by OPT-001; needed in practice to know how to verify (see OQ-04) |
| Issuer (CA) X.500 Name | Optional | Allowed by OPT-001 |
| Issuer Unique ID | Optional | Allowed by OPT-001 |
| Subject Unique ID | Optional | Allowed by OPT-001 |
| Extension | Optional | Allowed by OPT-001 |

Whether the certificate is a real X.509 (DER) object or a simplified custom structure is open (OQ-04).

## 5. Network requirements

| Kind | Statement |
|---|---|
| Written in the PDF | The three entities run on three laptops (REQ-003). Socket programming in C# is "advised", any language may be used (OPT-002). |
| Implied by the PDF | Because the entities run on different laptops and exchange the messages of the three figures, they must communicate over a network. The PDF does not name a transport protocol. |
| Team decision | TCP sockets, JSON messages with length-prefixed framing, configurable IP addresses and ports (DEC-003, DEC-007). |

## 6. GUI requirements

| Kind | Statement |
|---|---|
| Written in the PDF | The project must contain a GUI (REQ-001). |
| Not written in the PDF | What the GUI must show or allow. |
| Team decision | PySide6 (DEC-002). The planned content is in the roadmap, Stage 8. |

## 7. Presentation requirements

Written in the PDF: three laptops (REQ-003), presentation in front of the class in the last week of the
semester (REQ-021), understand all the code (REQ-023).

Not written in the PDF: duration, slides, a written report, a demonstration script.

## 8. Submission requirements

Written in the PDF: every group member uploads the same project code to LMS (OYS) (REQ-022).

Not written in the PDF: the deadline, the file format, whether tests and documentation are part of the
upload.

## 9. Optional features

### 9.1 Allowed by the PDF

| ID | Feature | Source |
|---|---|---|
| OPT-001 | Add other certificate fields besides the required ones. | p.2 "You can add other fields if you want." |
| OPT-002 | Use any programming language. Socket programming in C# is advised, not required. | p.1 |

### 9.2 Course context (informational)

| ID | Statement | Source |
|---|---|---|
| INF-001 | Students may work in groups of 1 to 4. | p.3 note 1 |
| INF-002 | The term project is mandatory and is at least 10% of the course grade. | p.3 note 3 |
| INF-003 | Generative AI may be used to write the project. | p.3 note 4 |

### 9.3 Team extension that the PDF does not mention

| ID | Feature |
|---|---|
| DEC-015 | Encrypted messaging between the clients using Ks. This is not in the PDF. It is optional and starts only after Protocol 3 works (roadmap Stage 9). |

## 10. What the PDF does not say

These items must not be treated as mandatory. They are decisions or questions.

- Key sizes, cipher modes, hash functions and padding schemes.
- How the CA authenticates a client and how a client learns the CA public key.
- The format of certificates and messages, the identifier format and the nonce length.
- The function f in Protocol 3.
- The behaviour when verification fails.
- What the GUI contains, the presentation duration, the deadline and the upload format.
- Anything about confidentiality of messages after Ks is established.

## 11. Team technology choices compared with the PDF

| ID | Choice | Compared with the PDF | Result |
|---|---|---|---|
| DEC-001 | Python 3.12 (3.11 is installed and used, see OQ-11) | Any language is allowed (OPT-002). | Compatible |
| DEC-002 | PySide6 GUI | A GUI is required, no toolkit is named (REQ-001). | Compatible |
| DEC-003 | TCP sockets | Sockets are advised (p.1). | Compatible |
| DEC-004 | `cryptography` library | The PDF names no library. | Compatible |
| DEC-005 | RSA-2048 with RSA-OAEP for encryption | The PDF asks the team to choose the cryptosystem and names RSA as an example (REQ-018, REQ-019). | Compatible. OAEP has a size limit that affects message 4 (OQ-03). |
| DEC-006 | RSA-PSS for signatures | The figures write "encrypt with a private key" (REQ-011, message 4). RSA-PSS is the modern signature operation but does not recover the hash. | Same purpose, different mechanism. Needs approval (OQ-02). |
| DEC-007 | JSON messages | The PDF names no format. | Compatible |
| DEC-008 | AES-256-GCM | The PDF writes E(Km, ...) and E(Ks, ...) without naming a cipher. | Compatible |
| DEC-009 | SHA-256 | The figure needs a hash function H and names none. | Compatible |
| DEC-010 | Simplified X.509 | REQ-009 and REQ-010. | Compatible. Implemented as real X.509 with a minimal set of fields (OQ-04). |
| DEC-011 | `secrets` and system randomness | Nonces and keys need unpredictable values. | Compatible |
| DEC-012 | pytest | Not addressed. | Compatible |
| DEC-013 | Ruff | Not addressed. | Compatible |
| DEC-014 | Git and GitHub | Group members must submit the same code (REQ-022). | Compatible |

## 12. Traceability to the roadmap

| Roadmap stage | Requirements covered |
|---|---|
| Stage 2 | REQ-018, REQ-019, REQ-020 |
| Stage 3 | REQ-003 (network part), REQ-020 (message format) |
| Stage 4 | REQ-002 (CA part), REQ-004, REQ-009, REQ-010, REQ-011 |
| Stage 5 | REQ-002 (client part), REQ-005 to REQ-008, REQ-012, REQ-013 |
| Stage 6 | REQ-014, REQ-015 |
| Stage 7 | REQ-016, REQ-017 |
| Stage 8 | REQ-001 |
| Stage 11 | REQ-003 |
| Stage 12 | REQ-021, REQ-022, REQ-023 |
