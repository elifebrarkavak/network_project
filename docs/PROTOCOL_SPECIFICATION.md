# Protocol Specification

This document describes the three protocols of the instructor's PDF and how they are implemented.

How to read it:

- **Part A** (sections 2.1, 3.1, 4.1) is a transcription of the PDF figures on p.2 and p.3. Nothing is
  changed.
- **Part B** (sections 2.2, 3.2, 4.2, 5, 6, 6a) describes the implementation, with modern adaptations.
  Every adaptation is a working design of the team, **not approved by the instructor**. The protocols of
  the PDF are not replaced by TLS, Diffie-Hellman or any other protocol.

## 1. Notation

| Symbol | Meaning |
|---|---|
| A, B | Client 1 (Initiator A) and Client 2 (Responder B) |
| CA | Certificate Authority |
| PU<sub>x</sub>, PR<sub>x</sub> | Public key and private key of x. PU<sub>auth</sub> and PR<sub>auth</sub> belong to the CA. |
| E(K, M) | Encryption of M with key K |
| ‖ | Concatenation |
| ID<sub>x</sub> | Identity of x |
| T<sub>1</sub>, T<sub>2</sub> | Timestamps used in the certificate formulas |
| N<sub>1</sub>, N<sub>2</sub> | Nonces. N<sub>1</sub> is chosen by A, N<sub>2</sub> by B. |
| C<sub>A</sub>, C<sub>B</sub> | Certificates of A and B |
| Km | Symmetric master key |
| Ks | Symmetric session key |
| f | A function applied to a nonce. The PDF does not define it. |

The mapping Client 1 = A and Client 2 = B is an assumption (OQ-10).

## 2. Protocol 1: obtaining and exchanging public key certificates

Source: p.2.

### 2.1 Part A: original protocol

**Preconditions**

- The CA has a key pair. A and B each have a key pair.
- A and B know PU<sub>auth</sub> (how they learn it is open, OQ-05).
- A and B can reach the CA and each other.

**Messages**

The numbers (1) and (2) are in the figure. R1 to R4 are labels used only in this document.

| No. | From to | Content | Key used | Purpose |
|---|---|---|---|---|
| R1 | A to CA | PU<sub>a</sub> | None | A requests a certificate |
| R2 | CA to A | C<sub>A</sub> = E(PR<sub>auth</sub>, [T<sub>1</sub> ‖ ID<sub>A</sub> ‖ PU<sub>a</sub>]) | PR<sub>auth</sub> | Certificate of A |
| R3 | B to CA | PU<sub>b</sub> | None | B requests a certificate |
| R4 | CA to B | C<sub>B</sub> = E(PR<sub>auth</sub>, [T<sub>2</sub> ‖ ID<sub>B</sub> ‖ PU<sub>b</sub>]) | PR<sub>auth</sub> | Certificate of B |
| (1) | A to B | C<sub>A</sub> | None | A shows its certificate |
| (2) | B to A | C<sub>B</sub> | None | B shows its certificate |

```mermaid
sequenceDiagram
    participant A as Client 1 (A)
    participant CA as Certificate Authority
    participant B as Client 2 (B)
    A->>CA: R1 PU_a
    CA->>A: R2 C_A = E(PR_auth, [T1 || ID_A || PU_a])
    B->>CA: R3 PU_b
    CA->>B: R4 C_B = E(PR_auth, [T2 || ID_B || PU_b])
    A->>B: (1) C_A
    B->>A: (2) C_B
```

**Certificate creation and verification (figure on p.2)**

| Step | Who | Operation |
|---|---|---|
| 1 | CA | Take the unsigned certificate: ID information, public key, CA information |
| 2 | CA | Compute its hash code with H |
| 3 | CA | Encrypt the hash code with the CA's private key. The result is the signature. |
| 4 | CA | Attach the signature to the certificate. This is the signed certificate. |
| 5 | Receiver | Compute the hash code of the unsigned part with H |
| 6 | Receiver | Decrypt the signature with the CA's public key to recover a hash code |
| 7 | Receiver | Compare the two hash codes. If they are equal, the certificate and the public key in it are accepted. |

**Checks that the required fields suggest but the figure does not draw.** They are not in the PDF and
need approval: the current time is inside the validity period; the Subject ID is the expected peer; the
serial number is plausible; the algorithm ID is the expected one.

**Expected result**

A holds C<sub>B</sub> and trusts PU<sub>b</sub>. B holds C<sub>A</sub> and trusts PU<sub>a</sub>.

**Inconsistencies in this figure**

- The formula encrypts the whole content [T ‖ ID ‖ PU] with PR<sub>auth</sub>, but the certificate drawing
  below it signs only a hash and keeps the content readable (OQ-02, OQ-09).
- The formula contains a timestamp T. The field list asks for a Validity Period and a Serial Number.
- The figure does not say how the CA checks that the requester really is A (OQ-06).

### 2.2 Part B: implementation (Stages 4 and 5, not approved by the instructor)

| Original element | Implementation |
|---|---|
| Hash H | SHA-256 |
| Encrypt the hash with PR<sub>auth</sub> | RSA-PSS signature (SHA-256), made by the X.509 signing API of the `cryptography` library (implemented in Stage 4). The receiver verifies it. It does not "decrypt to recover the hash" (OQ-02). |
| Unsigned certificate | A real X.509 certificate with Subject ID (common name), public key, validity period, serial number and issuer (implemented in Stage 4, OQ-04) |
| Request to the CA (R1, R3) | A PKCS #10 request that carries PU and a signature made with PR, so the CA knows that the sender owns the key (OQ-06) |
| T<sub>1</sub>, T<sub>2</sub> | Mapped to the start of the validity period (OQ-09) |
| Verification | Signature check over the TBS bytes, then the checks listed in 2.1 (implemented in Stage 5) |
| Messages (1) and (2) | One message type, CERTIFICATE_EXCHANGE. B verifies certificate A and only then sends certificate B. The exchange does not prove that the sender owns the private key (implemented in Stage 5). |

## 3. Protocol 2: obtaining the symmetric master key Km using public keys

Source: p.3, section 2.

### 3.1 Part A: original protocol

**Preconditions**

Protocol 1 finished successfully. A holds a trusted PU<sub>b</sub> and B holds a trusted PU<sub>a</sub>.
A and B each hold their own private key.

**Messages**

| No. | From to | Content as drawn | Key used | Nonce or value |
|---|---|---|---|---|
| (1) | A to B | E(PU<sub>b</sub>, [N<sub>1</sub> ‖ ID<sub>A</sub>]) | PU<sub>b</sub> | N<sub>1</sub> from A |
| (2) | B to A | E(PU<sub>a</sub>, [N<sub>1</sub> ‖ N<sub>2</sub>]) | PU<sub>a</sub> | N<sub>2</sub> from B |
| (3) | A to B | E(PU<sub>b</sub>, N<sub>2</sub>) | PU<sub>b</sub> | N<sub>2</sub> returned |
| (4) | A to B | E(PU<sub>b</sub>, E(PR<sub>a</sub>, K<sub>s</sub>)) | PR<sub>a</sub> inside, PU<sub>b</sub> outside | The key. Named K<sub>s</sub> in the figure. |

The key in message 4 is the master key Km: the section is titled "master key Km" and Protocol 3 uses a
different Ks. This document writes Km (OQ-01). The key is chosen by A.

```mermaid
sequenceDiagram
    participant A as Client 1 (Initiator A)
    participant B as Client 2 (Responder B)
    A->>B: (1) E(PU_b, [N1 || ID_A])
    B->>A: (2) E(PU_a, [N1 || N2])
    A->>B: (3) E(PU_b, N2)
    A->>B: (4) E(PU_b, E(PR_a, Km))
```

**Verification operations implied by the figure**

The PDF draws only the messages. These checks are what the nonces are for.

| After | Who | Operation | What it proves |
|---|---|---|---|
| (1) | B | Decrypt with PR<sub>b</sub>. Take N<sub>1</sub> and ID<sub>A</sub>. ID<sub>A</sub> should be the owner of the certificate B already verified. | Message was meant for B |
| (2) | A | Decrypt with PR<sub>a</sub>. N<sub>1</sub> must equal the N<sub>1</sub> A sent. | B could read (1), so B holds PR<sub>b</sub>. The reply is fresh. |
| (3) | B | Decrypt with PR<sub>b</sub>. N<sub>2</sub> must equal the N<sub>2</sub> B sent. | A could read (2), so A holds PR<sub>a</sub> |
| (4) | B | Decrypt with PR<sub>b</sub>, then apply PU<sub>a</sub> to the result to obtain Km | Only A could have produced it, and only B can read it |

**Expected result**

A and B share Km. Nobody else can read it. B has evidence that A produced it.

### 3.2 Part B: implementation (Stage 6, working design, not approved by the instructor)

| Original element | Implementation |
|---|---|
| E(PU, M) | RSA-OAEP with SHA-256 and MGF1(SHA-256), empty label (DEC-005). The plaintext is raw bytes: N<sub>1</sub> ‖ ID<sub>A</sub>, N<sub>1</sub> ‖ N<sub>2</sub> ‖ ID<sub>B</sub>, N<sub>2</sub>. Each ciphertext is 256 bytes. |
| ID<sub>B</sub> in message 2 | **Added** (security adaptation). A checks N<sub>1</sub> and that ID<sub>B</sub> is the expected peer. |
| N<sub>1</sub>, N<sub>2</sub>, Km | 32 random bytes each from the `secrets` module. New for every handshake. A creates Km. |
| E(PR<sub>a</sub>, Km) and the size problem (OQ-03) | **Hybrid adaptation.** A signs Km and the context with RSA-PSS. Km ‖ signature (288 bytes) is encrypted with AES-256-GCM under a one-time key Kt (32 random bytes, independent of Km). Kt is wrapped with RSA-OAEP under PU<sub>b</sub>. Message 4 = {wrapped_key, ciphertext}. |
| Signed context | Length-prefixed fields: protocol identifier `NETSEC-MASTER-KEY`, version, purpose, ID<sub>A</sub>, ID<sub>B</sub>, N<sub>1</sub>, N<sub>2</sub>, SHA-256 fingerprints of PU<sub>a</sub> and PU<sub>b</sub>, then Km. |
| AES-GCM associated data | The same fields without Km, with another purpose label (so message 4 of another session fails). |
| Km or Ks in message 4 | Read as Km (OQ-01, working assumption). |
| Messages | `MASTER_KEY_1` to `MASTER_KEY_4`, sent on the connection of the certificate exchange. There is no fifth message. |

**States.** A: READY, NONCE_SENT, CHALLENGE_ANSWERED, KEY_SENT. B: READY, CHALLENGE_SENT, CHALLENGE_VERIFIED, KEY_ACCEPTED. Any error gives FAILED, drops the values of the handshake and closes the connection. B accepts Km only when decryption, the GCM tag and associated data, the length, the signature and the context are valid. KEY_SENT does not prove that B accepted the key. Explicit key confirmation is left to Stage 7.

## 4. Protocol 3: obtaining the symmetric session key Ks using Km

Source: p.3, section 3.

### 4.1 Part A: original protocol

**Preconditions**

Protocol 2 finished. A and B hold the same Km.

**Messages**

| No. | From to | Content as drawn | Key used | Nonce or value |
|---|---|---|---|---|
| (1) | A to B | ID<sub>A</sub> ‖ N<sub>1</sub> | None (clear) | N<sub>1</sub> from A |
| (2) | B to A | E(Km, [Ks ‖ ID<sub>A</sub> ‖ ID<sub>B</sub> ‖ f(N<sub>1</sub>) ‖ N<sub>2</sub>]) | Km | Ks chosen by B, N<sub>2</sub> from B |
| (3) | A to B | E(Ks, f(N<sub>2</sub>)) | Ks | f(N<sub>2</sub>) |

```mermaid
sequenceDiagram
    participant A as Client 1 (Initiator A)
    participant B as Client 2 (Responder B)
    A->>B: (1) ID_A || N1
    B->>A: (2) E(Km, [Ks || ID_A || ID_B || f(N1) || N2])
    A->>B: (3) E(Ks, f(N2))
```

**Verification operations implied by the figure**

| After | Who | Operation | What it proves |
|---|---|---|---|
| (1) | B | Remember ID<sub>A</sub> and N<sub>1</sub>. Choose Ks and N<sub>2</sub>. | |
| (2) | A | Decrypt with Km. ID<sub>A</sub> must be A. ID<sub>B</sub> must be the expected peer. f(N<sub>1</sub>) must equal f applied to A's own N<sub>1</sub>. Take Ks and N<sub>2</sub>. | B knows Km and the reply is fresh |
| (3) | B | Decrypt with Ks. The value must equal f(N<sub>2</sub>). | A obtained Ks, so A knows Km |

**Expected result**

A and B share a fresh Ks and both know that the other holds it. The PDF text says the clients derive the
key "together", but the figure shows that B chooses Ks (OQ-08).

### 4.2 Part B: implementation (Stage 7, working design, not approved by the instructor)

| Original element | Implementation |
|---|---|
| Messages | `SESSION_KEY_REQUEST`, `SESSION_KEY_RESPONSE`, `SESSION_KEY_CONFIRMATION`, on the connection of Protocols 1 and 2. Three messages, no fourth. |
| (1) ID<sub>A</sub> ‖ N<sub>1</sub> | JSON fields `initiator_id` and `nonce` (Base64), in clear text as in the PDF. B checks the identity, the size of N<sub>1</sub> and ties the request to the Master Key handshake of this connection. |
| E(Km, M) and E(Ks, M) | AES-256-GCM, fresh random 96-bit nonce per message, wire format nonce ‖ ciphertext ‖ tag, Base64 in `ciphertext`. |
| Fields joined by ‖ in (2) | Length-prefixed fields (`encoding.py`): Ks, ID<sub>A</sub>, ID<sub>B</sub>, f(N<sub>1</sub>), N<sub>2</sub>. |
| Associated data | Protocol identifier `NETSEC-SESSION-KEY`, version, message (`message-2` or `message-3`), direction, ID<sub>A</sub>, ID<sub>B</sub>, the digest of the Master Key handshake (identities, key fingerprints and nonces, not Km) and the nonces both sides know: N<sub>1</sub> for message 2 (A does not know N<sub>2</sub> yet), N<sub>1</sub> and N<sub>2</sub> for message 3. |
| f | f(N) = SHA-256(N), 32 bytes (OQ-07). |
| N<sub>1</sub>, N<sub>2</sub>, Ks | New 32 random bytes each from the `secrets` module. Ks is chosen by B, is independent of Km and is rejected by A if it equals Km. The nonces of Protocol 2 are not reused. |

**States.** A: READY, REQUEST_SENT, KEY_RECEIVED (message 2 verified: B holds Km), CONFIRMATION_SENT. B: READY, KEY_SENT, KEY_ACCEPTED (message 3 verified: A holds Ks). The protocol starts only from a finished Master Key handshake (A: KEY_SENT, B: KEY_ACCEPTED) of the same connection. Any error gives FAILED, drops the values and closes the connection. CONFIRMATION_SENT does not prove that B accepted Ks. The keys of one connection are kept together in one `EstablishedKeys` object.

## 5. RSA size analysis

RSA-2048 with RSA-OAEP and SHA-256 can encrypt at most 256 - 2 × 32 - 2 = **190 bytes**.
These are raw byte counts. A text encoding such as JSON with base64 adds overhead, so the limit must be
checked on the final encoded payload.

| Message | Payload | Raw size | Fits in 190 bytes? |
|---|---|---|---|
| Protocol 2 (1) | N<sub>1</sub> ‖ ID<sub>A</sub> | 32 + length of ID<sub>A</sub> | Yes, if ID<sub>A</sub> is short. The identity length needs a limit (OQ-15). |
| Protocol 2 (2) | N<sub>1</sub> ‖ N<sub>2</sub> | 64 | Yes |
| Protocol 2 (3) | N<sub>2</sub> | 32 | Yes |
| Protocol 2 (4), literal | E(PR<sub>a</sub>, Km): one RSA block | 256 | **No** |
| Protocol 2 (4), Km with a PSS signature | Km ‖ signature = 32 + 256 | 288 | **No** |
| Certificate signature | Hash only | 32 | Not applicable: only the hash is signed |

A certificate formula that encrypted the whole content with the private key would also not fit, because
an RSA-2048 public key alone is about 294 bytes in DER form. The figure on p.2 signs a hash, so this is
not a problem there.

Options for message 4 (OQ-03). Option 2 is implemented in Stage 6 as a working design (not approved by the instructor).

| Option | Description | Remark |
|---|---|---|
| 1 | Encrypt, then sign: OAEP(PU<sub>b</sub>, Km) and PSS(PR<sub>a</sub>, ciphertext ‖ N<sub>1</sub> ‖ N<sub>2</sub> ‖ ID<sub>A</sub> ‖ ID<sub>B</sub>) | Every operation fits. The signature also binds the key to this session. The nesting order differs from the PDF. |
| 2 | Hybrid: sign Km with PSS, encrypt Km ‖ signature with a one-time AES-GCM key, wrap that one-time key with OAEP | Closest to E(PU<sub>b</sub>, E(PR<sub>a</sub>, Km)). Adds one extra key. |
| 3 | Split the 288 bytes into two OAEP blocks | Not recommended. The blocks are not bound to each other. |
| 4 | Use a 4096-bit key for B (capacity 446 bytes) | Fits, but is slower and only moves the limit. |

## 6. Dependencies between the protocols

```mermaid
flowchart LR
    P1["Protocol 1: certificates"] --> P2["Protocol 2: Km"]
    P2 --> P3["Protocol 3: Ks"]
    P3 -.-> M["Encrypted messaging (optional extension)"]
```

| Protocol | Needs | Gives |
|---|---|---|
| 1 | Key pairs, the CA public key | A verified certificate of the peer, so a trusted peer public key |
| 2 | The trusted peer public key from Protocol 1 | Km |
| 3 | Km from Protocol 2 | Ks |
| Messaging | Ks from Protocol 3 | Not part of the PDF |

## 6a. Secure messaging (extension, Stage 9, not in the PDF)

After Protocol 3 the clients may send text messages on the same connection. The three protocols are not
changed. Working design, approved by the owner, not part of the PDF and not confirmed by the instructor.

| Element | Implementation |
|---|---|
| Keys | HKDF-SHA256 over Ks gives one key per direction (A to B, B to A). Salt: the digest of the Master Key handshake. Info: application, version, purpose, direction, ID<sub>A</sub>, ID<sub>B</sub>. Ks is never used directly. |
| Messages | `SECURE_SESSION_READY` (B to A, sequence 0, sent after B accepted Ks: A then knows that B accepted it), `SECURE_MESSAGE`, `SECURE_SESSION_CLOSE` (authenticated end). Fields: `sequence` and `ciphertext` (Base64 of nonce ‖ ciphertext ‖ tag). |
| Encryption | AES-256-GCM, UTF-8 text of 1 to 4096 bytes, no empty message. Associated data: application, version, session context, sender, recipient, message type, sequence number. |
| Counters and nonces | One counter per direction from 0. A message with another sequence number is rejected. New random 96-bit nonce per message; the sender draws again on a repeat, the receiver rejects a repeated nonce; at most 10 000 messages per direction. |
| Failure | An invalid, replayed, reordered or unauthentic message ends the session: the connection is closed and the keys are dropped. A lost connection ends it too. A new connection runs all protocols again. |
| Not provided | Delivery receipts (a sent message is "Sent", never "Delivered"), forward secrecy, persistent history. |

## 7. Summary of the changes to the PDF

"Not approved" means: not confirmed by the instructor. All are implemented. OQ-08 (key transport or
agreement) and OQ-13 (presentation and submission) are still open.

| PDF element | Implementation | Status | Question |
|---|---|---|---|
| Encrypt a hash with the CA private key | RSA-PSS signature | Not approved | OQ-02 |
| E(PR<sub>a</sub>, K) in message 4 | RSA-PSS signature inside an AES-GCM package wrapped with RSA-OAEP (implemented, Stage 6) | Not approved | OQ-02, OQ-03 |
| K<sub>s</sub> in message 4 | Read as Km (used in Stage 6) | Not approved | OQ-01 |
| ID<sub>B</sub> in message 2 | Added to the encrypted content | Not approved | OQ-03 |
| Oversimplified X.509 | Real X.509 certificates and PKCS #10 requests with the required fields (Stage 4) | Not approved | OQ-04 |
| f | SHA-256(N) (implemented, Stage 7) | Not approved | OQ-07 |
