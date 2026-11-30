# Stage 1 Report: Project Analysis and Environment Setup

**Status:** COMPLETED. All automated checks passed and the repository owner approved the stage.

Machine-specific paths are shortened to `<project>` in the outputs below.

## 1. Repository and Git state

| Item | Result |
|---|---|
| Git | `git version 2.54.0 (Apple Git-157)` |
| Access | `git ls-remote` worked and returned no references |
| Target directory | `~/Desktop/network_project` did not exist before the clone |
| Clone | `git clone` succeeded with the warning "You appear to have cloned an empty repository" |
| Remote | `origin` is `https://github.com/elifebrarkavak/network_project.git` (fetch and push) |
| Branch | `main`, no commits, no other branches |
| Existing content | None. The repository was empty, so there was nothing to preserve. |
| Branch choice | The owner chose to keep the work on `main`. |
| Commits, pushes | None. All files are untracked. Git identity and credentials were not touched or shown. |

## 2. Requirements extracted from the PDF

The English PDF (3 pages) is the reference. Every page was rendered and read as an image, the text was
extracted, and the arrow directions of the three protocol figures were checked in enlarged crops. The
Turkish translation has the same text and the same figures.

Full list: [PROJECT_REQUIREMENTS.md](../PROJECT_REQUIREMENTS.md).

| Category | Count | Content |
|---|---|---|
| Mandatory (`REQ`) | 23 | GUI, three entities, three laptops; Protocol 1 (10); Protocol 2 (2); Protocol 3 (2); decisions left to the team (3); presentation and submission (3) |
| Optional (`OPT`) | 2 | Extra certificate fields; any programming language |
| Informational (`INF`) | 3 | Groups of 1 to 4, at least 10% of the grade, generative AI allowed |
| Team decisions (`DEC`) | 15 | The technology table of the task, and the optional encrypted messaging |

The technology choices were compared with the PDF. All are compatible. Two need approval because the PDF
draws something different: RSA-PSS instead of "encrypt the hash with the private key" (DEC-006), and the
size of RSA-OAEP against message 4 (DEC-005).

## 3. Protocol ambiguities in the PDF

Full list: [OPEN_QUESTIONS.md](../OPEN_QUESTIONS.md) (12 findings, 15 open questions). None is decided.

- **Km and Ks:** message 4 of Protocol 2 carries K<sub>s</sub>, but the section is about Km and Protocol 3
  uses Ks for another key (OQ-01).
- **Private-key encryption:** E(PR, ...) is a signature in textbook notation. The certificate formula
  encrypts the content while the drawing below signs a hash (OQ-02).
- **RSA size limit:** RSA-2048 with OAEP and SHA-256 takes at most 190 bytes. Message 4 needs 256 bytes
  (one RSA block) or 288 bytes (Km and a PSS signature) (OQ-03). Four options are in
  [PROTOCOL_SPECIFICATION.md](../PROTOCOL_SPECIFICATION.md) section 5.
- **Key establishment:** the text says "derive together", the figures show that one side chooses the key
  (OQ-08).
- **Missing in the PDF:** how clients learn the CA public key (OQ-05), how the CA checks a requester
  (OQ-06), the function f (OQ-07), the certificate format (OQ-04), and the timestamp against validity
  period (OQ-09).
- **Typo in the PDF:** the description of Client 2 says "with Client 2" (F-01).

## 4. Project structure

```text
apps/  (certificate_authority, client_a, client_b)
core/  (cryptography, certificates, networking, protocols)
ui/    (common, certificate_authority, client)
config/  scripts/  tests/(unit, integration)  docs/(stages)
```

This is the proposed structure, unchanged. Every package has an empty `__init__.py` and no code. The
additions are `.gitattributes`, `config/settings.example.toml`, `tests/conftest.py` and
`tests/integration/.gitkeep`. The package name `core/cryptography` equals the library name. It is kept as
proposed, a test guards against shadowing, and renaming it is open (OQ-12).

## 5. Files created

37 files, all untracked.

| Group | Files |
|---|---|
| Root | `.env.example`, `.gitattributes`, `.gitignore`, `README.md`, `pyproject.toml`, `requirements.txt`, `requirements-dev.txt` |
| Configuration | `config/settings.example.toml` |
| Scripts | `scripts/check_environment.py` |
| Documentation | `docs/PROJECT_REQUIREMENTS.md`, `ARCHITECTURE.md`, `DEVELOPMENT_ROADMAP.md`, `PROTOCOL_SPECIFICATION.md`, `SECURITY_REQUIREMENTS.md`, `OPEN_QUESTIONS.md`, `docs/stages/STAGE_01_REPORT.md` |
| Tests | `tests/conftest.py`, six files in `tests/unit/`, `tests/integration/.gitkeep` |
| Packages | 13 empty `__init__.py` files |

The virtual environment `.venv/` was created but is ignored by Git.

## 6. Python and virtual environment

| Item | Value |
|---|---|
| Found on the computer | Python 3.11.17 (Homebrew, arm64) and the system Python 3.9.6. Python 3.12 is not installed. |
| Used | Python 3.11.17, built for arm64 |
| Why | The task allows a compatible version and forbids needless installs. All dependencies work with 3.11. Open as OQ-11. |
| Virtual environment | `.venv/` inside the project |
| pip | 26.2.1 inside `.venv` |
| Global changes | None. No `sudo`, no Homebrew action, no global package. |

## 7. Installed libraries and versions

Runtime (`requirements.txt`): `cryptography==50.0.2`, `PySide6==6.12.0`, and their dependencies `cffi==2.1.1`,
`pycparser==3.12`, `PySide6_Addons==6.12.0`, `PySide6_Essentials==6.12.0`, `PySide6_Pdf==6.12.0.140`,
`PySide6_WebEngine==6.12.0.140`, `shiboken6==6.12.0`.

Development (`requirements-dev.txt`, includes the runtime file): `pytest==9.2.0`, `pytest-cov==7.1.0`,
`ruff==0.17.6`, and `coverage==7.18.0`, `iniconfig==2.3.1`, `packaging==26.4`, `pluggy==1.7.0`,
`Pygments==2.21.0`.

A test compares every pin with the installed version.

## 8. Test results

Real output of the final run.

**`python scripts/check_environment.py`**: exit code 0.

```text
[WARNING] Python version: 3.11.17 is supported, 3.12 is preferred
[PASS   ] Operating system: macOS 27.2.1
[PASS   ] CPU architecture: arm64
[PASS   ] Virtual environment: <project>/.venv
[PASS   ] PySide6: 6.12.0, PySide6.QtCore imported
[PASS   ] cryptography: 50.0.2, cryptography.hazmat.primitives.asymmetric.rsa imported
[PASS   ] pytest: 9.2.0, pytest imported
[PASS   ] Ruff: ruff 0.17.6
[PASS   ] TCP sockets: loopback listen and connect worked
[PASS   ] Git: git version 2.54.0 (Apple Git-157)
[PASS   ] Project directories: all 20 present
[PASS   ] Project files: all 14 present

Summary: 11 PASS, 1 WARNING, 0 FAIL
```

| Command | Result |
|---|---|
| `python -m pytest -v` | `84 passed in 0.39s` |
| `python -m pip check` | `No broken requirements found.` |
| `python -m ruff check .` | `All checks passed!` |
| `python -m ruff format --check .` | `29 files already formatted` |
| `git status` | Branch `main`, no commits, 14 untracked entries, nothing staged |
| `git diff --check` | No output, exit code 0 |

Tests per file: `test_check_environment.py` 21, `test_documentation.py` 14, `test_imports.py` 14,
`test_repository_hygiene.py` 22, `test_development_configuration.py` 8, `test_project_structure.py` 5.

Additional checks:

- `git diff --check` does not look at untracked files. A separate whitespace scan with
  `git diff --no-index --check` over all 37 files found no problems.
- Run with the system Python 3.9.6, the script prints `FAIL` for the Python version and for the missing
  libraries and exits with code 1. It does not crash.
- The private-key scan test was checked by adding a temporary file with a key header: the test failed.
  After the file was removed it passed.
- Ruff rule S311 reports use of the `random` module with the project configuration.

## 9. Security checks

| Check | Result |
|---|---|
| No key was generated | Yes. No cryptographic operation exists in the code. |
| `.gitignore` | Ignores `.env`, `config/settings.toml`, `/runtime/`, `/secrets/`, `/keys/`, private key files, Master and Session Key records, logs and caches. Source files such as `master_key.py` stay tracked. Public certificates are not ignored by extension. |
| Ignore rules tested | 13 sensitive paths are ignored and 8 source or public paths are not, tested with `git check-ignore`. |
| Private key scan | A test scans every file Git would commit for PEM private-key headers. None found. |
| Environment script | Read-only. The only network action is a listen and connect on `127.0.0.1`. No external host. |
| Credentials | No authentication data was read, shown or changed. |
| Ruff | Includes the security rules (`S`). |

Future measures (pre-commit secret scanner, GitHub push protection) are in
[SECURITY_REQUIREMENTS.md](../SECURITY_REQUIREMENTS.md) section 14.

## 10. Problems and solutions

| Problem | Solution |
|---|---|
| The PDF was not attached to the chat | Found in `~/Downloads` (an English and a Turkish file). The owner pointed to the English one, which is the reference. |
| `pdftoppm` is not installed | Pages were rendered with the macOS PDFKit through a small Swift program kept outside the project. Nothing was installed. |
| Python 3.12 is not installed | Used 3.11.17 and recorded it as OQ-11. |
| The first `.gitignore` rule `*master_key*` would also hide `core/protocols/master_key.py` | Added exceptions for `.py` and `.md`, anchored directory rules at the root, and added tests. |
| Ruff S105 reported `PASS = "PASS"` as a hard-coded password | The enum uses `auto()`. The name is printed with `.name`. |
| A documentation test failed: the traceability table repeated three requirement IDs as row starts | The table was reorganised by stage. The documents had no real duplicate. |
| The script crashed under Python 3.9 on annotation syntax | Added `from __future__ import annotations`. Checked with Python 3.9.6. |
| The script printed the Darwin kernel version as the macOS version | It now uses `platform.mac_ver()`. |
| PySide6 6.12 also installs `PySide6_Pdf` and `PySide6_WebEngine` | Pinned as they are. The download is large but harmless. |

## 11. Acceptance criteria

| # | Criterion | Result | Evidence |
|---|---|---|---|
| 1 | Repository cloned to the Desktop | PASS | `git clone` finished; `~/Desktop/network_project/.git` exists |
| 2 | Remote origin verified | PASS | `git remote -v` |
| 3 | Existing content examined and preserved | PASS | The repository was empty: no references, no commits, no branches |
| 4 | All pages of the PDF examined | PASS | 3 of 3 pages rendered and read, text extracted, figures enlarged, translation compared |
| 5 | Mandatory and optional requirements documented | PASS | PROJECT_REQUIREMENTS.md: 23 REQ, 2 OPT, 3 INF, 15 DEC |
| 6 | Original message flows of the three protocols documented | PASS | PROTOCOL_SPECIFICATION.md, Part A of sections 2 to 4, with diagrams |
| 7 | Ambiguities and risks recorded | PASS | OPEN_QUESTIONS.md: 12 findings, 15 questions |
| 8 | Folder structure created | PASS | `test_project_structure.py`, `test_imports.py` |
| 9 | Virtual environment created | PASS | `.venv` with Python 3.11.17. Note: not 3.12 (OQ-11). |
| 10 | Dependencies installed | PASS | `pip check`: no broken requirements |
| 11 | Dependency versions recorded | PASS | `requirements*.txt`, checked against the environment by a test |
| 12 | Gitignore security rules | PASS | `.gitignore` and 22 hygiene tests |
| 13 | Architecture documented | PASS | ARCHITECTURE.md with two Mermaid diagrams |
| 14 | Roadmap prepared | PASS | DEVELOPMENT_ROADMAP.md, 12 stages, 9 fields each |
| 15 | Environment check script created | PASS | `scripts/check_environment.py`, 21 tests |
| 16 | Initial tests passed | PASS | 84 passed |
| 17 | Ruff checks performed | PASS | `ruff check` and `ruff format --check` |
| 18 | pip dependency check performed | PASS | `No broken requirements found.` |
| 19 | macOS and Windows compatibility planned | PASS | ARCHITECTURE.md section 7. Only macOS arm64 is tested. Windows is planned, not tested. |
| 20 | Stage 1 report created | PASS | This file |
| 21 | No later-stage implementation | PASS | Packages contain only empty `__init__.py`; no key, network, certificate or GUI code |
| 22 | No commit or push | PASS | `git status`: no commits, everything untracked |

## 12. What the owner must verify manually

1. Read [PROJECT_REQUIREMENTS.md](../PROJECT_REQUIREMENTS.md) against the PDF, especially REQ-011 to
   REQ-013 and REQ-015, which come from figures.
2. Read [OPEN_QUESTIONS.md](../OPEN_QUESTIONS.md). Decide or forward OQ-01, OQ-02, OQ-03, OQ-08 and OQ-13
   to the instructor. Decide OQ-11 (Python 3.12) and OQ-12 (package name).
3. In a new terminal run the checks yourself:
   `source .venv/bin/activate && python scripts/check_environment.py && python -m pytest`.
4. In VS Code, select `.venv/bin/python` as the interpreter.
5. Check the files with `git status` before the first commit. Commit and push only when you decide.
6. In the GitHub repository settings, consider turning on secret scanning and push protection.
7. On a Windows laptop, follow the README setup and run the same checks. This was not tested.
8. If everything is acceptable, approve the stage so that it can be marked `COMPLETED`.

## 13. Suggestions for Stage 2

- Settle OQ-12 (rename `core/cryptography` or not), OQ-02 and OQ-14 first. They change the shape of the
  first modules.
- Build only the primitives: RSA-2048 key generation and serialization, RSA-OAEP, RSA-PSS, AES-256-GCM,
  SHA-256 and random values. No protocol logic and no networking.
- Write the negative tests together with the code: tampered ciphertext, wrong key, wrong signature and
  the 190-byte OAEP limit.
- Do not save any key to disk until the storage decision (OQ-14) is made.
- Do not start Stage 2 until this stage is approved.
