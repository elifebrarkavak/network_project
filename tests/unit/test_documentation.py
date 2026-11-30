import re

import pytest

STAGE_NAMES = [
    "Project Analysis and Environment Setup",
    "Cryptographic Infrastructure",
    "TCP Networking Infrastructure",
    "Certificate Authority",
    "Certificate Exchange and Verification",
    "Master Key Establishment Protocol",
    "Session Key Establishment Protocol",
    "Graphical User Interface",
    "Encrypted Messaging — Optional Extension",
    "Security and Negative Testing",
    "Three-Computer Integration and Live Testing",
    "Documentation, Presentation and Submission",
]
STAGE_STATUSES = {
    "PLANNED",
    "IN_PROGRESS",
    "READY_FOR_MANUAL_VERIFICATION",
    "COMPLETED",
    "BLOCKED",
}
STAGE_FIELDS = [
    "Status",
    "Objective",
    "Scope",
    "Dependencies",
    "Expected deliverables",
    "Acceptance criteria",
    "Automated tests",
    "Manual verification",
    "Security considerations",
]
OPEN_QUESTION_STATUSES = {"OPEN", "PROPOSED", "DECIDED"}
REQUIRED_OPEN_QUESTION_TOPICS = {
    "Km/Ks naming": r"Km.*Ks",
    "private key encryption": r"private key",
    "RSA size limits": r"OAEP",
    "simplified X.509 format": r"X\.509",
    "CA public key distribution": r"CA public key",
    "client identity checking": r"checks who requests",
    "function f": r"f\(N\)",
}

STAGE_HEADING = re.compile(r"^## Stage (\d+): (.+)$", re.MULTILINE)
STAGE_TABLE_ROW = re.compile(r"^\| (\d+) \| (.+?) \| ([A-Z_]+) \|$", re.MULTILINE)
STATUS_LINE = re.compile(r"^\*\*Status:\*\* (\S+)$", re.MULTILINE)
OPEN_QUESTION_HEADING = re.compile(r"^### (OQ-\d{2}):", re.MULTILINE)
TABLE_DEFINITION = re.compile(r"^\| ((?:REQ|OPT|INF|DEC|SEC)-\d{3}) \|", re.MULTILINE)
REFERENCE = re.compile(r"\b(?:(?:REQ|OPT|INF|DEC|SEC)-\d{3}|OQ-\d{2})\b")
MARKDOWN_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def read(project_root, relative_path):
    return (project_root / relative_path).read_text(encoding="utf-8")


def markdown_files(project_root):
    return [project_root / "README.md", *sorted((project_root / "docs").rglob("*.md"))]


def stage_sections(roadmap):
    matches = list(STAGE_HEADING.finditer(roadmap))
    sections = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(roadmap)
        sections.append((int(match.group(1)), match.group(2), roadmap[match.start() : end]))
    return sections


def test_roadmap_has_the_twelve_stages_in_order(project_root):
    sections = stage_sections(read(project_root, "docs/DEVELOPMENT_ROADMAP.md"))

    assert [number for number, _, _ in sections] == list(range(1, 13))
    assert [name for _, name, _ in sections] == STAGE_NAMES


def test_every_roadmap_stage_has_all_required_fields_and_a_valid_status(project_root):
    sections = stage_sections(read(project_root, "docs/DEVELOPMENT_ROADMAP.md"))

    for number, _, text in sections:
        missing = [field for field in STAGE_FIELDS if f"**{field}:**" not in text]
        assert not missing, f"stage {number} lacks fields: {missing}"
        assert STATUS_LINE.search(text).group(1) in STAGE_STATUSES, f"stage {number} status"


def test_roadmap_summary_table_matches_the_stage_statuses(project_root):
    roadmap = read(project_root, "docs/DEVELOPMENT_ROADMAP.md")
    table = {int(n): (name, status) for n, name, status in STAGE_TABLE_ROW.findall(roadmap)}
    detailed = {
        number: (name, STATUS_LINE.search(text).group(1))
        for number, name, text in stage_sections(roadmap)
    }

    assert table == detailed


def test_requirement_ids_are_unique_and_numbered_without_gaps(project_root):
    text = read(project_root, "docs/PROJECT_REQUIREMENTS.md")
    identifiers = TABLE_DEFINITION.findall(text)

    assert len(identifiers) == len(set(identifiers))
    requirements = sorted(i for i in identifiers if i.startswith("REQ-"))
    assert requirements == [f"REQ-{number:03d}" for number in range(1, len(requirements) + 1)]


def test_open_questions_are_unique_and_have_a_valid_status(project_root):
    text = read(project_root, "docs/OPEN_QUESTIONS.md")
    headings = list(OPEN_QUESTION_HEADING.finditer(text))
    identifiers = [match.group(1) for match in headings]

    assert len(identifiers) == len(set(identifiers))
    for index, match in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
        status = STATUS_LINE.search(text[match.start() : end])
        assert status and status.group(1) in OPEN_QUESTION_STATUSES, match.group(1)


@pytest.mark.parametrize("topic", REQUIRED_OPEN_QUESTION_TOPICS)
def test_open_questions_record_every_required_topic(project_root, topic):
    text = read(project_root, "docs/OPEN_QUESTIONS.md")

    assert re.search(REQUIRED_OPEN_QUESTION_TOPICS[topic], text, re.IGNORECASE | re.DOTALL)


def test_every_referenced_requirement_and_question_id_is_defined(project_root):
    defined = set()
    for path in markdown_files(project_root):
        text = path.read_text(encoding="utf-8")
        defined.update(TABLE_DEFINITION.findall(text))
        defined.update(OPEN_QUESTION_HEADING.findall(text))

    undefined = {}
    for path in markdown_files(project_root):
        for reference in set(REFERENCE.findall(path.read_text(encoding="utf-8"))):
            if reference not in defined:
                undefined.setdefault(reference, []).append(path.name)

    assert not undefined, f"referenced but not defined: {undefined}"


def test_relative_markdown_links_point_to_existing_files(project_root):
    broken = []
    for path in markdown_files(project_root):
        for target in MARKDOWN_LINK.findall(path.read_text(encoding="utf-8")):
            if "://" in target or target.startswith(("#", "mailto:")):
                continue
            if not (path.parent / target.split("#")[0]).resolve().exists():
                broken.append(f"{path.name} -> {target}")

    assert not broken, broken
