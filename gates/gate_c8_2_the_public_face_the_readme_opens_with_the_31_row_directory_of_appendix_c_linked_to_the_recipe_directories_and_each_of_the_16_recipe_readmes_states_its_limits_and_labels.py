"""Phase 8 gate C8.2 THE PUBLIC FACE OF THE REPOSITORY (contract rows RC-27, RC-02, RC-01 README link, RC-11 labels). Fast: no proof is made.

RUN PRECONDITIONS: the project virtualenv; the master README (github-README.md in the master tree; in a checkout of the release repository, the README.md that the human keeps there), the 16 recipe
READMEs (recipes/<directory>/README.md), the snapshot of Appendix C of the draft (vectors/draft_appendix_c_application_directory_snapshot.json), the evidence files of the other gates (the README's
numbers are computed from them; a release checkout has no evidence/ directory, so check 5 says that it was NOT RUN there and the other seven checks run); the draft's XML beside the repository
(`../draft-drake-agent-identity-privacy-00.xml`; the working tree has it, the release copy does not: the gate says in its evidence which situation it ran in).
The environment variable AIRS_ZKPR_DRAFT_XML_PATH, when it is set, names the draft's XML instead: the development copy under build/ and the private copies of the mutation meta-test have no draft beside them,
so a run there that leaves it unset would skip the comparison with the draft and would not be the run that the final queue makes.

Components under test: the README texts (never a library); tools/extract_appendix_c_of_the_draft_into_a_json_file.py is used once, to see whether the snapshot is still what the draft's XML gives.

Independent oracles (none of them is read from the text under test): (a) the 31 rows are the rows of the SNAPSHOT, and when the draft is beside the repository the snapshot is compared with the XML
again, and the names of the rows are also counted out of the raw XML with a regular expression (not the XML parser of the maker); (b) the directory name of every recipe, its recipe number, its
section of the draft, its languages and its experimental label are typed below from the gate text of PHASE_GATES.md and from DECISIONS F57 (R9 and R10 are Python only) and are then compared with
what the files of the directories really are; (c) every link is resolved against the list of the paths that really exist; (d) the make targets are read from the Makefile and the gate files from gates/;
(e) every number of the README is recomputed from the vector files, the gate files and the mutation records of evidence/; (f) the secret scanner is the release tool's one list.

Checks (all GATED, in this order):
  1. THE DIRECTORY (RC-27): the README OPENS with it (the first `##` section, after the title, the introduction and the status note); exactly the 31 rows of the snapshot, in order, with the draft's names, questions and
     recipes; each recipe of a row is a link to the DIRECTORY of that recipe under recipes/ (a relative link that exists); all of R1 to R15 are linked from some row; the Level B directory is linked from the README.
  2. THE LINKS: every relative link and every anchor of the README and of the 16 recipe READMEs points at something that exists; the README links the draft (RC-01) and carries the CI badge of the workflow file
     that exists; no link goes to a private place.
  3. THE RECIPE READMEs (RC-02): 16 directories, each with a README that names its recipe, says where the draft states it, says WHAT IT DOES at the top, has the sections USE IT, WHAT IT DOES NOT DO, FILES, RUN IT and STATUS
     with something in each (R9 to R15 name the gate and the check that SHOW the limit), lists every module of its directory, and offers the languages that its files offer.
  4. THE LABELS (RC-11): R5 and Level B are called experimental in the README, in their READMEs and in the metadata of both packages; R9 and R10 say that they link a Python library; no README calls the code reviewed,
     audited or secure.
  5. THE NUMBERS: every quantity that the README states (gates, vector cases, planted defects, seconds, minutes) is one of the claims that this gate knows how to recompute from the project's own files, and the wording is true of the computed value.
  6. THE COMMANDS: every command that a README tells the reader to run exists (make targets, programs, gate prefixes, extras).
  7. THE PRIVACY OF THE FILES: no secret, token, private key block, e-mail address, machine path or machine name in any README text.
  8. NEGATIVE CONTROLS: planted damage (a row removed, two rows swapped, a recipe of a row replaced, a link to a directory that does not exist, a README that does not open with the directory, an experimental label removed,
     a count that is too high, a number that no claim covers, a section removed, a recipe README that names another recipe's section, a language claim that the files do not support, a make target that does not exist,
     an e-mail address, a CI badge for a workflow file that does not exist, an anchor that does not exist, the word "audited") is refused by the check named, and the real files pass after every damage was refused.
     Each control also names a text that the refusal must contain (the control fails when the refusal is for another reason). The check also puts RIGHT texts to the checks (a README with letters that are not ASCII and
     are not among the refused ones, the command that the README rightly gives, the number of commands exactly at the limit ...): each must be accepted. And it runs probes of the READERS that the gate itself uses
     (the lister of the paths of a tree, the reader of the targets of a Makefile, of pyproject.toml and of package.json, the remover of fenced blocks, the reader of the first table of a section) on small typed inputs
     with typed answers, so that a reader that is changed inside is seen. The evidence lists the refusals, the right texts that were accepted and the probes, and names the controls that could not be made in this copy of the files.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_2_public_face.json
Approximate runtime: a few seconds.
"""
import atexit
import copy
import dataclasses
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402  (its SECRET_RULES are this project's one list of secret patterns)
import extract_appendix_c_of_the_draft_into_a_json_file as appendix_c_maker  # noqa: E402

NAME_OF_THE_MASTER_README = "github-README.md"
NAME_OF_THE_README_IN_A_RELEASE_CHECKOUT = "README.md"  # the release tool never writes it (release_manifest.json: destination_paths_owned_by_the_human_and_never_written_or_deleted), so the human's copy is the one checked there
SNAPSHOT_RELATIVE_PATH = "vectors/draft_appendix_c_application_directory_snapshot.json"
DRAFT_XML_FILE_NAME = "draft-drake-agent-identity-privacy-00.xml"
ENVIRONMENT_VARIABLE_THAT_NAMES_THE_DRAFT_XML = "AIRS_ZKPR_DRAFT_XML_PATH"
URL_OF_THE_COMPANION_DRAFT = "https://github.com/1id-com/draft-drake-agent-identity-privacy"
URL_OF_THE_REPOSITORY = "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes"
NAME_OF_THE_CI_WORKFLOW_FILE = "continuous_integration.yml"
RELATIVE_PATH_OF_THE_CI_WORKFLOW_FILE = ".github/workflows/" + NAME_OF_THE_CI_WORKFLOW_FILE
README_TEXT_OF_THE_CROSS_REFERENCES_OF_THE_DIRECTORY = {"app-index": "Appendix D of the [companion draft](" + URL_OF_THE_COMPANION_DRAFT + ")"}
TOP_LEVEL_DIRECTORIES_THAT_ARE_NOT_PART_OF_THE_TREE = ("build", "node_modules", ".venv39", ".venv312", ".git")
# ("audit" as a noun is left out on purpose: the audit of a tally in R11 and the audit trail of R14 are features of the recipes, not claims about this code.)
WORDS_THAT_A_README_MUST_NOT_USE_ABOUT_THE_CODE_WITHOUT_A_NEGATION = ("reviewed", "audited", "secure", "secured", "production-ready", "certified", "battle-tested")
# "should be reviewed" and "needs to be audited" ask for the review; they do not claim it. (A claim such as "has been independently reviewed" has none of these words before it.)
NEGATION_WORDS_THAT_MAY_STAND_BEFORE_THOSE_WORDS = ("not", "no", "never", "without", "yet", "neither", "nor", "un", "has not", "have not", "should", "must", "need", "needs", "until", "nothing", "none")
NAMES_OF_PRODUCTS_THAT_CONTAIN_A_WORD_OF_THE_LIST_ABOVE = ("Secure Enclave",)
HOST_NAMES_AND_PATH_FRAGMENTS_THAT_MUST_NOT_APPEAR = ("/home/", "/Users/", "C:\\", "C:/", "/tmp/", "/mnt/", "~/", "localhost", "127.0.0.1", "file://")
NAMES_OF_MACHINES_OF_THE_DEVELOPER_FLEET_THAT_MUST_NOT_APPEAR = ("cdc", "vaf", "rog", "gram16", "mini_aura", "vm11")
NUMBER_WORDS_FOR_MORE_THAN_CLAIMS = {"fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90, "one hundred": 100, "a hundred": 100}
UNIT_WORDS_THAT_MAKE_A_NUMBER_A_QUANTITY = r"(?:seconds?|minutes?|hours?|GB|MB|cases|gates|proofs?|planted defects|defects|constraints|entries)"


@dataclasses.dataclass(frozen=True)
class RecipeFacts:
  """What is true of one recipe directory, typed from the gate text (PHASE_GATES.md C8.2) and DECISIONS F57; the files are compared with it."""
  directory_name: str
  recipe_number: Optional[int]  # None for the Level B directory
  title_words_that_must_appear: str
  draft_section_label: str
  languages: Tuple[str, ...]
  is_experimental: bool
  gate_label_that_shows_the_limit: Optional[str]  # R9 to R15: "C7.1" ...
  gate_file_prefix_that_shows_the_limit: Optional[str]


RECIPES: Tuple[RecipeFacts, ...] = (
  RecipeFacts("r1-scoped-nickname-presentation", 1, "R1", "Section 5.1", ("python", "javascript"), False, None, None),
  RecipeFacts("r2-list-membership-property-proof", 2, "R2", "Section 5.2", ("python", "javascript"), False, None, None),
  RecipeFacts("r3-one-participation-per-hardware-unit", 3, "R3", "Section 5.3", ("python", "javascript"), False, None, None),
  RecipeFacts("r4-speed-limit-numbered-tickets", 4, "R4", "Section 5.4", ("python", "javascript"), False, None, None),
  RecipeFacts("r5-sealed-identifier-for-disclosure-agent", 5, "R5", "Section 5.5", ("python", "javascript"), True, None, None),
  RecipeFacts("r6-rotating-presence-tags", 6, "R6", "Section 5.6", ("python", "javascript"), False, None, None),
  RecipeFacts("r7-person-fact-bound-to-agent-nickname", 7, "R7", "Section 5.7", ("python", "javascript"), False, None, None),
  RecipeFacts("r8-invisible-reputation-presentation", 8, "R8", "Section 5.8", ("python", "javascript"), False, None, None),
  RecipeFacts("r1-level-b-hardware-key-for-the-scoped-nickname", None, "Level B", "Section 3.1", ("python", "javascript"), True, None, None),
  RecipeFacts("r9-hidden-qualification", 9, "R9", "Section 5.9", ("python",), False, "C7.1", "gate_c7_1_"),
  RecipeFacts("r10-same-subject", 10, "R10", "Section 5.10", ("python",), False, "C7.2", "gate_c7_2_"),
  RecipeFacts("r11-secret-ballot", 11, "R11", "Section 5.11", ("python", "javascript"), False, "C7.3", "gate_c7_3_"),
  RecipeFacts("r12-collective-approval", 12, "R12", "Section 5.12", ("python", "javascript"), False, "C7.4", "gate_c7_4_"),
  RecipeFacts("r13-private-allowance", 13, "R13", "Section 5.13", ("python", "javascript"), False, "C7.5", "gate_c7_5_"),
  RecipeFacts("r14-sealed-evidence", 14, "R14", "Section 5.14", ("python", "javascript"), False, "C7.6", "gate_c7_6_"),
  RecipeFacts("r15-private-delegation", 15, "R15", "Section 5.15", ("python", "javascript"), False, "C7.7", "gate_c7_7_"),
)
RECIPE_DIRECTORY_BY_RECIPE_NUMBER: Dict[int, str] = {facts.recipe_number: facts.directory_name for facts in RECIPES if facts.recipe_number is not None}
DIRECTORY_NAME_OF_LEVEL_B = "r1-level-b-hardware-key-for-the-scoped-nickname"
REQUIRED_SECTION_TITLES_OF_A_RECIPE_README = ("Use it", "What it does NOT do", "Files", "Run it", "Status")

# set by the mutation driver (a run against a copy must not share scratch files with the real gate); made on first use otherwise
SCRATCH_DIRECTORY: Optional[Path] = None


def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def get_the_scratch_directory() -> Path:
  global SCRATCH_DIRECTORY
  if SCRATCH_DIRECTORY is None:
    SCRATCH_DIRECTORY = Path(tempfile.mkdtemp(prefix="airs_zkpr_c8_2_"))
    atexit.register(shutil.rmtree, str(SCRATCH_DIRECTORY), True)
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  return SCRATCH_DIRECTORY


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# What the gate reads, once, into one object that the checks take as an argument (so that a planted defect is a changed copy of that object, never a change of a real file)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
@dataclasses.dataclass
class TreeView:
  readme_file_name: str  # github-README.md in the master tree, README.md in a checkout of the release repository
  readme_text: str
  recipe_readme_text_by_directory: Dict[str, str]
  existing_paths: FrozenSet[str]  # every file and directory of the tree (relative, with forward slashes, no trailing slash), without the machine-local directories
  snapshot_document: Dict[str, Any]
  makefile_targets: FrozenSet[str]
  gate_file_names: Tuple[str, ...]
  case_count_by_vector_file_name: Dict[str, int]
  mutation_records: List[Dict[str, Any]]
  evidence_documents: Dict[str, Any]
  package_metadata_texts: Dict[str, str]  # "pyproject.toml" and "package.json"
  python_extras_of_the_package: FrozenSet[str]
  npm_scripts_of_the_package: FrozenSet[str]
  draft_xml_octets: Optional[bytes]


def list_every_path_of_the_tree(root: Path) -> FrozenSet[str]:
  paths = set()
  for directory_path, directory_names, file_names in os.walk(root):
    relative_directory = Path(directory_path).relative_to(root)
    if relative_directory == Path("."):
      directory_names[:] = [name for name in directory_names if name not in TOP_LEVEL_DIRECTORIES_THAT_ARE_NOT_PART_OF_THE_TREE]
    directory_names[:] = [name for name in directory_names if name != "__pycache__"]
    for name in directory_names + file_names:
      paths.add((relative_directory / name).as_posix() if relative_directory != Path(".") else name)
  return frozenset(paths)


def read_the_targets_of_a_makefile(makefile_text: str) -> FrozenSet[str]:
  targets = set()
  for line in makefile_text.splitlines():
    if line.startswith(("\t", "#", " ")):
      continue
    match = re.match(r"^([A-Za-z0-9_./ -]+?)\s*:(?!=)", line)
    if match is None:
      continue
    for name in match.group(1).split():
      if not name.startswith(".") or line.startswith(".PHONY"):
        targets.add(name)
    if line.startswith(".PHONY"):
      targets.update(line.split(":", 1)[1].split())
  return frozenset(targets)


def count_the_cases_of_one_vector_document(document: Dict[str, Any]) -> int:
  function_cases = len(document.get("function_vectors", []))
  presentation_cases = sum(len(sequence["cases"]) for sequence in document.get("presentation_vectors", {}).get("sequences", []))
  return function_cases + presentation_cases


def read_the_package_metadata_of_the_real_tree(root: Path) -> Tuple[Dict[str, str], FrozenSet[str], FrozenSet[str]]:
  texts: Dict[str, str] = {}
  extras: FrozenSet[str] = frozenset()
  scripts: FrozenSet[str] = frozenset()
  pyproject_path = root / "pyproject.toml"
  package_json_path = root / "package.json"
  if pyproject_path.is_file():
    texts["pyproject.toml"] = pyproject_path.read_text(encoding="utf-8")
    extras_section = re.search(r"^\[project\.optional-dependencies\]\s*\n(.*?)(?=^\[|\Z)", texts["pyproject.toml"], re.MULTILINE | re.DOTALL)
    if extras_section is not None:
      extras = frozenset(re.findall(r"^([A-Za-z0-9_-]+)\s*=", extras_section.group(1), re.MULTILINE))
  if package_json_path.is_file():
    texts["package.json"] = package_json_path.read_text(encoding="utf-8")
    scripts = frozenset(json.loads(texts["package.json"]).get("scripts", {}).keys())
  return texts, extras, scripts


def build_the_tree_view_of_the_real_tree(root: Path = PROJECT_ROOT) -> TreeView:
  recipe_readme_text_by_directory: Dict[str, str] = {}
  for facts in RECIPES:
    readme_path = root / "recipes" / facts.directory_name / "README.md"
    recipe_readme_text_by_directory[facts.directory_name] = readme_path.read_text(encoding="utf-8") if readme_path.is_file() else ""
  case_count_by_vector_file_name: Dict[str, int] = {}
  for vector_path in sorted((root / "vectors").glob("r*.json")):
    case_count_by_vector_file_name[vector_path.name] = count_the_cases_of_one_vector_document(json.loads(vector_path.read_text(encoding="utf-8")))
  mutation_records = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((root / "evidence").glob("*gate_mutation_checks.json"))]
  evidence_documents: Dict[str, Any] = {}
  for stem in ("phase_c6_5_level_b_prover_and_verifier_rsa_2048", "phase_c6_8_level_b_prover_and_verifier_p256", "phase_c4_5_r8_demonstration"):
    evidence_path = root / "evidence" / (stem + ".json")
    if evidence_path.is_file():
      evidence_documents[stem] = json.loads(evidence_path.read_text(encoding="utf-8"))
  package_metadata_texts, python_extras, npm_scripts = read_the_package_metadata_of_the_real_tree(root)
  draft_path_text = os.environ.get(ENVIRONMENT_VARIABLE_THAT_NAMES_THE_DRAFT_XML)
  draft_path = Path(draft_path_text) if draft_path_text else root.parent / DRAFT_XML_FILE_NAME
  readme_file_name = NAME_OF_THE_MASTER_README if (root / NAME_OF_THE_MASTER_README).is_file() else NAME_OF_THE_README_IN_A_RELEASE_CHECKOUT
  return TreeView(
    readme_file_name=readme_file_name,
    readme_text=(root / readme_file_name).read_text(encoding="utf-8"),
    recipe_readme_text_by_directory=recipe_readme_text_by_directory,
    existing_paths=list_every_path_of_the_tree(root),
    snapshot_document=json.loads((root / SNAPSHOT_RELATIVE_PATH).read_text(encoding="utf-8")),
    makefile_targets=read_the_targets_of_a_makefile((root / "Makefile").read_text(encoding="utf-8")),
    gate_file_names=tuple(sorted(path.name for path in (root / "gates").glob("gate_*.py"))),
    case_count_by_vector_file_name=case_count_by_vector_file_name,
    mutation_records=mutation_records,
    evidence_documents=evidence_documents,
    package_metadata_texts=package_metadata_texts,
    python_extras_of_the_package=python_extras,
    npm_scripts_of_the_package=npm_scripts,
    draft_xml_octets=draft_path.read_bytes() if draft_path.is_file() else None)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Reading Markdown (no library: the gate must not depend on the renderer that it guards)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
@dataclasses.dataclass
class MarkdownSection:
  level: int
  title: str
  body: str


def blank_out_the_fenced_code_blocks(text: str) -> str:
  """The text with every fenced block replaced by empty lines of the same count, so that headings, links and numbers inside code are not read as prose."""
  output_lines: List[str] = []
  inside_fence = False
  for line in text.splitlines():
    if line.lstrip().startswith("```"):
      inside_fence = not inside_fence
      output_lines.append("")
      continue
    output_lines.append("" if inside_fence else line)
  return "\n".join(output_lines)


def split_the_markdown_into_sections(text: str) -> List[MarkdownSection]:
  """Level 1 to 6 headings outside code fences; the first section (level 0, title '') is the text before the first heading."""
  prose_text = blank_out_the_fenced_code_blocks(text)
  sections = [MarkdownSection(0, "", "")]
  body_lines: List[str] = []
  for line in prose_text.splitlines():
    match = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
    if match is not None:
      sections[-1].body = "\n".join(body_lines)
      sections.append(MarkdownSection(len(match.group(1)), match.group(2).strip(), ""))
      body_lines = []
    else:
      body_lines.append(line)
  sections[-1].body = "\n".join(body_lines)
  return sections


def make_the_github_anchor_of_a_heading(title: str) -> str:
  without_markup = re.sub(r"[`*_]", "", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title))
  lowered = without_markup.strip().lower()
  kept = re.sub(r"[^\w\- ]", "", lowered, flags=re.UNICODE)
  return kept.replace(" ", "-")


def list_the_anchors_of_a_markdown_text(text: str) -> List[str]:
  anchors: List[str] = []
  seen_counts: Dict[str, int] = {}
  for section in split_the_markdown_into_sections(text)[1:]:
    base = make_the_github_anchor_of_a_heading(section.title)
    count = seen_counts.get(base, 0)
    anchors.append(base if count == 0 else base + "-" + str(count))
    seen_counts[base] = count + 1
  return anchors


def strip_inline_code_spans(text: str) -> str:
  return re.sub(r"`[^`\n]*`", lambda match: " " * len(match.group(0)), text)


def list_the_links_of_a_markdown_text(text: str) -> List[Tuple[str, str]]:
  """(text, target) of every inline link and image outside code (fences and spans)."""
  prose_text = strip_inline_code_spans(blank_out_the_fenced_code_blocks(text))
  links: List[Tuple[str, str]] = []
  for match in re.finditer(r"!?\[((?:[^\[\]]|\[[^\]]*\])*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", prose_text):
    links.append((match.group(1), match.group(2)))
    if "](" in match.group(1):
      links.extend(list_the_links_of_a_markdown_text(match.group(1)))  # a badge is an image inside a link: both targets count
  return links


def read_the_rows_of_the_first_table(section_body: str) -> List[List[str]]:
  """The data rows of the first Markdown table of a section (header and separator rows left out); a cell is the text between unescaped bars."""
  rows: List[List[str]] = []
  seen_separator = False
  for line in section_body.splitlines():
    stripped = line.strip()
    if not stripped.startswith("|"):
      if seen_separator and rows:
        break
      continue
    cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", stripped.strip("|"))]
    if all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
      seen_separator = True
      continue
    if seen_separator:
      rows.append([cell.replace("\\|", "|") for cell in cells])
  return rows


def find_the_section_with_the_title(sections: Sequence[MarkdownSection], title: str, level: int = 2) -> MarkdownSection:
  matches = [section for section in sections if section.level == level and section.title.strip().lower() == title.lower()]
  require(len(matches) == 1, f"expected exactly one section '{title}' (level {level}), found {len(matches)}")
  return matches[0]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 1: the directory
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def make_the_expected_cell_of_the_recipes_of_one_row(row: Dict[str, Any]) -> str:
  """The text that the recipes cell of a row must have once its links are reduced to the plain R numbers (the draft's own words, with a cross reference written out)."""
  text = row["recipes_text_as_written"]
  for target, replacement in README_TEXT_OF_THE_CROSS_REFERENCES_OF_THE_DIRECTORY.items():
    text = text.replace("[xref:" + target + "]", replacement)
  require("[xref:" not in text, f"row {row['row_number']} has a cross reference that the gate does not know")
  return text


def count_the_names_of_the_rows_in_the_raw_xml_of_the_directory(draft_xml_octets: bytes) -> List[str]:
  """An independent reading of the draft: no XML parser, only a regular expression over the text of the section."""
  text = draft_xml_octets.decode("utf-8")
  start = text.index('<section anchor="app-directory">')
  end = text.index("</section>", text.index("</table>", start))
  return [" ".join(name.split()) for name in re.findall(r"<td><strong>([^<]+)</strong>", text[start:end])]


def check_the_directory_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  sections = split_the_markdown_into_sections(view.readme_text)
  level_two_sections = [section for section in sections if section.level == 2]
  require(level_two_sections, "the README has no ## section")
  require(level_two_sections[0].title.strip().lower() == "application directory",
          f"the README does not OPEN with the application directory: its first ## section is '{level_two_sections[0].title}'")
  introduction = sections[0].body + "\n" + "\n".join(section.body for section in sections[1:sections.index(level_two_sections[0])])
  titles_before = [section.title for section in sections[1:sections.index(level_two_sections[0])]]
  require(titles_before == [sections[1].title] and sections[1].level == 1, f"before the directory there must be only the title (a # heading), found headings {titles_before}")
  require("alpha" in introduction.lower(), "the status note (Alpha) must come before the directory")
  rows_of_the_table = read_the_rows_of_the_first_table(level_two_sections[0].body)
  snapshot_rows = view.snapshot_document["rows"]
  require(len(snapshot_rows) == 31 and view.snapshot_document["number_of_rows"] == 31, "the snapshot of Appendix C must have 31 rows (the draft states 31)")
  require(len(rows_of_the_table) == len(snapshot_rows), f"the README table has {len(rows_of_the_table)} rows; Appendix C has {len(snapshot_rows)}: rows are missing or added")
  recipe_numbers_linked_anywhere = set()
  for position, (cells, row) in enumerate(zip(rows_of_the_table, snapshot_rows), start=1):
    description = f"row {position} ({row['application_name']})"
    require(len(cells) == 3, f"{description}: the table has {len(cells)} columns, expected 3")
    require(cells[0] == f"**{row['application_name']}** ({row['terms_to_search_for']})", f"{description}: the application cell is '{cells[0]}', Appendix C has '{row['application_name']}' with its terms")
    require(cells[1] == row["everyday_question"], f"{description}: the question is '{cells[1]}', Appendix C has '{row['everyday_question']}'")
    links_in_the_cell = re.findall(r"\[R([0-9]{1,2})\]\(([^)]*)\)", cells[2])
    linked_numbers = [int(number) for number, _target in links_in_the_cell]
    require(linked_numbers == row["recipe_numbers_in_the_order_they_are_named"],
            f"{description}: the recipes are R{linked_numbers}, Appendix C names R{row['recipe_numbers_in_the_order_they_are_named']}")
    for number_text, target in links_in_the_cell:
      expected_target = "recipes/" + RECIPE_DIRECTORY_BY_RECIPE_NUMBER[int(number_text)] + "/"
      require(target == expected_target, f"{description}: R{number_text} links to '{target}', the directory of R{number_text} is '{expected_target}'")
      require(target.rstrip("/") in view.existing_paths, f"{description}: the link target '{target}' does not exist (it must be a directory of the repository)")
      recipe_numbers_linked_anywhere.add(int(number_text))
    reduced_text = re.sub(r"\[(R[0-9]{1,2})\]\([^)]*\)", r"\1", cells[2])
    require(reduced_text == make_the_expected_cell_of_the_recipes_of_one_row(row), f"{description}: the recipes cell reads '{reduced_text}', Appendix C reads '{make_the_expected_cell_of_the_recipes_of_one_row(row)}'")
  recipe_numbers_that_appendix_c_names = {number for row in snapshot_rows for number in row["recipe_numbers_in_the_order_they_are_named"]}
  require(recipe_numbers_linked_anywhere == recipe_numbers_that_appendix_c_names,
          f"the rows link R{sorted(recipe_numbers_linked_anywhere)} but Appendix C names R{sorted(recipe_numbers_that_appendix_c_names)}")
  # Appendix C is the draft's own table and is not changed here: a recipe that no row names (R6 at the time of writing) is still reachable, through the recipe guide of the README.
  for recipe_number, directory_name in RECIPE_DIRECTORY_BY_RECIPE_NUMBER.items():
    require("](recipes/" + directory_name + "/)" in view.readme_text, f"the README links the directory of R{recipe_number} from no place at all")
  evidence["check_1_recipes_that_appendix_c_names_in_no_row_and_the_readme_reaches_through_its_recipe_guide"] = sorted(set(range(1, 16)) - recipe_numbers_that_appendix_c_names)
  require("(recipes/" + DIRECTORY_NAME_OF_LEVEL_B + "/" in view.readme_text, "the README does not link the Level B directory")
  require(view.readme_text.count("<!-- BEGIN application directory") <= 1, "the begin marker of the directory occurs twice")
  evidence["check_1_number_of_rows"] = len(rows_of_the_table)
  if view.draft_xml_octets is None:
    evidence["check_1_the_draft_xml_was_beside_the_repository"] = False
    evidence["check_1_what_was_compared"] = "the README with the snapshot (the draft's XML is not beside this copy, so the snapshot was not compared with it again)"
    return
  fresh_snapshot = appendix_c_maker.make_the_snapshot_document_from_the_draft_xml_octets(view.draft_xml_octets, view.snapshot_document["draft_file_name"])
  require(fresh_snapshot == view.snapshot_document, "the snapshot of Appendix C differs from a fresh extraction of the draft's XML: run tools/extract_appendix_c_of_the_draft_into_a_json_file.py")
  names_counted_in_the_raw_xml = count_the_names_of_the_rows_in_the_raw_xml_of_the_directory(view.draft_xml_octets)
  require(names_counted_in_the_raw_xml == [row["application_name"] for row in snapshot_rows], "the names of the rows counted out of the raw XML differ from the snapshot")
  evidence["check_1_the_draft_xml_was_beside_the_repository"] = True
  evidence["check_1_what_was_compared"] = "the README with the snapshot, and the snapshot with a fresh extraction of the draft's XML and with a count of the row names in its raw text"
  evidence["check_1_draft_xml_sha256"] = fresh_snapshot["draft_xml_sha256"]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 2: the links
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def check_the_links_of_one_markdown_file_or_raise(file_relative_path: str, text: str, view: TreeView, anchors_by_file: Dict[str, List[str]]) -> int:
  """Every link of one README: returns the number of links checked."""
  links = list_the_links_of_a_markdown_text(text)
  directory_of_the_file = Path(file_relative_path).parent
  for link_text, target in links:
    if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
      require(target.startswith("https://"), f"{file_relative_path}: the link '{target}' is not https")
      host_and_path = target[len("https://"):]
      host = host_and_path.split("/", 1)[0]
      is_a_reserved_example_host = host == "example" or host.endswith(".example")
      require(is_a_reserved_example_host or host_and_path.startswith("github.com/1id-com/"),
              f"{file_relative_path}: the link '{target}' goes to a place that is not under github.com/1id-com/ (private places and unknown hosts are refused)")
      continue
    path_part, _, anchor = target.partition("#")
    if path_part:
      resolved = (directory_of_the_file / path_part).as_posix()
      normalised_parts: List[str] = []
      for part in resolved.split("/"):
        if part == "..":
          require(normalised_parts, f"{file_relative_path}: the link '{target}' climbs out of the repository")
          normalised_parts.pop()
        elif part not in ("", "."):
          normalised_parts.append(part)
      normalised = "/".join(normalised_parts)
      require(normalised in view.existing_paths, f"{file_relative_path}: the link '{target}' points at '{normalised}', which does not exist")
    else:
      normalised = file_relative_path
    if anchor:
      require(normalised in anchors_by_file, f"{file_relative_path}: the link '{target}' has an anchor but '{normalised}' is not a README that this gate reads")
      require(anchor in anchors_by_file[normalised], f"{file_relative_path}: the anchor '#{anchor}' of the link '{target}' is not a heading of '{normalised}'")
  return len(links)


def check_the_links_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  texts_by_path = {view.readme_file_name: view.readme_text}
  for directory_name, text in view.recipe_readme_text_by_directory.items():
    texts_by_path["recipes/" + directory_name + "/README.md"] = text
  anchors_by_file = {path: list_the_anchors_of_a_markdown_text(text) for path, text in texts_by_path.items()}
  total_links = 0
  for path, text in texts_by_path.items():
    require(text.strip(), f"{path} is missing or empty")
    total_links += check_the_links_of_one_markdown_file_or_raise(path, text, view, anchors_by_file)
  readme_links = [target for _text, target in list_the_links_of_a_markdown_text(view.readme_text)]
  require(any(target.startswith(URL_OF_THE_COMPANION_DRAFT) for target in readme_links), "the README does not link to the draft (RC-01)")
  badge_targets = [target for text, target in list_the_links_of_a_markdown_text(view.readme_text) if target.endswith("/" + NAME_OF_THE_CI_WORKFLOW_FILE + "/badge.svg")]
  require(len(badge_targets) == 1, f"the README must carry exactly one CI badge of the workflow file {NAME_OF_THE_CI_WORKFLOW_FILE}; found {len(badge_targets)}")
  require(badge_targets[0].startswith(URL_OF_THE_REPOSITORY + "/actions/workflows/"), "the CI badge is not the badge of a workflow of this repository")
  require(RELATIVE_PATH_OF_THE_CI_WORKFLOW_FILE in view.existing_paths, f"the CI badge names the workflow file {RELATIVE_PATH_OF_THE_CI_WORKFLOW_FILE}, which does not exist")
  evidence["check_2_number_of_links_checked"] = total_links
  evidence["check_2_number_of_readme_files"] = len(texts_by_path)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 3: the recipe READMEs
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def list_the_languages_that_the_files_of_a_recipe_directory_offer(directory_name: str, existing_paths: FrozenSet[str]) -> Tuple[Tuple[str, ...], List[str]]:
  prefix = "recipes/" + directory_name + "/"
  python_files = sorted(path for path in existing_paths if path.startswith(prefix + "python/") and path.endswith(".py"))
  javascript_files = sorted(path for path in existing_paths if path.startswith(prefix + "javascript/") and path.endswith(".mjs"))
  languages = tuple(language for language, files in (("python", python_files), ("javascript", javascript_files)) if files)
  return languages, python_files + javascript_files


def list_the_code_block_languages_of_a_markdown_text(text: str) -> List[str]:
  return [match.group(1).lower() for match in re.finditer(r"^```([A-Za-z]+)\s*$", text, re.MULTILINE)]


def check_one_recipe_readme_or_raise(facts: RecipeFacts, text: str, view: TreeView) -> None:
  name = facts.directory_name
  require(text.strip(), f"{name}: README.md is missing or empty")
  sections = split_the_markdown_into_sections(text)
  title_sections = [section for section in sections if section.level == 1]
  require(len(title_sections) == 1, f"{name}: the README needs exactly one # title")
  title = title_sections[0].title
  require(facts.title_words_that_must_appear in title, f"{name}: the title '{title}' does not name {facts.title_words_that_must_appear}")
  first_lines = [line for line in text.splitlines() if line.strip()][:8]
  draft_lines = [line for line in first_lines if line.startswith("Draft:")]
  require(len(draft_lines) == 1, f"{name}: the first lines must hold one line 'Draft: ...' that says where the draft states the recipe")
  require(facts.draft_section_label in draft_lines[0] and re.search(r"Section [0-9.]+", draft_lines[0]).group(0) == facts.draft_section_label,
          f"{name}: the Draft line must name {facts.draft_section_label} (and no other section): '{draft_lines[0][:120]}'")
  require("Appendix B" in draft_lines[0], f"{name}: the Draft line must name Appendix B")
  require(any(line.startswith("**What it does.**") for line in first_lines), f"{name}: the first lines must say WHAT IT DOES (a paragraph that begins '**What it does.**')")
  titles_of_the_sections_found = [section.title for section in sections if section.level == 2]
  for required_title in REQUIRED_SECTION_TITLES_OF_A_RECIPE_README:
    matching = [section for section in sections if section.level == 2 and section.title == required_title]
    require(len(matching) == 1, f"{name}: the section '{required_title}' must occur exactly once; the sections found are {titles_of_the_sections_found}")
    require(len(matching[0].body.strip()) >= 40, f"{name}: the section '{required_title}' is empty")
  by_title = {section.title: section for section in sections if section.level == 2}
  languages_of_the_files, module_files = list_the_languages_that_the_files_of_a_recipe_directory_offer(name, view.existing_paths)
  require(languages_of_the_files == facts.languages, f"{name}: the files of the directory offer {languages_of_the_files}, this gate expects {facts.languages} (R9 and R10 are Python only)")
  # A README may show code in one language and describe the other in words ("JavaScript: the same names"), so the rule has two halves: it shows code in no language that the files lack,
  # and its 'Use it' section NAMES every language that the files offer.
  code_block_languages = set(list_the_code_block_languages_of_a_markdown_text(text)) & {"python", "javascript"}
  require(code_block_languages <= set(languages_of_the_files), f"{name}: the README shows code in {sorted(code_block_languages)} but the files offer only {list(languages_of_the_files)}")
  for language_offered in languages_of_the_files:
    language_word = {"python": "Python", "javascript": "JavaScript"}[language_offered]
    is_named_by_the_title_of_a_python_only_recipe = language_offered == "python" and languages_of_the_files == ("python",) and "Python only" in title
    require(language_word in by_title["Use it"].body or is_named_by_the_title_of_a_python_only_recipe,
            f"{name}: the files offer {language_word} but the section 'Use it' does not name it")
  if languages_of_the_files == ("python",):
    require("Python only" in title, f"{name}: a Python-only recipe must say 'Python only' in its title")
  else:
    require("Python only" not in title, f"{name}: the title says 'Python only' but the directory has JavaScript files")
  files_section = by_title["Files"].body
  linked_targets_of_the_files_section = [target for _text, target in list_the_links_of_a_markdown_text(files_section)]
  for module_file in module_files:
    relative_to_the_directory = module_file[len("recipes/" + name + "/"):]
    require(relative_to_the_directory in linked_targets_of_the_files_section, f"{name}: the Files section does not link the module {relative_to_the_directory}")
  if facts.gate_label_that_shows_the_limit is not None:
    limits = by_title["What it does NOT do"].body
    require(("gate " + facts.gate_label_that_shows_the_limit).lower() in limits.lower(), f"{name}: the section 'What it does NOT do' must name gate {facts.gate_label_that_shows_the_limit} (the gate that shows the limit)")
    require(re.search(r"gate " + re.escape(facts.gate_label_that_shows_the_limit) + r"[^.]*check [0-9]+", limits, re.DOTALL | re.IGNORECASE) is not None,
            f"{name}: the section 'What it does NOT do' must name the check number of gate {facts.gate_label_that_shows_the_limit}")
    require(any(file_name.startswith(facts.gate_file_prefix_that_shows_the_limit) for file_name in view.gate_file_names), f"{name}: no gate file begins with {facts.gate_file_prefix_that_shows_the_limit}")
  status_text = by_title["Status"].body
  if facts.is_experimental:
    # An experimental recipe is less mature than the Alpha of the whole repository, so its Status begins with the stronger label.
    require(status_text.strip().startswith("Experimental"), f"{name}: the Status section of an experimental recipe must begin with the word Experimental")
  else:
    require("Alpha" in status_text, f"{name}: the Status section must say Alpha")


def check_the_recipe_readmes_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  require(len(RECIPES) == 16 and len({facts.directory_name for facts in RECIPES}) == 16, "the gate must know 16 recipe directories")
  recipe_directories_on_disk = sorted(path.split("/")[1] for path in view.existing_paths if re.fullmatch(r"recipes/[^/]+", path) and "/" not in path[len("recipes/"):])
  require(recipe_directories_on_disk == sorted(facts.directory_name for facts in RECIPES),
          f"the directories of recipes/ are {recipe_directories_on_disk}; this gate expects exactly {sorted(facts.directory_name for facts in RECIPES)}")
  for facts in RECIPES:
    check_one_recipe_readme_or_raise(facts, view.recipe_readme_text_by_directory.get(facts.directory_name, ""), view)
  evidence["check_3_number_of_recipe_readmes"] = len(RECIPES)
  evidence["check_3_languages_by_directory"] = {facts.directory_name: list(facts.languages) for facts in RECIPES}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 4: the labels
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def find_the_words_that_the_text_uses_about_the_code_without_a_negation(text: str) -> List[str]:
  found: List[str] = []
  prose_text = strip_inline_code_spans(blank_out_the_fenced_code_blocks(text))
  link_free_text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", prose_text)
  for product_name in NAMES_OF_PRODUCTS_THAT_CONTAIN_A_WORD_OF_THE_LIST_ABOVE:
    link_free_text = link_free_text.replace(product_name, product_name.replace(" ", "_"))  # "Secure Enclave" is the name of a device feature, not a claim about this code
  for word in WORDS_THAT_A_README_MUST_NOT_USE_ABOUT_THE_CODE_WITHOUT_A_NEGATION:
    for match in re.finditer(r"\b" + re.escape(word) + r"\b", link_free_text, re.IGNORECASE):
      preceding_words = re.findall(r"[A-Za-z']+", link_free_text[max(0, match.start() - 90):match.start()])[-6:]
      if not any(negation in preceding_words or negation + "n't" in preceding_words for negation in NEGATION_WORDS_THAT_MAY_STAND_BEFORE_THOSE_WORDS if " " not in negation):
        found.append(word + ": ..." + link_free_text[max(0, match.start() - 40):match.end() + 20].replace("\n", " ") + "...")
  return found


def check_the_labels_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  sections = split_the_markdown_into_sections(view.readme_text)
  recipe_guide = find_the_section_with_the_title(sections, "Recipe guide")
  guide_subsections = {section.title: section for section in sections if section.level == 3}
  require("experimental" in guide_subsections["R5"].body.lower(), "the recipe guide does not call R5 experimental")
  require("experimental" in recipe_guide.body.lower() and "level b" in recipe_guide.body.lower(), "the recipe guide does not name Level B as experimental")
  level_b_sentences = [sentence for sentence in re.split(r"(?<=[.!?])\s+", recipe_guide.body) if "Level B" in sentence]
  require(any("experimental" in sentence.lower() for sentence in level_b_sentences), "no sentence of the recipe guide that names Level B says that it is experimental")
  for facts in RECIPES:
    text = view.recipe_readme_text_by_directory.get(facts.directory_name, "")
    if facts.is_experimental:
      title = next((section.title for section in split_the_markdown_into_sections(text) if section.level == 1), "")
      require("experimental" in title.lower(), f"{facts.directory_name}: the title must say experimental")
      require("experimental" in text.lower().split("## ")[-1] or "experimental" in "".join(text.lower().split("## status")[1:]), f"{facts.directory_name}: the Status section must say experimental")
    if facts.recipe_number in (9, 10):
      require("anoncreds" in text and "python" in text.lower(), f"{facts.directory_name}: the README must say that it links the Python package anoncreds")
  for file_name, text in (("pyproject.toml", view.package_metadata_texts.get("pyproject.toml", "")), ("package.json", view.package_metadata_texts.get("package.json", ""))):
    description_match = re.search(r'"?\bdescription"?\s*[=:]\s*"((?:[^"\\]|\\.)*)"', text)  # `description = "..."` of TOML and `"description": "..."` of JSON
    require(description_match is not None, f"{file_name}: the package metadata has no description")
    description_text = description_match.group(1).lower()
    require("experimental" in description_text and "r5" in description_text and "level b" in description_text,
            f"{file_name}: the description must say that R5 and Level B are experimental (RC-11): '{description_match.group(1)[:120]}'")
  # The directory is the draft's own wording (a row is called "Auditability"): it describes applications, not this code, so it is left out of this scan.
  texts_to_scan = {view.readme_file_name: re.sub(r"<!-- BEGIN application directory.*?<!-- END application directory -->", " ", view.readme_text, flags=re.DOTALL)}
  texts_to_scan.update({"recipes/" + name + "/README.md": text for name, text in view.recipe_readme_text_by_directory.items()})
  for path, text in texts_to_scan.items():
    found_words = find_the_words_that_the_text_uses_about_the_code_without_a_negation(text)
    require(not found_words, f"{path}: the README calls the code reviewed, audited or secure (RC-11): {found_words[:2]}")
  evidence["check_4_experimental_recipes"] = [facts.directory_name for facts in RECIPES if facts.is_experimental]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 5: the numbers
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def make_the_prose_without_the_directory_and_without_code(readme_text: str) -> str:
  without_code = strip_inline_code_spans(blank_out_the_fenced_code_blocks(readme_text))
  return re.sub(r"<!-- BEGIN application directory.*?<!-- END application directory -->", " ", without_code, flags=re.DOTALL)


def read_a_number_that_may_be_a_word(text: str) -> int:
  cleaned = text.strip().lower().replace(",", "")
  if cleaned.isdigit():
    return int(cleaned)
  require(cleaned in NUMBER_WORDS_FOR_MORE_THAN_CLAIMS, f"the number '{text}' is neither digits nor one of the words that this gate reads")
  return NUMBER_WORDS_FOR_MORE_THAN_CLAIMS[cleaned]


def compute_the_numbers_of_the_project_from_its_files(view: TreeView) -> Dict[str, Any]:
  level_b_total = sum(count for name, count in view.case_count_by_vector_file_name.items() if name.startswith("r1-level-b-"))
  recipes_one_to_eight_total = sum(count for name, count in view.case_count_by_vector_file_name.items() if re.match(r"^r[1-8]-", name) and not name.startswith("r1-level-b-"))
  gates_with_a_mutation_record = {record["gate"] for record in view.mutation_records}
  verdicts = [mutation.get("verdict") for record in view.mutation_records for mutation in record.get("mutations", [])]
  return {
    "number_of_gate_files": len(view.gate_file_names),
    "vector_cases_of_r1_to_r8": recipes_one_to_eight_total,
    "vector_cases_of_level_b": level_b_total,
    "number_of_gates_with_a_mutation_record": len(gates_with_a_mutation_record),
    "number_of_planted_defects_in_the_records": len(verdicts),
    "number_of_planted_defects_that_were_not_caught": len([verdict for verdict in verdicts if verdict != "CAUGHT"]),
  }


def check_the_claims_of_the_readme_or_raise(prose_text: str, view: TreeView, computed: Dict[str, Any]) -> Dict[str, Any]:
  """Returns what each claim was verified against. A quantity (a number with a unit word) that no claim explains is refused."""
  verified: Dict[str, Any] = {}
  flat_text = " ".join(prose_text.split())
  explained_spans: List[Tuple[int, int]] = []

  def find_the_claim(name: str, pattern: str) -> Optional["re.Match[str]"]:
    match = re.search(pattern, flat_text, re.IGNORECASE)
    if match is not None:
      explained_spans.append(match.span())
    return match

  gates_claim = find_the_claim("gates", r"more than (?P<n>[A-Za-z]+(?: [A-Za-z]+)?|[0-9,]+) automated gates")
  require(gates_claim is not None, "the README must state how many automated gates there are ('More than N automated gates')")
  claimed_gates = read_a_number_that_may_be_a_word(gates_claim.group("n"))
  require(claimed_gates < computed["number_of_gate_files"], f"the README says more than {claimed_gates} gates; there are {computed['number_of_gate_files']} gate files")
  require(computed["number_of_gate_files"] - claimed_gates <= 30, f"the README says more than {claimed_gates} gates; there are {computed['number_of_gate_files']}: the claim is too loose to be a claim (raise it)")
  verified["gates"] = {"claimed_more_than": claimed_gates, "computed": computed["number_of_gate_files"]}

  vectors_claim = find_the_claim("vectors", r"(?P<a>[0-9,]+) cases for R1 to R8 and (?P<b>[0-9,]+) for Level B")
  require(vectors_claim is not None, "the README must state the vector cases ('N cases for R1 to R8 and M for Level B')")
  require(int(vectors_claim.group("a").replace(",", "")) == computed["vector_cases_of_r1_to_r8"], f"the README says {vectors_claim.group('a')} vector cases for R1 to R8; the files have {computed['vector_cases_of_r1_to_r8']}")
  require(int(vectors_claim.group("b").replace(",", "")) == computed["vector_cases_of_level_b"], f"the README says {vectors_claim.group('b')} vector cases for Level B; the files have {computed['vector_cases_of_level_b']}")
  verified["vector_cases"] = {"r1_to_r8": computed["vector_cases_of_r1_to_r8"], "level_b": computed["vector_cases_of_level_b"]}

  # A LOWER BOUND, not an equality (changed 2026-12-18; it was "N of the gates are themselves tested" with N equal to the number of gates that the mutation records name). The equality was SELF-REFERENTIAL: the mutation
  # records that the tool writes about THIS gate are among the records that are counted, so the baseline of the very first run of the mutation meta-test of this gate (its own record does not exist yet) disagreed with the README
  # that is right once the record exists, and the README would have had to be edited between the first and the second entry of that meta-test. What the original rule protected (the README must not overstate how many gates
  # are tested, and must not go stale) is kept by the two requirements below, as for the claims of gates and of planted defects: the claim is below the number that the records name, and within 10 of it.
  # What the replacement does NOT cover: a README that says "more than 40" when the records name 42 is accepted (the equality refused it).
  tested_claim = find_the_claim("tested gates", r"more than (?P<n>[0-9]+) of the gates are themselves tested")
  require(tested_claim is not None, "the README must state how many gates are themselves tested ('More than N of the gates are themselves tested')")
  claimed_tested_gates = int(tested_claim.group("n"))
  require(claimed_tested_gates < computed["number_of_gates_with_a_mutation_record"],
          f"the README says more than {claimed_tested_gates} gates are themselves tested; the mutation records name {computed['number_of_gates_with_a_mutation_record']} gates")
  require(computed["number_of_gates_with_a_mutation_record"] - claimed_tested_gates <= 10,
          f"the README says more than {claimed_tested_gates} gates are themselves tested; the mutation records name {computed['number_of_gates_with_a_mutation_record']} gates: the claim is too loose (raise it)")
  verified["gates_with_a_mutation_record"] = {"claimed_more_than": claimed_tested_gates, "computed": computed["number_of_gates_with_a_mutation_record"]}

  defects_claim = find_the_claim("planted defects", r"\(more than (?P<n>[0-9,]+) so far, every one caught\)")
  require(defects_claim is not None, "the README must state the planted defects ('more than N so far, every one caught')")
  claimed_defects = int(defects_claim.group("n").replace(",", ""))
  require(claimed_defects < computed["number_of_planted_defects_in_the_records"], f"the README says more than {claimed_defects} planted defects; the records hold {computed['number_of_planted_defects_in_the_records']}")
  require(computed["number_of_planted_defects_in_the_records"] - claimed_defects <= 1000, f"the README says more than {claimed_defects} planted defects; the records hold {computed['number_of_planted_defects_in_the_records']}: the claim is too loose (raise it)")
  require(computed["number_of_planted_defects_that_were_not_caught"] == 0, f"the records hold {computed['number_of_planted_defects_that_were_not_caught']} planted defects that were not caught, but the README says every one was")
  verified["planted_defects"] = {"claimed_more_than": claimed_defects, "computed": computed["number_of_planted_defects_in_the_records"]}

  rsa_claim = find_the_claim("rsa seconds", r"about (?P<s>[0-9]+) seconds for an RSA-2048 key")
  if rsa_claim is not None:
    seconds = [value for key, value in view.evidence_documents["phase_c6_5_level_b_prover_and_verifier_rsa_2048"]["check_1"].items() if key == "seconds_for_the_real_proof_in_python"]
    seconds += view.evidence_documents["phase_c6_5_level_b_prover_and_verifier_rsa_2048"]["check_2"]["seconds_for_the_two_real_proofs_in_javascript"]
    claimed = int(rsa_claim.group("s"))
    require(all(abs(value - claimed) <= 0.35 * claimed for value in seconds), f"the README says about {claimed} seconds for an RSA-2048 proof; the evidence says {seconds}")
    verified["rsa_2048_proof_seconds"] = {"claimed_about": claimed, "evidence": seconds}
  p256_claim = find_the_claim("p256 minutes", r"about (?P<m>[0-9]+) minutes and several gigabytes of memory for a P-256 key")
  if p256_claim is not None:
    evidence_document = view.evidence_documents["phase_c6_8_level_b_prover_and_verifier_p256"]
    seconds = [evidence_document["check_1"]["seconds_for_the_real_proof_in_python"], evidence_document["check_2"]["seconds_for_the_real_proof_in_javascript"]]
    claimed_seconds = int(p256_claim.group("m")) * 60
    require(all(abs(value - claimed_seconds) <= 0.35 * claimed_seconds for value in seconds), f"the README says about {p256_claim.group('m')} minutes for a P-256 proof; the evidence says {seconds} seconds")
    verified["p256_proof_seconds"] = {"claimed_about_minutes": int(p256_claim.group("m")), "evidence": seconds}
  demonstration_claim = find_the_claim("demonstration", r"about (?P<s>[0-9]+) seconds and (?P<p>[0-9]+) proofs in all")
  if demonstration_claim is not None:
    demonstration_checks = list(view.evidence_documents["phase_c4_5_r8_demonstration"]["checks"].values())  # the evidence keeps its checks under "1" to "5"
    program_seconds = next(check["program_seconds"] for check in demonstration_checks if "program_seconds" in check)
    presentations = next(check["who_made_the_presentations_in_the_order_shop_a_first_shop_a_second_shop_b"] for check in demonstration_checks
                         if "who_made_the_presentations_in_the_order_shop_a_first_shop_a_second_shop_b" in check)
    claimed = int(demonstration_claim.group("s"))
    require(abs(program_seconds - claimed) <= 0.35 * claimed, f"the README says the demonstration takes about {claimed} seconds; the evidence says {program_seconds}")
    require(int(demonstration_claim.group("p")) == len(presentations), f"the README says the demonstration makes {demonstration_claim.group('p')} proofs; the evidence shows {len(presentations)} presentations")
    verified["demonstration"] = {"claimed_about_seconds": claimed, "evidence_seconds": program_seconds, "proofs": len(presentations)}

  for quantity in re.finditer(r"(?<![\w.])(?P<n>[0-9][0-9,]*(?:\.[0-9]+)?)\s+" + UNIT_WORDS_THAT_MAKE_A_NUMBER_A_QUANTITY + r"\b", flat_text, re.IGNORECASE):
    require(any(start <= quantity.start() < end for start, end in explained_spans),
            f"the README states the quantity '{quantity.group(0)}' ... '{flat_text[max(0, quantity.start() - 40):quantity.end() + 30]}' that no claim of this gate recomputes (add a claim, or remove the number)")
  return verified


def the_numbers_of_the_readme_can_be_recomputed_in_this_checkout(view: TreeView) -> bool:
  """The mutation records of evidence/ are the source of the README's numbers of planted defects. The evidence of the gates is never released, so a checkout of the release repository has none."""
  return bool(view.mutation_records)


def check_the_numbers_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  if not the_numbers_of_the_readme_can_be_recomputed_in_this_checkout(view):
    reason = ("this checkout has no mutation records in evidence/ (the evidence of the gates is never released), so the numbers of the README cannot be recomputed here; "
              "they are checked by this gate in the master tree, where the evidence is")
    evidence["check_5_not_run_in_this_checkout"] = reason
    print("      NOT RUN IN THIS CHECKOUT: " + reason)
    return
  computed = compute_the_numbers_of_the_project_from_its_files(view)
  verified = check_the_claims_of_the_readme_or_raise(make_the_prose_without_the_directory_and_without_code(view.readme_text), view, computed)
  evidence["check_5_numbers_computed_from_the_files"] = computed
  evidence["check_5_claims_verified"] = verified


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 6: the commands
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def list_the_commands_that_a_readme_tells_the_reader_to_run(text: str) -> List[str]:
  """Every inline code span that begins like a command, and every line of a fenced block of the languages sh and bash."""
  commands: List[str] = []
  for match in re.finditer(r"`([^`\n]+)`", blank_out_the_fenced_code_blocks(text)):
    candidate = match.group(1).strip()
    # a program name followed by a space (or alone): `python/scoped_nickname_presentation.py` is a file in a directory called python, not a command
    if re.match(r"^(?:make|\.venv312/bin/python|python3?|node|npm|pip3?)(?:\s|$)", candidate):
      commands.append(candidate)
  for block in re.finditer(r"^```(?:sh|bash|shell|console)\s*\n(.*?)^```", text, re.MULTILINE | re.DOTALL):
    commands.extend(line.strip().lstrip("$ ") for line in block.group(1).splitlines() if line.strip() and not line.strip().startswith("#"))
  return commands


def check_one_command_or_raise(command_text: str, view: TreeView, where: str) -> None:
  try:
    tokens = shlex.split(command_text)
  except ValueError:
    raise AssertionError(f"{where}: the command '{command_text}' cannot be read (unbalanced quotes)")
  require(tokens, f"{where}: an empty command")
  program = tokens[0]
  arguments = tokens[1:]
  if program == "make":
    targets = [argument for argument in arguments if not argument.startswith("-") and "=" not in argument]
    require(targets, f"{where}: 'make' without a target")
    for target in targets:
      require(target in view.makefile_targets, f"{where}: the command '{command_text}' names the make target '{target}', which the Makefile does not have")
    return
  # `python -m pip install <package>` is a pip command. (A defect of this gate found on 2026-12-18, while the controls for its weakened conditions were written: the branch for python programs came first
  # and returned, so the second half of the pip condition below could never be true, and `python -m pip install <any package>` was accepted without being read.)
  is_a_pip_command = program in ("pip", "pip3") or (program in (".venv312/bin/python", "python", "python3") and "pip" in arguments)
  if program in (".venv312/bin/python", "python", "python3", "node") and not is_a_pip_command:
    scripts = [argument for argument in arguments if not argument.startswith("-")]
    require(scripts, f"{where}: the command '{command_text}' names no program")
    script = scripts[0]
    if program == "node" or script.endswith((".py", ".mjs")):
      require(script in view.existing_paths, f"{where}: the command '{command_text}' runs '{script}', which does not exist")
    if script == "tools/run_all_gates.py" and "--only" in arguments:
      prefix = arguments[arguments.index("--only") + 1]
      require(any(name.startswith(prefix) for name in view.gate_file_names), f"{where}: the command '{command_text}' names the gate prefix '{prefix}', which matches no gate file")
    return
  if is_a_pip_command:
    packages = [argument for argument in arguments if not argument.startswith("-") and argument not in ("install", "pip")]
    for package in packages:
      match = re.fullmatch(r"airs-zero-knowledge-privacy-recipes(?:\[([A-Za-z0-9_,-]+)\])?", package)
      require(match is not None, f"{where}: the command '{command_text}' installs '{package}', which is not this package")
      if match.group(1):
        for extra in match.group(1).split(","):
          require(extra in view.python_extras_of_the_package, f"{where}: the command '{command_text}' asks for the extra '{extra}', which pyproject.toml does not define")
    return
  if program == "npm":
    if arguments and arguments[0] == "install":
      for package in arguments[1:]:
        require(package.startswith("-") or package == "airs-zero-knowledge-privacy-recipes", f"{where}: the command '{command_text}' installs '{package}', which is not this package")
      return
    if arguments and arguments[0] in ("run", "run-script"):
      require(len(arguments) > 1 and arguments[1] in view.npm_scripts_of_the_package, f"{where}: the command '{command_text}' runs an npm script that package.json does not have")
      return
  raise AssertionError(f"{where}: the command '{command_text}' is not one that this gate knows how to check (make, python, node, pip, npm install or npm run)")


def check_the_commands_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  texts_by_path = {view.readme_file_name: view.readme_text}
  texts_by_path.update({"recipes/" + name + "/README.md": text for name, text in view.recipe_readme_text_by_directory.items()})
  total = 0
  for path, text in texts_by_path.items():
    for command_text in list_the_commands_that_a_readme_tells_the_reader_to_run(text):
      check_one_command_or_raise(command_text, view, path)
      total += 1
  require(total >= 16, f"only {total} commands were found in the README files; every recipe README has a Run it section with commands")
  evidence["check_6_number_of_commands_checked"] = total


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 7: the privacy of the files
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def check_the_privacy_of_one_text_or_raise(path: str, text: str) -> None:
  octets = text.encode("utf-8")
  for rule_name, pattern in release_tool.SECRET_RULES:
    require(pattern.search(octets) is None, f"{path}: the text matches the secret rule {rule_name}")
  require(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text) is None, f"{path}: the text holds an e-mail address")
  for fragment in HOST_NAMES_AND_PATH_FRAGMENTS_THAT_MUST_NOT_APPEAR:
    require(fragment not in text, f"{path}: the text holds '{fragment}' (a path or place of a machine)")
  for machine_name in NAMES_OF_MACHINES_OF_THE_DEVELOPER_FLEET_THAT_MUST_NOT_APPEAR:
    require(re.search(r"(?<![A-Za-z0-9_-])" + re.escape(machine_name) + r"(?![A-Za-z0-9_-])", text) is None, f"{path}: the text names the machine '{machine_name}'")
  require(not any(ord(character) > 127 and character in "\u2018\u2019\u201c\u201d\u2013\u2014\u2026" for character in text), f"{path}: the text holds a curly quote, a dash or an ellipsis character (plain ASCII only)")


def check_the_privacy_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  texts_by_path = {view.readme_file_name: view.readme_text}
  texts_by_path.update({"recipes/" + name + "/README.md": text for name, text in view.recipe_readme_text_by_directory.items()})
  for path, text in texts_by_path.items():
    check_the_privacy_of_one_text_or_raise(path, text)
  evidence["check_7_number_of_texts_scanned"] = len(texts_by_path)
  evidence["check_7_number_of_secret_rules"] = len(release_tool.SECRET_RULES)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# Check 8: negative controls (planted damage to a COPY of the view; each must be refused by the check named, and the undamaged view must pass afterwards)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
def expect_a_refusal(description: str, action: Callable[[], None], message_must_contain: str) -> None:
  try:
    action()
  except AssertionError as expected_refusal:
    require(message_must_contain in str(expected_refusal), f"negative control '{description}': refused, but for another reason ('{str(expected_refusal)[:160]}'), expected '{message_must_contain}'")
    print(f"      {description}: refused ({str(expected_refusal)[:80]}...)")
    return
  raise AssertionError(f"negative control failed: {description} was accepted")


def with_the_readme_text_changed(view: TreeView, change: Callable[[str], str]) -> TreeView:
  new_text = change(view.readme_text)
  require(new_text != view.readme_text, "a planted change did not change the README (the damage is void)")
  return dataclasses.replace(view, readme_text=new_text)


def with_one_recipe_readme_changed(view: TreeView, directory_name: str, change: Callable[[str], str]) -> TreeView:
  new_texts = dict(view.recipe_readme_text_by_directory)
  new_text = change(new_texts[directory_name])
  require(new_text != new_texts[directory_name], f"a planted change did not change the README of {directory_name} (the damage is void)")
  new_texts[directory_name] = new_text
  return dataclasses.replace(view, recipe_readme_text_by_directory=new_texts)


def with_the_existing_paths_changed(view: TreeView, change: Callable[[set], None]) -> TreeView:
  new_paths = set(view.existing_paths)
  change(new_paths)
  require(frozenset(new_paths) != view.existing_paths, "a planted change did not change the list of paths of the tree (the damage is void)")
  return dataclasses.replace(view, existing_paths=frozenset(new_paths))


def with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text: str, marker_that_starts_the_part: str, change: Callable[[str], str]) -> str:
  """The text with one part changed: the part that begins at the marker and ends before the next '## ' or '### ' heading, so that a planted damage reaches one section of a README only."""
  start = text.index(marker_that_starts_the_part)
  end_candidates = [position for position in (text.find("\n## ", start + len(marker_that_starts_the_part)), text.find("\n### ", start + len(marker_that_starts_the_part))) if position != -1]
  end = min(end_candidates) if end_candidates else len(text)
  return text[:start] + change(text[start:end]) + text[end:]


def prove_that_the_scan_for_claims_about_the_code_accepts_a_negated_word_and_a_product_name_and_refuses_a_bare_word() -> None:
  require(find_the_words_that_the_text_uses_about_the_code_without_a_negation("This code has not been reviewed and is not secure.") == [], "the scan for claims about the code refused a negated word")
  require(find_the_words_that_the_text_uses_about_the_code_without_a_negation("The recipes can use the keys of a Secure Enclave.") == [], "the scan for claims about the code refused the name of a product")
  require(len(find_the_words_that_the_text_uses_about_the_code_without_a_negation("This code is audited and secure.")) == 2, "the scan for claims about the code did not find the two bare words 'audited' and 'secure'")
  # Each word of the two lists is tried alone (added 2026-12-18: the real README files use only some of them, so a word taken out of a list changed no verdict until each was tried by itself). The words are
  # typed here in full, not read from the lists of the gate.
  for forbidden_word in ("reviewed", "audited", "secure", "secured", "production-ready", "certified", "battle-tested"):
    findings = find_the_words_that_the_text_uses_about_the_code_without_a_negation(f"This code is {forbidden_word}.")
    require(len(findings) == 1 and findings[0].startswith(forbidden_word + ":"), f"the scan for claims about the code did not find the bare word '{forbidden_word}' (it found {findings})")
  for negation_word in ("not", "no", "never", "without", "yet", "neither", "nor", "should", "must", "need", "needs", "until", "nothing", "none"):
    findings = find_the_words_that_the_text_uses_about_the_code_without_a_negation(f"This code is {negation_word} reviewed.")
    require(findings == [], f"the scan for claims about the code refused the word 'reviewed' after the negation word '{negation_word}' ({findings})")
  require(find_the_words_that_the_text_uses_about_the_code_without_a_negation("This code is un-reviewed.") == [], "the scan for claims about the code refused 'un-reviewed' (the negation by the prefix un)")
  require(find_the_words_that_the_text_uses_about_the_code_without_a_negation("This code mustn't be called reviewed.") == [], "the scan for claims about the code refused a word after the negation 'mustn't'")


def prove_that_the_readers_of_the_gate_read_typed_inputs_as_typed() -> List[str]:
  """The readers of the gate (the list of the paths of a tree, the targets of a Makefile, the metadata of the packages, the fenced code blocks and the first table of a section of a Markdown text) tried
  on small inputs that are typed here in full, with the answer typed beside each (added 2026-12-18, because a reader that was changed inside (a directory that is no longer left out, a Makefile
  target that is no longer read from the .PHONY line, a blank line that ends a table too early) changed no verdict on the real files, which hold none of these cases). Returns the descriptions of the probes."""
  probes: List[str] = []
  probe_root = get_the_scratch_directory() / "probes_of_the_readers"
  if probe_root.exists():
    shutil.rmtree(probe_root)

  tree_to_list = probe_root / "tree_to_list"
  for relative_path in ("README.md", "docs/a.md", "docs/build/nested.md", "docs/__pycache__/x.pyc", "__pycache__/top.pyc", "build/inside_build.txt", "node_modules/package/x.js", ".venv39/lib.txt", ".venv312/lib.txt", ".git/config"):
    (tree_to_list / relative_path).parent.mkdir(parents=True, exist_ok=True)
    (tree_to_list / relative_path).write_text("x", encoding="utf-8")
  paths_found = list_every_path_of_the_tree(tree_to_list)
  require(paths_found == frozenset({"README.md", "docs", "docs/a.md", "docs/build", "docs/build/nested.md"}),
          f"the list of the paths of a tree must leave out the five directories of the top level that are not part of the tree (build, node_modules, .venv39, .venv312, .git) and every __pycache__, and keep a directory named build "
          f"inside docs/; it listed {sorted(paths_found)}")
  probes.append("the list of the paths of a tree leaves out the five top-level directories that are not part of the tree and every __pycache__, and keeps docs/build")

  makefile_text = ".PHONY: alpha beta gamma\nalpha:\n\techo a\nbeta: alpha\n\techo b\nVARIABLE := value\n# comment: not_a_target\n indented: not_a_target\n.hidden_rule:\n\techo h\n"
  targets_found = read_the_targets_of_a_makefile(makefile_text)
  require(targets_found == frozenset({".PHONY", "alpha", "beta", "gamma"}), f"the targets of a typed Makefile must be .PHONY, alpha, beta and gamma (gamma is named only in the .PHONY line); the reader found {sorted(targets_found)}")
  probes.append("the targets of a Makefile are read from the rule lines and from the .PHONY line, and not from a variable, a comment, an indented line or a rule that begins with a dot")

  tree_with_metadata = probe_root / "tree_with_metadata"
  tree_with_metadata.mkdir(parents=True)
  (tree_with_metadata / "pyproject.toml").write_text('[project]\nname = "x"\n\n[project.optional-dependencies]\noneid = ["oneid"]\nanoncreds = ["anoncreds"]\n\n[tool.other]\nnotanextra = 1\n', encoding="utf-8")
  (tree_with_metadata / "package.json").write_text('{"scripts": {"first": "echo 1", "second": "echo 2"}}', encoding="utf-8")
  metadata_texts, extras_found, scripts_found = read_the_package_metadata_of_the_real_tree(tree_with_metadata)
  require(sorted(metadata_texts) == ["package.json", "pyproject.toml"] and extras_found == frozenset({"oneid", "anoncreds"}) and scripts_found == frozenset({"first", "second"}),
          f"the metadata of a typed tree must give the extras oneid and anoncreds and the npm scripts first and second; the reader found {sorted(extras_found)} and {sorted(scripts_found)}")
  tree_without_metadata = probe_root / "tree_without_metadata"
  tree_without_metadata.mkdir(parents=True)
  require(read_the_package_metadata_of_the_real_tree(tree_without_metadata) == ({}, frozenset(), frozenset()), "the metadata of a tree without pyproject.toml and package.json must be empty")
  probes.append("the extras of the Python package and the scripts of the npm package are read from a typed pair of files, and a tree without them gives nothing")

  require(blank_out_the_fenced_code_blocks("before\n```bash\nmake test\n```\nafter") == "before\n\n\n\nafter", "a fenced block (with its two fence lines) must become empty lines, one for each line, so that the numbering is kept")
  probes.append("a fenced code block becomes one empty line for each of its lines (the fence lines included)")

  body_with_two_tables = "Intro text.\n\n| H1 | H2 |\n| --- | --- |\n\n| a \\| b | c |\n| d | e |\n\nText between the tables.\n\n| X | Y |\n| --- | --- |\n| z | w |\n"
  rows_found = read_the_rows_of_the_first_table(body_with_two_tables)
  require(rows_found == [["a | b", "c"], ["d", "e"]],
          f"the rows of the first table of a typed section must be [['a | b', 'c'], ['d', 'e']] (the header and the separator are not rows, an escaped bar is a character of the cell, a blank line before the first row is read past, "
          f"and the second table is not read); the reader found {rows_found}")
  probes.append("the first table of a section: header and separator left out, an escaped bar kept in the cell, a blank line before the first row read past, the second table not read")
  return probes


def plant_the_damage_that_each_weakened_condition_of_the_gate_needs(view: TreeView, control: Callable[..., None], the_numbers_can_be_recomputed: bool) -> Dict[str, List[str]]:
  """The controls that were added on 2026-12-18, when the typed mutation entry of this gate (tools/mutation_definitions_of_gate_c8_2_public_face.py) was written. Before that the controls above
  covered some of the conditions of the checks; the rest of them could be weakened (a condition replaced by True) and the gate would still have passed on the real files and refused every control. For each
  such condition a damage is planted here that only that condition refuses, and the refusal must name its reason. The texts that the damages change are typed here in full, not read from the constants of
  the gate (a control built from the constant under test would change with it). Returns what was accepted (the positive controls: right texts that a wrong condition would refuse) and what could not be
  made in this copy (the controls that need the draft beside the tree or the evidence of the master tree)."""
  accepted_descriptions: List[str] = []
  controls_that_were_not_made: List[str] = []

  def require_that_the_check_accepts(description: str, right_view: TreeView, check: Callable[[TreeView, Dict[str, Any]], None]) -> None:
    try:
      check(right_view, {})
    except AssertionError as refusal:
      raise AssertionError(f"positive control '{description}': refused although it is right ({str(refusal)[:200]})")
    print(f"      {description}: accepted")
    accepted_descriptions.append(description)

  table_lines = [line for line in view.readme_text.splitlines() if line.startswith("| **")]
  require(len(table_lines) == 31, "the real README has no table of 31 rows to damage")

  # ---- the readers of the gate, on typed inputs
  probes_of_the_readers = prove_that_the_readers_of_the_gate_read_typed_inputs_as_typed()
  for description_of_a_probe in probes_of_the_readers:
    print(f"      probe of a reader: {description_of_a_probe}: gave the typed answer")
  expect_a_refusal("an empty command", lambda: check_one_command_or_raise("", view, "probe"), "an empty command")
  expect_a_refusal("a command of blanks only", lambda: check_one_command_or_raise("   ", view, "probe"), "an empty command")

  # ---- check 1: the directory
  control("a README in which no heading has two #", with_the_readme_text_changed(view, lambda text: re.sub(r"(?m)^## ", "### ", text)), check_the_directory_or_raise, "the README has no ## section")
  control("a second title before the directory", with_the_readme_text_changed(view, lambda text: text.replace("## Application directory", "# A second title\n\n## Application directory", 1)),
          check_the_directory_or_raise, "before the directory there must be only the title")
  control("a title that is not a # heading", with_the_readme_text_changed(view, lambda text: text.replace("# AIRS Zero-Knowledge Privacy Recipes", "### AIRS Zero-Knowledge Privacy Recipes", 1)),
          check_the_directory_or_raise, "before the directory there must be only the title")
  control("a status note that no longer says Alpha", with_the_readme_text_changed(view, lambda text: text.replace("**Alpha.** Reference code", "**Preview.** Reference code", 1)),
          check_the_directory_or_raise, "the status note (Alpha) must come before the directory")
  snapshot_of_thirty_rows = copy.deepcopy(view.snapshot_document)
  snapshot_of_thirty_rows["rows"] = snapshot_of_thirty_rows["rows"][:30]
  snapshot_of_thirty_rows["number_of_rows"] = 30
  control("a snapshot of Appendix C with 30 rows that says 30", dataclasses.replace(view, snapshot_document=snapshot_of_thirty_rows), check_the_directory_or_raise, "the snapshot of Appendix C must have 31 rows")
  snapshot_of_thirty_one_rows_that_says_thirty = copy.deepcopy(view.snapshot_document)
  snapshot_of_thirty_one_rows_that_says_thirty["number_of_rows"] = 30
  control("a snapshot of Appendix C with 31 rows that says 30", dataclasses.replace(view, snapshot_document=snapshot_of_thirty_one_rows_that_says_thirty), check_the_directory_or_raise,
          "the snapshot of Appendix C must have 31 rows")
  snapshot_of_thirty_rows_that_says_thirty_one = copy.deepcopy(view.snapshot_document)
  snapshot_of_thirty_rows_that_says_thirty_one["rows"] = snapshot_of_thirty_rows_that_says_thirty_one["rows"][:30]
  control("a snapshot of Appendix C with 30 rows that says 31", dataclasses.replace(view, snapshot_document=snapshot_of_thirty_rows_that_says_thirty_one), check_the_directory_or_raise,
          "the snapshot of Appendix C must have 31 rows")
  control("a row of the directory with a fourth column", with_the_readme_text_changed(view, lambda text: text.replace(table_lines[10], table_lines[10] + " a fourth cell |", 1)), check_the_directory_or_raise, "columns, expected 3")
  control("a recipes cell with words that Appendix C does not have",
          with_the_readme_text_changed(view, lambda text: text.replace(table_lines[11], table_lines[11].rstrip()[:-1].rstrip() + " (a footnote that Appendix C does not have) |", 1)), check_the_directory_or_raise, "the recipes cell reads")
  control("the directory of R2 missing from the tree", with_the_existing_paths_changed(view, lambda paths: paths.discard("recipes/r2-list-membership-property-proof")), check_the_directory_or_raise,
          "does not exist (it must be a directory of the repository)")
  control("R6, which no row names, linked from no place at all", with_the_readme_text_changed(view, lambda text: text.replace("](recipes/r6-rotating-presence-tags/)", "](recipes/r6-rotating-presence-tags/README.md)")),
          check_the_directory_or_raise, "from no place at all")
  control("the Level B directory linked from no place", with_the_readme_text_changed(view, lambda text: text.replace("(recipes/r1-level-b-hardware-key-for-the-scoped-nickname/", "(recipes/r1-scoped-nickname-presentation/")),
          check_the_directory_or_raise, "does not link the Level B directory")
  control("the begin marker of the directory twice", with_the_readme_text_changed(view, lambda text: text + "\n<!-- BEGIN application directory (a second one) -->\n"), check_the_directory_or_raise, "occurs twice")
  snapshot_with_a_cross_reference_that_the_gate_does_not_know = copy.deepcopy(view.snapshot_document)
  snapshot_with_a_cross_reference_that_the_gate_does_not_know["rows"][0]["recipes_text_as_written"] += " [xref:no-such-target]"
  control("a row of the snapshot with a cross reference that the gate does not know", dataclasses.replace(view, snapshot_document=snapshot_with_a_cross_reference_that_the_gate_does_not_know), check_the_directory_or_raise,
          "has a cross reference that the gate does not know")
  if view.draft_xml_octets is not None:  # only a tree that has the draft beside it can compare the snapshot with the draft again
    name_of_the_first_row = view.snapshot_document["rows"][0]["application_name"]
    snapshot_with_the_first_row_renamed = copy.deepcopy(view.snapshot_document)
    snapshot_with_the_first_row_renamed["rows"][0]["application_name"] = name_of_the_first_row + " (renamed)"
    readme_with_the_first_row_renamed = with_the_readme_text_changed(view, lambda text: text.replace("**" + name_of_the_first_row + "**", "**" + name_of_the_first_row + " (renamed)**", 1))
    control("a snapshot and a README that agree with each other and not with the draft", dataclasses.replace(readme_with_the_first_row_renamed, snapshot_document=snapshot_with_the_first_row_renamed),
            check_the_directory_or_raise, "differs from a fresh extraction")
    draft_whose_raw_text_holds_one_more_row_name = view.draft_xml_octets.replace(b'<section anchor="app-directory">', b'<section anchor="app-directory"><!-- <td><strong>A name that only the raw text holds</strong> -->', 1)
    require(draft_whose_raw_text_holds_one_more_row_name != view.draft_xml_octets, "the draft has no section app-directory to damage (the damage is void)")
    snapshot_of_that_draft = copy.deepcopy(view.snapshot_document)
    snapshot_of_that_draft["draft_xml_sha256"] = hashlib.sha256(draft_whose_raw_text_holds_one_more_row_name).hexdigest()
    control("a draft whose raw text holds a row name that its parsed table does not", dataclasses.replace(view, draft_xml_octets=draft_whose_raw_text_holds_one_more_row_name, snapshot_document=snapshot_of_that_draft),
            check_the_directory_or_raise, "counted out of the raw XML differ from the snapshot")
  else:
    controls_that_were_not_made.append("the two controls of check 1 that compare the snapshot with the draft were not made: the draft is not beside this copy")

  # ---- check 2: the links
  control("a link that is not https", with_the_readme_text_changed(view, lambda text: text + "\nSee [the companion](http://github.com/1id-com/draft-drake-agent-identity-privacy).\n"), check_the_links_or_raise, "is not https")
  control("a link that climbs out of the repository", with_one_recipe_readme_changed(view, "r1-scoped-nickname-presentation", lambda text: text + "\nSee [outside](../../../outside.md).\n"), check_the_links_or_raise,
          "climbs out of the repository")
  control("an anchor on a file that the gate does not read as a README", with_the_readme_text_changed(view, lambda text: text + "\nSee [the Makefile](Makefile#help).\n"), check_the_links_or_raise,
          "is not a README that this gate reads")
  control("a recipe README that is empty (check of the links)", with_one_recipe_readme_changed(view, "r1-scoped-nickname-presentation", lambda text: ""), check_the_links_or_raise, "is missing or empty")
  control("a README without the link to the draft",
          with_the_readme_text_changed(view, lambda text: text.replace("https://github.com/1id-com/draft-drake-agent-identity-privacy", "https://github.com/1id-com/another-repository")), check_the_links_or_raise, "does not link to the draft")
  control("the badge of a workflow of another repository", with_the_readme_text_changed(view, lambda text: text.replace("https://github.com/1id-com/airs-zero-knowledge-privacy-recipes/actions/workflows/",
                                                                                                                        "https://github.com/1id-com/another-repository/actions/workflows/")), check_the_links_or_raise,
          "is not the badge of a workflow of this repository")
  control("the workflow file of the badge missing from the tree", with_the_existing_paths_changed(view, lambda paths: paths.discard(".github/workflows/continuous_integration.yml")), check_the_links_or_raise,
          "the CI badge names the workflow file")
  require_that_the_check_accepts("a link to a host that ends in .example (a reserved name for samples)", with_the_readme_text_changed(view, lambda text: text + "\nSee [a sample](https://server.example/page).\n"), check_the_links_or_raise)
  require_that_the_check_accepts("a link to the reserved host example itself", with_the_readme_text_changed(view, lambda text: text + "\nSee [a sample](https://example/page).\n"), check_the_links_or_raise)

  # ---- check 3: the recipe READMEs
  control("a recipe README that is empty (check of the recipe READMEs)", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: ""), check_the_recipe_readmes_or_raise, "README.md is missing or empty")
  control("a recipe README with two titles", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text + "\n# Another title\n"), check_the_recipe_readmes_or_raise, "needs exactly one # title")
  control("a recipe README whose title does not name the recipe", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("# R4 Speed Limit", "# Speed Limit", 1)),
          check_the_recipe_readmes_or_raise, "does not name R4")
  control("a recipe README without a Draft line", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("Draft: Section 5.4", "Source: Section 5.4", 1)),
          check_the_recipe_readmes_or_raise, "the first lines must hold one line 'Draft: ...'")

  def repeat_the_draft_line_of_a_readme(text: str) -> str:
    lines = text.split("\n")
    position_of_the_draft_line = next(position for position, line in enumerate(lines) if line.startswith("Draft:"))
    return "\n".join(lines[:position_of_the_draft_line + 1] + [lines[position_of_the_draft_line]] + lines[position_of_the_draft_line + 1:])

  control("a recipe README with two Draft lines", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", repeat_the_draft_line_of_a_readme), check_the_recipe_readmes_or_raise,
          "the first lines must hold one line 'Draft: ...'")
  control("a Draft line that does not name Appendix B", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("and Appendix B (", "and Appendix C (", 1)),
          check_the_recipe_readmes_or_raise, "the Draft line must name Appendix B")
  control("a recipe README that does not say what it does", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("**What it does.**", "**About it.**", 1)),
          check_the_recipe_readmes_or_raise, "must say WHAT IT DOES")
  control("a section that occurs twice", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text + "\n## Files\n\nA second Files section with enough words in it to be longer than forty characters.\n"),
          check_the_recipe_readmes_or_raise, "must occur exactly once")
  control("a section with no text", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: re.sub(r"(?s)(\n## Run it\n).*?(\n## )", r"\1\2", text, count=1)), check_the_recipe_readmes_or_raise,
          "is empty")
  control("a Python-only recipe directory that has JavaScript files", with_the_existing_paths_changed(view, lambda paths: paths.add("recipes/r9-hidden-qualification/javascript/an_extra_module.mjs")), check_the_recipe_readmes_or_raise,
          "the files of the directory offer")
  control("a two-language recipe directory that has no JavaScript files left",
          with_the_existing_paths_changed(view, lambda paths: paths.difference_update({path for path in paths if path.startswith("recipes/r3-one-participation-per-hardware-unit/javascript/")})), check_the_recipe_readmes_or_raise,
          "the files of the directory offer")
  control("a two-language recipe whose title says Python only", with_one_recipe_readme_changed(view, "r3-one-participation-per-hardware-unit", lambda text: text.replace("\n", " (Python only)\n", 1)),
          check_the_recipe_readmes_or_raise, "the title says 'Python only' but the directory has JavaScript files")
  control("a Files section that links no Python module",
          with_one_recipe_readme_changed(view, "r2-list-membership-property-proof", lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text, "\n## Files", lambda part: part.replace("](python/", "](nowhere/"))),
          check_the_recipe_readmes_or_raise, "the Files section does not link the module")
  control("a limit section that names the gate and no check number", with_one_recipe_readme_changed(view, "r11-secret-ballot", lambda text: re.sub(r"(?i)\bcheck [0-9]+", "the check", text)), check_the_recipe_readmes_or_raise,
          "must name the check number")
  control("no gate file for the limit of R12", dataclasses.replace(view, gate_file_names=tuple(name for name in view.gate_file_names if not name.startswith("gate_c7_4_"))), check_the_recipe_readmes_or_raise,
          "no gate file begins with gate_c7_4_")
  control("an experimental recipe whose Status does not begin with Experimental (check of the recipe READMEs)",
          with_one_recipe_readme_changed(view, "r5-sealed-identifier-for-disclosure-agent", lambda text: text.replace("## Status\n\nExperimental (see above).", "## Status\n\nAlpha (see above).", 1)), check_the_recipe_readmes_or_raise,
          "must begin with the word Experimental")
  control("a recipe whose Status does not say Alpha", with_one_recipe_readme_changed(view, "r2-list-membership-property-proof", lambda text: text.partition("## Status")[0] + "## Status" + text.partition("## Status")[2].replace("Alpha", "Beta")),
          check_the_recipe_readmes_or_raise, "the Status section must say Alpha")
  control("a directory in recipes/ that the gate does not know", with_the_existing_paths_changed(view, lambda paths: paths.add("recipes/r16-a-recipe-that-the-gate-does-not-know")), check_the_recipe_readmes_or_raise,
          "the directories of recipes/ are")
  control("a Draft line whose section number only begins with the right one (Section 5.40 for Section 5.4)", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("Draft: Section 5.4 ", "Draft: Section 5.40 ", 1)),
          check_the_recipe_readmes_or_raise, "must name Section 5.4 (and no other section)")
  control("a section that occurs twice: the refusal lists the sections of level 2 that it found",
          with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text + "\n## Files\n\nA second Files section with enough words in it to be longer than forty characters.\n"),
          check_the_recipe_readmes_or_raise, "the sections found are ['Use it', 'What it does NOT do', 'Files', 'Run it', 'Status', 'Files']")
  for title_of_a_required_section in ("Use it", "What it does NOT do", "Files", "Run it", "Status"):
    control(f"the section '{title_of_a_required_section}' renamed in a recipe README",
            with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text, title_of_a_required_section=title_of_a_required_section: text.replace("\n## " + title_of_a_required_section + "\n", "\n## Renamed section\n", 1)),
            check_the_recipe_readmes_or_raise, f"the section '{title_of_a_required_section}' must occur exactly once")

  def with_the_run_it_section_holding_this_many_characters(number_of_characters: int) -> TreeView:
    return with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text, "## Run it", lambda part: "## Run it\n\n" + "x" * number_of_characters))

  require_that_the_check_accepts("a section of exactly forty characters", with_the_run_it_section_holding_this_many_characters(40), check_the_recipe_readmes_or_raise)
  control("a section of thirty-nine characters", with_the_run_it_section_holding_this_many_characters(39), check_the_recipe_readmes_or_raise, "the section 'Run it' is empty")
  control("a two-language recipe whose 'Use it' section never says Python",
          with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text, "## Use it", lambda part: part.replace("Python", "the first language"))),
          check_the_recipe_readmes_or_raise, "the files offer Python but the section 'Use it' does not name it")
  control("a two-language recipe whose title says Python only and whose 'Use it' section never says Python",
          with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text.replace("\n", " (Python only)\n", 1), "## Use it",
                                                                                                                                                                     lambda part: part.replace("Python", "the first language"))),
          check_the_recipe_readmes_or_raise, "the files offer Python but the section 'Use it' does not name it")
  control("a limit section of R9 that does not name its gate", with_one_recipe_readme_changed(view, "r9-hidden-qualification", lambda text: re.sub(r"(?i)gate C7\.1", "the gate", text)), check_the_recipe_readmes_or_raise,
          "must name gate C7.1 (the gate that shows the limit)")

  def check_the_recipe_readmes_while_the_table_of_recipes_of_the_gate_is_replaced(table_of_recipes_for_a_while: Tuple[RecipeFacts, ...]) -> Callable[[TreeView, Dict[str, Any]], None]:
    def check_with_the_replaced_table(damaged_view: TreeView, evidence_of_the_check: Dict[str, Any]) -> None:
      global RECIPES
      table_of_recipes_of_the_gate = RECIPES
      RECIPES = table_of_recipes_for_a_while
      try:
        check_the_recipe_readmes_or_raise(damaged_view, evidence_of_the_check)
      finally:
        RECIPES = table_of_recipes_of_the_gate
    return check_with_the_replaced_table

  control("a table of recipes of the gate that holds 15 recipes", view, check_the_recipe_readmes_while_the_table_of_recipes_of_the_gate_is_replaced(RECIPES[:15]), "the gate must know 16 recipe directories")
  control("a table of recipes of the gate that names one directory twice", view, check_the_recipe_readmes_while_the_table_of_recipes_of_the_gate_is_replaced(RECIPES[:15] + (RECIPES[0],)), "the gate must know 16 recipe directories")

  # ---- check 4: the labels
  control("a recipe guide that no longer says that Level B is experimental", with_the_readme_text_changed(view, lambda text: text.replace("is built for R1 and is experimental: see", "is built for R1 and is new: see", 1)), check_the_labels_or_raise,
          "does not name Level B as experimental")
  control("a recipe guide that does not name Level B",
          with_the_readme_text_changed(view, lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text, "## Recipe guide", lambda part: part.replace("Level B", "The hardware level"))), check_the_labels_or_raise,
          "does not name Level B as experimental")
  control("a recipe guide in which no sentence about Level B says experimental",
          with_the_readme_text_changed(view, lambda text: with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed(text.replace("is built for R1 and is experimental: see", "is built for R1: see", 1), "## Recipe guide",
                                                                                                                                    lambda part: part.rstrip("\n") + " Some recipes are experimental.\n")),
          check_the_labels_or_raise, "no sentence of the recipe guide that names Level B says that it is experimental")
  control("an experimental recipe whose Status does not say experimental", with_one_recipe_readme_changed(view, "r5-sealed-identifier-for-disclosure-agent", lambda text: text.replace("## Status\n\nExperimental (see above).", "## Status\n\nAlpha (see above).", 1)),
          check_the_labels_or_raise, "the Status section must say experimental")
  control("R9 that no longer says anoncreds", with_one_recipe_readme_changed(view, "r9-hidden-qualification", lambda text: text.replace("anoncreds", "a credential library")), check_the_labels_or_raise,
          "must say that it links the Python package anoncreds")
  control("R10 that no longer says Python", with_one_recipe_readme_changed(view, "r10-same-subject", lambda text: re.sub(r"(?i)python", "snake", text)), check_the_labels_or_raise,
          "must say that it links the Python package anoncreds")

  def with_the_description_of_the_python_package_changed(old_text: str, new_text: str) -> TreeView:
    metadata_texts = dict(view.package_metadata_texts)
    require(old_text in metadata_texts["pyproject.toml"], f"pyproject.toml does not hold '{old_text}' (the damage is void)")
    metadata_texts["pyproject.toml"] = metadata_texts["pyproject.toml"].replace(old_text, new_text, 1)
    return dataclasses.replace(view, package_metadata_texts=metadata_texts)

  control("a package without a description", with_the_description_of_the_python_package_changed('description = "', 'summary = "'), check_the_labels_or_raise, "has no description")
  control("a package description that does not say experimental", with_the_description_of_the_python_package_changed("are experimental.", "are new."), check_the_labels_or_raise, "the description must say that R5 and Level B are experimental")
  control("a package description that does not name R5", with_the_description_of_the_python_package_changed("R5 (sealed identifier)", "the sealed identifier"), check_the_labels_or_raise, "the description must say that R5 and Level B are experimental")
  control("a package description that does not name Level B", with_the_description_of_the_python_package_changed("Level B (hardware-key proofs)", "the hardware-key proofs"), check_the_labels_or_raise,
          "the description must say that R5 and Level B are experimental")
  require_that_the_check_accepts("a README of an experimental recipe in which the Status section is not the last section",
                                 with_one_recipe_readme_changed(view, "r5-sealed-identifier-for-disclosure-agent", lambda text: text.rstrip("\n") + "\n\n## Notes\n\nNothing else is stated here.\n"), check_the_labels_or_raise)
  control("a README without a recipe guide", with_the_readme_text_changed(view, lambda text: text.replace("## Recipe guide", "## The guide", 1)), check_the_labels_or_raise, "expected exactly one section 'Recipe guide'")
  control("a README with two recipe guides", with_the_readme_text_changed(view, lambda text: text + "\n## Recipe guide\n\nA second guide.\n"), check_the_labels_or_raise, "expected exactly one section 'Recipe guide'")
  prove_that_the_scan_for_claims_about_the_code_accepts_a_negated_word_and_a_product_name_and_refuses_a_bare_word()
  accepted_descriptions.append("the scan for claims about the code accepts a negated word and the name of a product, and finds two bare words")

  # ---- check 5: the numbers (only where the evidence of the master tree is)
  if the_numbers_can_be_recomputed:
    control("a claim of gates that is too loose to be a claim", with_the_readme_text_changed(view, lambda text: re.sub(r"More than [A-Za-z]+ automated gates", "More than 5 automated gates", text, count=1)), check_the_numbers_or_raise,
            "too loose to be a claim")
    control("a claim of gates in words that the gate does not read", with_the_readme_text_changed(view, lambda text: re.sub(r"More than [A-Za-z]+ automated gates", "More than twelve thousand automated gates", text, count=1)),
            check_the_numbers_or_raise, "neither digits nor one of the words")
    control("a count of vector cases of Level B that is wrong", with_the_readme_text_changed(view, lambda text: re.sub(r"and [0-9,]+ for Level B", "and 5 for Level B", text, count=1)), check_the_numbers_or_raise,
            "vector cases for Level B")
    control("a count of tested gates that is too high", with_the_readme_text_changed(view, lambda text: re.sub(r"(?i)(more than) [0-9]+ of the gates are themselves tested", r"\1 9999 of the gates are themselves tested", text, count=1)), check_the_numbers_or_raise,
            "more than 9999 gates are themselves tested; the mutation records name")
    control("a count of tested gates that is too loose to be a claim", with_the_readme_text_changed(view, lambda text: re.sub(r"(?i)(more than) [0-9]+ of the gates are themselves tested", r"\1 3 of the gates are themselves tested", text, count=1)), check_the_numbers_or_raise,
            "gates: the claim is too loose (raise it)")
    control("a count of planted defects that is too high", with_the_readme_text_changed(view, lambda text: re.sub(r"more than [0-9,]+ so far, every one caught", "more than 999,999 so far, every one caught", text, count=1)),
            check_the_numbers_or_raise, "planted defects; the records hold")
    control("a count of planted defects that is too loose", with_the_readme_text_changed(view, lambda text: re.sub(r"more than [0-9,]+ so far, every one caught", "more than 5 so far, every one caught", text, count=1)),
            check_the_numbers_or_raise, ": the claim is too loose (raise it)")
    control("a README that no longer states how many gates there are", with_the_readme_text_changed(view, lambda text: re.sub(r"More than [A-Za-z]+ automated gates", "Many automated gates", text, count=1)), check_the_numbers_or_raise,
            "must state how many automated gates")
    control("a README that no longer states the vector cases", with_the_readme_text_changed(view, lambda text: re.sub(r"[0-9,]+ cases for R1 to R8 and [0-9,]+ for Level B", "many cases", text, count=1)), check_the_numbers_or_raise,
            "must state the vector cases")
    control("a README that no longer states how many gates are tested", with_the_readme_text_changed(view, lambda text: re.sub(r"(?i)more than [0-9]+ of the gates are themselves tested", "Some of the gates are themselves tested", text, count=1)),
            check_the_numbers_or_raise, "must state how many gates are themselves tested")
    control("a README that no longer states the planted defects", with_the_readme_text_changed(view, lambda text: re.sub(r"\(more than [0-9,]+ so far, every one caught\)", "(many so far)", text, count=1)), check_the_numbers_or_raise,
            "must state the planted defects")
    record_with_a_defect_that_was_not_caught = copy.deepcopy(view.mutation_records[0])
    record_with_a_defect_that_was_not_caught["mutations"][0]["verdict"] = "SURVIVED"
    control("a record of planted defects in which one was not caught", dataclasses.replace(view, mutation_records=[record_with_a_defect_that_was_not_caught] + view.mutation_records[1:]), check_the_numbers_or_raise,
            "planted defects that were not caught")
    control("a time for an RSA-2048 proof that the evidence does not show", with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ seconds for an RSA-2048 key", "about 99 seconds for an RSA-2048 key", text, count=1)),
            check_the_numbers_or_raise, "seconds for an RSA-2048 proof")
    control("a time for a P-256 proof that the evidence does not show", with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ minutes and several gigabytes", "about 40 minutes and several gigabytes", text, count=1)),
            check_the_numbers_or_raise, "minutes for a P-256 proof")
    control("a time for the demonstration that the evidence does not show", with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ seconds and ([0-9]+) proofs in all", r"about 999 seconds and \1 proofs in all", text, count=1)),
            check_the_numbers_or_raise, "the demonstration takes about")
    control("a number of proofs of the demonstration that the evidence does not show", with_the_readme_text_changed(view, lambda text: re.sub(r"(about [0-9]+ seconds and) [0-9]+ proofs in all", r"\1 99 proofs in all", text, count=1)),
            check_the_numbers_or_raise, "proofs; the evidence shows")

    # The edges of each rule (added 2026-12-18 with the typed mutation entry: a rule of "less than" that became "less than or equal" changed no verdict on the real README, which is far from every edge).
    numbers_of_the_project = compute_the_numbers_of_the_project_from_its_files(view)
    gates_in_the_project = numbers_of_the_project["number_of_gate_files"]
    defects_in_the_records = numbers_of_the_project["number_of_planted_defects_in_the_records"]

    def with_the_claim_of_gates_set_to(claimed_number: int) -> TreeView:
      return with_the_readme_text_changed(view, lambda text: re.sub(r"More than [A-Za-z]+ automated gates", f"More than {claimed_number} automated gates", text, count=1))

    def with_the_claim_of_defects_set_to(claimed_number: int) -> TreeView:
      return with_the_readme_text_changed(view, lambda text: re.sub(r"more than [0-9,]+ so far, every one caught", f"more than {claimed_number:,} so far, every one caught", text, count=1))

    control("a claim of gates that equals the number of gate files", with_the_claim_of_gates_set_to(gates_in_the_project), check_the_numbers_or_raise, f"the README says more than {gates_in_the_project} gates; there are {gates_in_the_project} gate files")
    require_that_the_check_accepts("a claim of gates that is 30 below the number of gate files", with_the_claim_of_gates_set_to(gates_in_the_project - 30), check_the_numbers_or_raise)
    control("a claim of gates that is 31 below the number of gate files", with_the_claim_of_gates_set_to(gates_in_the_project - 31), check_the_numbers_or_raise, "too loose to be a claim")
    control("a claim of planted defects that equals the number in the records", with_the_claim_of_defects_set_to(defects_in_the_records), check_the_numbers_or_raise,
            f"the README says more than {defects_in_the_records} planted defects; the records hold {defects_in_the_records}")
    require_that_the_check_accepts("a claim of planted defects that is 1000 below the number in the records", with_the_claim_of_defects_set_to(defects_in_the_records - 1000), check_the_numbers_or_raise)
    control("a claim of planted defects that is 1001 below the number in the records", with_the_claim_of_defects_set_to(defects_in_the_records - 1001), check_the_numbers_or_raise, ": the claim is too loose (raise it)")

    tested_gates_in_the_records = numbers_of_the_project["number_of_gates_with_a_mutation_record"]

    def with_the_claim_of_tested_gates_set_to(claimed_number: int) -> TreeView:
      return with_the_readme_text_changed(view, lambda text: re.sub(r"(?i)(more than) [0-9]+ of the gates are themselves tested", rf"\1 {claimed_number} of the gates are themselves tested", text, count=1))

    control("a claim of tested gates that equals the number of gates that the records name", with_the_claim_of_tested_gates_set_to(tested_gates_in_the_records), check_the_numbers_or_raise,
            f"the README says more than {tested_gates_in_the_records} gates are themselves tested; the mutation records name {tested_gates_in_the_records} gates")
    require_that_the_check_accepts("a claim of tested gates that is 1 below the number of gates that the records name", with_the_claim_of_tested_gates_set_to(tested_gates_in_the_records - 1), check_the_numbers_or_raise)
    require_that_the_check_accepts("a claim of tested gates that is 10 below the number of gates that the records name", with_the_claim_of_tested_gates_set_to(tested_gates_in_the_records - 10), check_the_numbers_or_raise)
    control("a claim of tested gates that is 11 below the number of gates that the records name", with_the_claim_of_tested_gates_set_to(tested_gates_in_the_records - 11), check_the_numbers_or_raise,
            f"the mutation records name {tested_gates_in_the_records} gates: the claim is too loose (raise it)")

    def with_the_evidence_documents_changed(view_to_change: TreeView, change: Callable[[Dict[str, Any]], None]) -> TreeView:
      documents = copy.deepcopy(view_to_change.evidence_documents)
      change(documents)
      return dataclasses.replace(view_to_change, evidence_documents=documents)

    def set_the_seconds_of_the_rsa_proofs(documents: Dict[str, Any], seconds_of_the_python_proof: Optional[float], seconds_of_each_javascript_proof: Optional[float]) -> None:
      rsa_document = documents["phase_c6_5_level_b_prover_and_verifier_rsa_2048"]
      if seconds_of_the_python_proof is not None:
        rsa_document["check_1"]["seconds_for_the_real_proof_in_python"] = seconds_of_the_python_proof
      if seconds_of_each_javascript_proof is not None:
        rsa_document["check_2"]["seconds_for_the_two_real_proofs_in_javascript"] = [seconds_of_each_javascript_proof, seconds_of_each_javascript_proof]

    control("a time of the Python proof for RSA-2048 that is far from the README while the times of the JavaScript proofs are right",
            with_the_evidence_documents_changed(view, lambda documents: set_the_seconds_of_the_rsa_proofs(documents, 9999.0, None)), check_the_numbers_or_raise, "seconds for an RSA-2048 proof")
    require_that_the_check_accepts("an RSA-2048 time that is exactly 35 percent above the time of the README",
                                   with_the_evidence_documents_changed(with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ seconds for an RSA-2048 key", "about 100 seconds for an RSA-2048 key", text, count=1)),
                                                                       lambda documents: set_the_seconds_of_the_rsa_proofs(documents, 135.0, 135.0)), check_the_numbers_or_raise)

    def set_the_seconds_of_the_p256_proofs(documents: Dict[str, Any], seconds_of_each_proof: float) -> None:
      p256_document = documents["phase_c6_8_level_b_prover_and_verifier_p256"]
      p256_document["check_1"]["seconds_for_the_real_proof_in_python"] = seconds_of_each_proof
      p256_document["check_2"]["seconds_for_the_real_proof_in_javascript"] = seconds_of_each_proof

    require_that_the_check_accepts("a P-256 time that is exactly 35 percent above the time of the README",
                                   with_the_evidence_documents_changed(with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ minutes and several gigabytes", "about 10 minutes and several gigabytes", text, count=1)),
                                                                       lambda documents: set_the_seconds_of_the_p256_proofs(documents, 810.0)), check_the_numbers_or_raise)

    def set_the_seconds_of_the_demonstration(documents: Dict[str, Any], seconds_of_the_program: float) -> None:
      for check_of_the_demonstration in documents["phase_c4_5_r8_demonstration"]["checks"].values():
        if "program_seconds" in check_of_the_demonstration:
          check_of_the_demonstration["program_seconds"] = seconds_of_the_program

    require_that_the_check_accepts("a time of the demonstration that is exactly 35 percent above the time of the README",
                                   with_the_evidence_documents_changed(with_the_readme_text_changed(view, lambda text: re.sub(r"about [0-9]+ seconds and ([0-9]+) proofs in all", r"about 100 seconds and \1 proofs in all", text, count=1)),
                                                                       lambda documents: set_the_seconds_of_the_demonstration(documents, 135.0)), check_the_numbers_or_raise)
    control("a quantity that begins right after the end of a claim that explains another quantity",
            with_the_readme_text_changed(view, lambda text: re.sub(r"(\(more than [0-9,]+ so far, every one caught\))", r"\g<1>7 gates", text, count=1)), check_the_numbers_or_raise, "the README states the quantity '7 gates'")
  else:
    controls_that_were_not_made.append("the controls of check 5 that need the evidence were not made: this copy has no mutation records, so the numbers are not recomputed")

  # ---- check 6: the commands
  def with_a_command_in_the_readme(command_text: str) -> TreeView:
    return with_the_readme_text_changed(view, lambda text: text + f"\nRun `{command_text}` next.\n")

  control("make without a target", with_a_command_in_the_readme("make"), check_the_commands_or_raise, "'make' without a target")
  control("a Python program that does not exist", with_a_command_in_the_readme("python tools/no_such_program.py"), check_the_commands_or_raise, "which does not exist")
  control("a node program with no suffix that does not exist", with_a_command_in_the_readme("node no_such_program"), check_the_commands_or_raise, "which does not exist")
  control("python without a program", with_a_command_in_the_readme("python -V"), check_the_commands_or_raise, "names no program")
  control("pip installing another package", with_a_command_in_the_readme("pip install some-other-package"), check_the_commands_or_raise, "which is not this package")
  control("python -m pip installing another package", with_a_command_in_the_readme("python -m pip install some-other-package"), check_the_commands_or_raise, "which is not this package")
  control("pip asking for an extra that does not exist", with_a_command_in_the_readme("pip install airs-zero-knowledge-privacy-recipes[no-such-extra]"), check_the_commands_or_raise, "asks for the extra")
  control("npm installing another package", with_a_command_in_the_readme("npm install some-other-package"), check_the_commands_or_raise, "which is not this package")
  control("npm running a script that package.json does not have", with_a_command_in_the_readme("npm run no-such-script"), check_the_commands_or_raise, "runs an npm script that package.json does not have")
  control("npm run without a script name", with_a_command_in_the_readme("npm run"), check_the_commands_or_raise, "runs an npm script that package.json does not have")
  control("a program that the gate does not know how to check", with_a_command_in_the_readme("npm publish"), check_the_commands_or_raise, "is not one that this gate knows how to check")
  control("a command with an unbalanced quote", with_a_command_in_the_readme("make 'help"), check_the_commands_or_raise, "unbalanced quotes")
  texts_of_the_readmes_without_commands = {name: re.sub(r"(?ms)^```(?:sh|bash|shell|console)\s*\n.*?^```", "", re.sub(r"`(?:make|python3?|node|npm|pip3?|\.venv312/bin/python)(?:\s[^`\n]*)?`", "`x`", text)) for name, text in view.recipe_readme_text_by_directory.items()}
  control("README files in which almost no command is left", dataclasses.replace(view, recipe_readme_text_by_directory=texts_of_the_readmes_without_commands), check_the_commands_or_raise, "commands were found in the README files")
  real_python_extra = sorted(view.python_extras_of_the_package)[0] if view.python_extras_of_the_package else None
  real_npm_script = sorted(view.npm_scripts_of_the_package)[0] if view.npm_scripts_of_the_package else None
  for right_command in ("pip install airs-zero-knowledge-privacy-recipes", "python -m pip install airs-zero-knowledge-privacy-recipes", "npm install airs-zero-knowledge-privacy-recipes", "make help"):
    require_that_the_check_accepts(f"the right command `{right_command}`", with_a_command_in_the_readme(right_command), check_the_commands_or_raise)
  if real_python_extra is not None:
    require_that_the_check_accepts("the right command to install an extra of the Python package", with_a_command_in_the_readme(f"pip install airs-zero-knowledge-privacy-recipes[{real_python_extra}]"), check_the_commands_or_raise)
  if real_npm_script is not None:
    require_that_the_check_accepts("the right command to run a script of the npm package", with_a_command_in_the_readme(f"npm run {real_npm_script}"), check_the_commands_or_raise)
  require_that_the_check_accepts("a command to run all the gates (the option --only is optional)", with_a_command_in_the_readme("python tools/run_all_gates.py"), check_the_commands_or_raise)
  require_that_the_check_accepts("the option --only given to a program that is not the runner of the gates", with_a_command_in_the_readme("python tools/verify_circuit_parameters.py --only no_such_gate_prefix_"), check_the_commands_or_raise)
  control("a gate prefix that matches no gate file", with_a_command_in_the_readme("python tools/run_all_gates.py --only gate_no_such_prefix_"), check_the_commands_or_raise, "which matches no gate file")
  control("a command in a fenced block that names a make target that does not exist", with_the_readme_text_changed(view, lambda text: text + "\n```bash\nmake no-such-target\n```\n"), check_the_commands_or_raise,
          "the make target 'no-such-target'")
  control("a command with the prompt sign in a fenced block that names a make target that does not exist", with_the_readme_text_changed(view, lambda text: text + "\n```sh\n$ make no-such-target\n```\n"), check_the_commands_or_raise,
          "the make target 'no-such-target'")
  require_that_the_check_accepts("a fenced block with a comment line and a right command", with_the_readme_text_changed(view, lambda text: text + "\n```bash\n# a comment line\nmake help\n```\n"), check_the_commands_or_raise)

  def with_exactly_this_many_commands_in_the_readmes(number_of_commands: int) -> TreeView:
    texts_with_the_commands = {facts.directory_name: ("Run `make help` here.\n" if position < number_of_commands else "Nothing to run here.\n") for position, facts in enumerate(RECIPES)}
    return dataclasses.replace(view, readme_text="# A README without commands\n", recipe_readme_text_by_directory=texts_with_the_commands)

  require_that_the_check_accepts("exactly 16 commands in the README files", with_exactly_this_many_commands_in_the_readmes(16), check_the_commands_or_raise)
  control("15 commands in the README files", with_exactly_this_many_commands_in_the_readmes(15), check_the_commands_or_raise, "only 15 commands were found")

  # ---- check 7: the privacy of the files
  for name_of_the_character, character in (("a left single quote", "\u2018"), ("a right single quote", "\u2019"), ("a left double quote", "\u201c"), ("a right double quote", "\u201d"), ("an en dash", "\u2013"), ("an em dash", "\u2014"), ("an ellipsis", "\u2026")):
    control(f"{name_of_the_character} in a README", with_the_readme_text_changed(view, lambda text, character=character: text + "\nIt is fine " + character + " really.\n"), check_the_privacy_or_raise, "plain ASCII only")
  for fragment_of_a_place in ("/home/", "/Users/", "C:\\", "C:/", "/tmp/", "/mnt/", "~/", "localhost", "127.0.0.1", "file://"):
    control(f"the fragment {fragment_of_a_place!r} of a place of a machine in a README", with_the_readme_text_changed(view, lambda text, fragment_of_a_place=fragment_of_a_place: text + "\nSee x" + fragment_of_a_place + "y for the notes.\n"),
            check_the_privacy_or_raise, "a path or place of a machine")
  for name_of_a_machine in ("cdc", "vaf", "rog", "gram16", "mini_aura", "vm11"):
    control(f"the machine {name_of_a_machine} named in a README", with_the_readme_text_changed(view, lambda text, name_of_a_machine=name_of_a_machine: text + "\nThe real key is on the machine " + name_of_a_machine + " today.\n"),
            check_the_privacy_or_raise, "names the machine")
  require_that_the_check_accepts("a README with letters that are not ASCII and are not among the refused characters", with_the_readme_text_changed(view, lambda text: text + "\nA caf\u00e9 in Z\u00fcrich.\n"), check_the_privacy_or_raise)
  return {"right_texts_that_were_accepted": accepted_descriptions, "controls_that_were_not_made_in_this_copy": controls_that_were_not_made, "probes_of_the_readers_that_gave_the_typed_answers": probes_of_the_readers}


def run_the_negative_controls_or_raise(view: TreeView, evidence: Dict[str, Any]) -> None:
  print("[8/8] negative controls (planted damage) ...")
  directory_begin = "<!-- BEGIN application directory"
  table_lines = [line for line in view.readme_text.splitlines() if line.startswith("| **")]
  require(len(table_lines) == 31, "the real README has no table of 31 rows to damage")
  evidence_of_the_controls: List[str] = []

  def control(description: str, damaged_view: TreeView, check: Callable[[TreeView, Dict[str, Any]], None], must_contain: str) -> None:
    expect_a_refusal(description, lambda: check(damaged_view, {}), must_contain)
    evidence_of_the_controls.append(description)

  control("a row removed from the directory", with_the_readme_text_changed(view, lambda text: text.replace(table_lines[5] + "\n", "", 1)), check_the_directory_or_raise, "rows are missing or added")
  control("two rows of the directory swapped", with_the_readme_text_changed(view, lambda text: text.replace(table_lines[3], "@@A@@").replace(table_lines[4], table_lines[3]).replace("@@A@@", table_lines[4])), check_the_directory_or_raise, "application cell is")
  control("a recipe of a row replaced by another", with_the_readme_text_changed(view, lambda text: text.replace("[R8](recipes/r8-invisible-reputation-presentation/)", "[R7](recipes/r7-person-fact-bound-to-agent-nickname/)", 1)), check_the_directory_or_raise, "the recipes are R")
  control("a recipe link of a row to a directory that does not exist", with_the_readme_text_changed(view, lambda text: text.replace("(recipes/r2-list-membership-property-proof/)", "(recipes/r2-no-such-directory/)", 1)), check_the_directory_or_raise, "links to 'recipes/r2-no-such-directory/'")
  control("a recipe link of a row that points at the README file instead of the directory", with_the_readme_text_changed(view, lambda text: text.replace("(recipes/r3-one-participation-per-hardware-unit/)", "(recipes/r3-one-participation-per-hardware-unit/README.md)", 1)), check_the_directory_or_raise, "the directory of R3")
  control("a question changed in a row", with_the_readme_text_changed(view, lambda text: text.replace("Does the participant meet a reputation threshold?", "Does the participant look reputable?")), check_the_directory_or_raise, "the question is")

  def move_the_recipe_guide_before_the_directory(text: str) -> str:
    directory_start = text.index("## Application directory")
    guide_start = text.index("## Recipe guide")
    guide_end = text.index("## How private reputation works")
    return text[:directory_start] + text[guide_start:guide_end] + text[directory_start:guide_start] + text[guide_end:]

  control("a README that does not open with the directory", with_the_readme_text_changed(view, move_the_recipe_guide_before_the_directory), check_the_directory_or_raise, "does not OPEN with the application directory")
  control("a CI badge of a workflow file that does not exist", with_the_readme_text_changed(view, lambda text: text.replace("/" + NAME_OF_THE_CI_WORKFLOW_FILE + "/badge.svg", "/no_such_workflow.yml/badge.svg")), check_the_links_or_raise, "exactly one CI badge")
  control("an anchor that is not a heading", with_the_readme_text_changed(view, lambda text: text.replace("](#status)", "](#no-such-heading)", 1)), check_the_links_or_raise, "is not a heading")
  control("a link to a file that does not exist", with_one_recipe_readme_changed(view, "r1-scoped-nickname-presentation", lambda text: text + "\nSee [the missing page](docs/NO_SUCH_PAGE.md).\n"), check_the_links_or_raise, "does not exist")
  control("a link to a private place", with_the_readme_text_changed(view, lambda text: text + "\nSee [notes](https://intranet.corp.example.internal/notes) and [more](https://rep-u-tation.com/x).\n"), check_the_links_or_raise, "private places and unknown hosts are refused")
  control("the section 'What it does NOT do' removed from a recipe README", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("## What it does NOT do", "## Notes")), check_the_recipe_readmes_or_raise, "What it does NOT do")
  control("a recipe README that names another recipe's section", with_one_recipe_readme_changed(view, "r4-speed-limit-numbered-tickets", lambda text: text.replace("Section 5.4", "Section 5.5", 1)), check_the_recipe_readmes_or_raise, "must name Section 5.4")
  control("a Python-only recipe README that shows JavaScript", with_one_recipe_readme_changed(view, "r9-hidden-qualification", lambda text: text + "\n```javascript\nimport x from \"y\";\n```\n"), check_the_recipe_readmes_or_raise, "shows code in")
  control("a two-language recipe README whose 'Use it' no longer names JavaScript", with_one_recipe_readme_changed(view, "r3-one-participation-per-hardware-unit", lambda text: text.replace("JavaScript: the same names", "The other language: the same names", 1)),
          check_the_recipe_readmes_or_raise, "does not name it")
  control("a Python-only recipe that stops saying so in its title", with_one_recipe_readme_changed(view, "r10-same-subject", lambda text: text.replace(" (Python only)", "", 1)), check_the_recipe_readmes_or_raise, "Python only")
  control("a limit section of R12 that does not name its gate", with_one_recipe_readme_changed(view, "r12-collective-approval", lambda text: re.sub(r"(?i)gate C7\.4", "the gate", text)), check_the_recipe_readmes_or_raise, "gate C7.4")
  control("the experimental label removed from R5 (title)", with_one_recipe_readme_changed(view, "r5-sealed-identifier-for-disclosure-agent", lambda text: re.sub(r"(?i)\s*\(experimental\)", "", text.split("\n", 1)[0], count=1) + "\n" + text.split("\n", 1)[1]), check_the_labels_or_raise, "title must say experimental")
  control("the experimental label removed from the recipe guide's R5", with_the_readme_text_changed(view, lambda text: text.replace("**Break-Glass Seal (experimental).**", "**Break-Glass Seal.**")), check_the_labels_or_raise, "R5 experimental")
  control("the word 'audited' used about the code", with_one_recipe_readme_changed(view, "r2-list-membership-property-proof", lambda text: text + "\nThis recipe has been audited.\n"), check_the_labels_or_raise, "audited or secure")
  if the_numbers_of_the_readme_can_be_recomputed_in_this_checkout(view):  # without the evidence of the master tree check 5 does not run, so its controls cannot be refused either
    control("a count of gates that is too high", with_the_readme_text_changed(view, lambda text: re.sub(r"More than [A-Za-z]+ automated gates", "More than five hundred automated gates", text, count=1).replace("five hundred", "500")), check_the_numbers_or_raise, "gates")
    control("a count of vector cases that is wrong", with_the_readme_text_changed(view, lambda text: re.sub(r"[0-9,]+ cases for R1 to R8", "689 cases for R1 to R8", text, count=1)), check_the_numbers_or_raise, "vector cases for R1 to R8")
    control("a number that no claim covers", with_the_readme_text_changed(view, lambda text: text + "\nProving takes 7 minutes on any machine.\n"), check_the_numbers_or_raise, "that no claim of this gate recomputes")
  else:
    evidence["check_8_the_three_controls_of_check_5_not_run_in_this_checkout"] = "check 5 does not run here (no evidence/), so its three planted damages were not made"
  control("a make target that does not exist", with_one_recipe_readme_changed(view, "r6-rotating-presence-tags", lambda text: text.replace("make test", "make no-such-target", 1)), check_the_commands_or_raise, "the Makefile does not have")
  control("a gate prefix that matches no gate", with_one_recipe_readme_changed(view, "r2-list-membership-property-proof", lambda text: text.replace("--only gate_c2_1_", "--only gate_c9_9_", 1)), check_the_commands_or_raise, "matches no gate file")
  control("an e-mail address in a README", with_the_readme_text_changed(view, lambda text: text + "\nWrite to someone@private-company.example for help.\n"), check_the_privacy_or_raise, "e-mail address")
  control("a path of a machine in a recipe README", with_one_recipe_readme_changed(view, "r7-person-fact-bound-to-agent-nickname", lambda text: text + "\nRun /home/someone/project/run.sh first.\n"), check_the_privacy_or_raise, "path or place of a machine")
  control("a machine of the developer fleet named in a README", with_the_readme_text_changed(view, lambda text: text + "\nThe real key is on the laptop rog.\n"), check_the_privacy_or_raise, "names the machine")

  def put_a_token_into_the_readme(text: str) -> str:
    return text + "\nTOKEN: " + "gh" + "p_" + "A" * 36 + "\n"

  control("a token in a README", with_the_readme_text_changed(view, put_a_token_into_the_readme), check_the_privacy_or_raise, "secret rule")
  # the controls that every weakened condition of the gate needs (added when the typed mutation entry of this gate was written)
  what_the_further_controls_report = plant_the_damage_that_each_weakened_condition_of_the_gate_needs(view, control, the_numbers_of_the_readme_can_be_recomputed_in_this_checkout(view))
  evidence["check_8_right_texts_that_were_accepted"] = what_the_further_controls_report["right_texts_that_were_accepted"]
  evidence["check_8_probes_of_the_readers_that_gave_the_typed_answers"] = what_the_further_controls_report["probes_of_the_readers_that_gave_the_typed_answers"]
  if what_the_further_controls_report["controls_that_were_not_made_in_this_copy"]:
    evidence["check_8_controls_that_were_not_made_in_this_copy"] = what_the_further_controls_report["controls_that_were_not_made_in_this_copy"]
  # the undamaged view still passes every check (the controls did not damage the real texts)
  for check in (check_the_directory_or_raise, check_the_links_or_raise, check_the_recipe_readmes_or_raise, check_the_labels_or_raise, check_the_numbers_or_raise, check_the_commands_or_raise, check_the_privacy_or_raise):
    check(view, {})
  evidence["check_8_planted_damage_refused_by_the_check_named"] = evidence_of_the_controls
  print("      PASS")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
# The checks, in order (the mutation meta-test runs them one by one)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------
STATE_OF_THE_RUN: Dict[str, Any] = {}


def get_the_view_of_the_real_tree() -> TreeView:
  if "view" not in STATE_OF_THE_RUN:
    STATE_OF_THE_RUN["view"] = build_the_tree_view_of_the_real_tree()
  return STATE_OF_THE_RUN["view"]


def make_a_check_that_reads_the_real_tree(number: int, label: str, check_function: Callable[[TreeView, Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/8] {label} ...")
    check_function(get_the_view_of_the_real_tree(), evidence)
    print("      PASS")
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


def run_check_8_negative_controls(evidence: Dict[str, Any]) -> None:
  run_the_negative_controls_or_raise(get_the_view_of_the_real_tree(), evidence)


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("the directory", make_a_check_that_reads_the_real_tree(1, "the README opens with the 31-row application directory of Appendix C, linked to the recipe directories", check_the_directory_or_raise)),
  ("the links", make_a_check_that_reads_the_real_tree(2, "every link and anchor of the 17 README files resolves; the draft link and the CI badge", check_the_links_or_raise)),
  ("the recipe READMEs", make_a_check_that_reads_the_real_tree(3, "the 16 recipe READMEs: sections, draft reference, languages, limits", check_the_recipe_readmes_or_raise)),
  ("the labels", make_a_check_that_reads_the_real_tree(4, "the experimental labels and the words that may not be used about the code", check_the_labels_or_raise)),
  ("the numbers", make_a_check_that_reads_the_real_tree(5, "every number of the README is recomputed from the project's files", check_the_numbers_or_raise)),
  ("the commands", make_a_check_that_reads_the_real_tree(6, "every command that a README names exists", check_the_commands_or_raise)),
  ("the privacy of the files", make_a_check_that_reads_the_real_tree(7, "no secret, e-mail address, path or machine name in a README", check_the_privacy_or_raise)),
  ("negative controls", run_check_8_negative_controls)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.2: THE PUBLIC FACE OF THE REPOSITORY ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_2_public_face", evidence)
  print()
  if "check_5_not_run_in_this_checkout" in evidence:
    print("NOTE: check 5 (the numbers of the README) was NOT RUN in this checkout, which has no evidence/; the other seven checks ran. The master tree runs all eight.")
  print(f"=== ALL PHASE 8 PUBLIC FACE (C8.2) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
