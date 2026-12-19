"""Extracts the published test vectors of RFC 8032 section 7.1 (Ed25519) from the RFC text file into vectors/rfc_8032_section_7_1_ed25519.json, so that nobody types a vector by hand (a
transcription slip would be a false oracle). Development tooling, not part of the released library. Gate C8.4 uses the file to test the Ed25519 verification of the browser shims.

    python tools/extract_the_test_vectors_of_rfc_8032_section_7_1_ed25519_into_a_json_file.py --rfc-8032-text path/rfc8032.txt

The tool is fail-closed: a line of a vector block that it does not understand, a missing field, a value that is not hexadecimal text, a length that is not the declared one, a repeated field, an
algorithm that is not Ed25519, or a number of vectors that is not five stops it. It records the SHA-256 of the RFC text file it read, so the file can be checked against a fresh copy of the RFC.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_PATH = PROJECT_ROOT / "vectors" / "rfc_8032_section_7_1_ed25519.json"

# The same label as the other vector files carry in `test_data_warning` (see tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py): gate C8.3 requires it in every file of vectors/
# that holds a key or a secret, because a key in a released archive that is not labelled as test data is indistinguishable from a leaked one. This file was first written without the label (2026-12-17);
# gate C8.3 found that on its first run (2026-12-18, "the vector files ['rfc_8032_section_7_1_ed25519.json'] of the wheel hold keys or secrets and do not say TEST DATA").
TEST_DATA_WARNING_OF_A_FILE_OF_PUBLISHED_RFC_TEST_VECTORS = (
  "TEST DATA ONLY: every secret and every key in this file is one that {document} prints in the RFC for testing; anyone can read them there, they protect nothing, and they must never be used for anything real.")

# lines that the plain-text RFC format adds at every page break: they are not part of the vectors
PAGE_FOOTER_PATTERN = re.compile(r"^\S.*\[Page \d+\]\s*$")
PAGE_HEADER_PATTERN = re.compile(r"^RFC \d+ .*\d{4}\s*$")

VECTOR_HEADING_PATTERN = re.compile(r"^   -----(TEST [0-9]+|TEST SHA\(abc\))$")
FIELD_LABEL_PATTERN = re.compile(r"^   (ALGORITHM|SECRET KEY|PUBLIC KEY|MESSAGE \(length ([0-9]+) bytes?\)|SIGNATURE):$")
HEXADECIMAL_LINE_PATTERN = re.compile(r"^   ([0-9a-f]+)$")
NAMES_OF_THE_VECTORS_THAT_MUST_BE_FOUND = ["TEST 1", "TEST 2", "TEST 3", "TEST 1024", "TEST SHA(abc)"]


def read_the_lines_of_an_rfc_without_the_artifacts_of_page_breaks(rfc_text_path: Path) -> List[str]:
  cleaned_lines = []
  for raw_line in rfc_text_path.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n"):
    line = raw_line.replace("\f", "").replace("\ufeff", "")
    if PAGE_FOOTER_PATTERN.match(line) or PAGE_HEADER_PATTERN.match(line):
      continue
    cleaned_lines.append(line)
  return cleaned_lines


def find_the_only_line_index_of_a_heading(lines: List[str], heading_text: str) -> int:
  # a real heading starts in column 0; the entries of the table of contents are indented
  matches = [index for index, line in enumerate(lines) if line.rstrip() == heading_text]
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one heading {heading_text!r}, found {len(matches)}")
  return matches[0]


def extract_the_vectors_of_section_7_1(rfc_8032_text_path: Path) -> List[Dict[str, str]]:
  lines = read_the_lines_of_an_rfc_without_the_artifacts_of_page_breaks(rfc_8032_text_path)
  first_index = find_the_only_line_index_of_a_heading(lines, "7.1.  Test Vectors for Ed25519")
  last_index = find_the_only_line_index_of_a_heading(lines, "7.2.  Test Vectors for Ed25519ctx")
  vectors: List[Dict[str, str]] = []
  current_vector = None
  current_field = None
  declared_message_length = None
  in_the_introduction = True
  for line in lines[first_index + 1:last_index]:
    if line.strip() == "":
      continue
    heading_match = VECTOR_HEADING_PATTERN.match(line)
    if heading_match:
      in_the_introduction = False
      current_vector = {"name": heading_match.group(1)}
      current_field = None
      vectors.append(current_vector)
      continue
    if line == "   -----":
      current_vector = None
      continue
    if in_the_introduction:
      continue  # the paragraph that says where the vectors come from
    if current_vector is None:
      raise SystemExit(f"a line of RFC 8032 section 7.1 outside a vector that this tool does not understand: {line!r}")
    label_match = FIELD_LABEL_PATTERN.match(line)
    if label_match:
      label = label_match.group(1)
      if label.startswith("MESSAGE"):
        current_field = "message_hexadecimal"
        declared_message_length = int(label_match.group(2))
        current_vector["message_length_declared_by_the_rfc"] = str(declared_message_length)
      else:
        current_field = {"ALGORITHM": "algorithm", "SECRET KEY": "secret_key_hexadecimal", "PUBLIC KEY": "public_key_hexadecimal", "SIGNATURE": "signature_hexadecimal"}[label]
      if current_field in current_vector:
        raise SystemExit(f"{current_vector['name']}: the field {current_field!r} occurs twice")
      current_vector[current_field] = ""
      continue
    if current_field == "algorithm":
      if line.strip() != "Ed25519":
        raise SystemExit(f"{current_vector['name']}: the algorithm is {line.strip()!r}, not Ed25519")
      current_vector["algorithm"] = "Ed25519"
      continue
    hexadecimal_match = HEXADECIMAL_LINE_PATTERN.match(line)
    if hexadecimal_match and current_field in ("secret_key_hexadecimal", "public_key_hexadecimal", "message_hexadecimal", "signature_hexadecimal"):
      current_vector[current_field] += hexadecimal_match.group(1)
      continue
    raise SystemExit(f"a line of RFC 8032 section 7.1 that this tool does not understand: {line!r}")
  names_found = [vector["name"] for vector in vectors]
  if names_found != NAMES_OF_THE_VECTORS_THAT_MUST_BE_FOUND:
    raise SystemExit(f"the vectors found are {names_found}, not {NAMES_OF_THE_VECTORS_THAT_MUST_BE_FOUND}")
  for vector in vectors:
    for required_field, number_of_octets in (("secret_key_hexadecimal", 32), ("public_key_hexadecimal", 32), ("signature_hexadecimal", 64)):
      if required_field not in vector or len(vector[required_field]) != 2 * number_of_octets:
        raise SystemExit(f"{vector['name']}: {required_field} is missing or has not {number_of_octets} octets")
    if "message_hexadecimal" not in vector or len(vector["message_hexadecimal"]) != 2 * int(vector["message_length_declared_by_the_rfc"]):
      raise SystemExit(f"{vector['name']}: the message is missing or its length is not the declared {vector.get('message_length_declared_by_the_rfc')}")
    if vector.get("algorithm") != "Ed25519":
      raise SystemExit(f"{vector['name']}: no algorithm line")
  return vectors


def main() -> None:
  argument_parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  argument_parser.add_argument("--rfc-8032-text", required=True, type=Path)
  arguments = argument_parser.parse_args()
  vectors = extract_the_vectors_of_section_7_1(arguments.rfc_8032_text)
  document = {
    "format": "airs-zkpr-rfc-test-vectors-v1",
    "what_this_file_is": "the Ed25519 test vectors of RFC 8032 section 7.1, extracted from the RFC text by tools/extract_the_test_vectors_of_rfc_8032_section_7_1_ed25519_into_a_json_file.py; every value is as the RFC prints it (hexadecimal text without spaces)",
    "test_data_warning": TEST_DATA_WARNING_OF_A_FILE_OF_PUBLISHED_RFC_TEST_VECTORS.format(document="RFC 8032 section 7.1"),
    "source": {"rfc": "RFC 8032", "section": "7.1", "sha256_of_the_rfc_text_file_that_was_read": hashlib.sha256(arguments.rfc_8032_text.read_bytes()).hexdigest()},
    "values": {"vectors": vectors},
  }
  OUTPUT_PATH.parent.mkdir(exist_ok=True)
  OUTPUT_PATH.write_text(json.dumps(document, indent=1, sort_keys=False) + "\n", encoding="utf-8")
  sys.stdout.write(f"wrote {OUTPUT_PATH.relative_to(PROJECT_ROOT)} ({len(vectors)} vectors)\n")


if __name__ == "__main__":
  main()
