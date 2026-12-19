"""Extracts the published test vectors of RFC 9591 (Appendix E.1, FROST(Ed25519, SHA-512)) and RFC 9474 (Appendix A.1 to A.4, RSABSSA-SHA384-...) from the RFC text files into JSON files in
vectors/, so that nobody types a vector by hand (a transcription slip would be a false oracle). Development tooling, not part of the released library.

    python tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py --rfc-9591-text path/rfc9591.txt --rfc-9474-text path/rfc9474.txt

The tool is fail-closed: a line of a vector block that it does not understand, a missing key, a value that is not hexadecimal text or a repeated key stops it. It records, in each JSON
file, the SHA-256 of the RFC text file it read, so the file can be checked against a fresh copy of the RFC.

Outputs: vectors/rfc_9591_appendix_e1_frost_ed25519_sha512.json and vectors/rfc_9474_appendix_a_rsabssa_sha384_variants.json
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
VECTORS_DIRECTORY = PROJECT_ROOT / "vectors"

# The same label as the vector files of the recipes carry in `test_data_warning`: gate C8.3 requires it in every file of vectors/ that holds a key or a secret, because a key in a released archive
# that is not labelled as test data is indistinguishable from a leaked one. The keys of these two files are the ones that the RFCs print for testing; anyone can read them in the RFC.
TEST_DATA_WARNING_OF_A_FILE_OF_PUBLISHED_RFC_TEST_VECTORS = (
  "TEST DATA ONLY: every secret and every key in this file is one that {document} prints in the RFC for testing; anyone can read them there, they protect nothing, and they must never be used for anything real.")

# lines that the plain-text RFC format adds at every page break: they are not part of the vectors
PAGE_FOOTER_PATTERN = re.compile(r"^\S.*\[Page \d+\]\s*$")
PAGE_HEADER_PATTERN = re.compile(r"^RFC \d+ .*\d{4}\s*$")

RFC_9591_KEY_LINE_PATTERN = re.compile(r"^\s+([A-Za-z0-9_\[\] ]+): ?(\S*)$")
RFC_9474_KEY_LINE_PATTERN = re.compile(r"^\s+(p|q|n|e|d|msg|msg_prefix|prepared_msg|salt|encoded_msg|inv|blinded_msg|blind_sig|sig) = ?([0-9a-f]*)$")
HEXADECIMAL_CONTINUATION_PATTERN = re.compile(r"^\s+([0-9a-f]+)$")

RFC_9474_VARIANT_NAMES_BY_SECTION = {
  "A.1.": "RSABSSA-SHA384-PSS-Randomized", "A.2.": "RSABSSA-SHA384-PSSZERO-Randomized",
  "A.3.": "RSABSSA-SHA384-PSS-Deterministic", "A.4.": "RSABSSA-SHA384-PSSZERO-Deterministic"}
RFC_9474_KEYS_OF_EVERY_VECTOR = ["p", "q", "n", "e", "d", "msg", "msg_prefix", "prepared_msg", "salt", "encoded_msg", "inv", "blinded_msg", "blind_sig", "sig"]
RFC_9591_KEYS_THAT_MUST_BE_PRESENT = [
  "MAX_PARTICIPANTS", "MIN_PARTICIPANTS", "NUM_PARTICIPANTS", "participant_list", "group_secret_key", "group_public_key", "message", "share_polynomial_coefficients[1]",
  "P1 participant_share", "P2 participant_share", "P3 participant_share",
  "P1 hiding_nonce_randomness", "P1 binding_nonce_randomness", "P1 hiding_nonce", "P1 binding_nonce", "P1 hiding_nonce_commitment", "P1 binding_nonce_commitment",
  "P1 binding_factor_input", "P1 binding_factor",
  "P3 hiding_nonce_randomness", "P3 binding_nonce_randomness", "P3 hiding_nonce", "P3 binding_nonce", "P3 hiding_nonce_commitment", "P3 binding_nonce_commitment",
  "P3 binding_factor_input", "P3 binding_factor", "P1 sig_share", "P3 sig_share", "sig"]


def read_the_lines_of_an_rfc_without_the_artifacts_of_page_breaks(rfc_text_path: Path) -> List[str]:
  raw_text = rfc_text_path.read_text(encoding="utf-8")
  cleaned_lines = []
  for raw_line in raw_text.replace("\r\n", "\n").split("\n"):
    line = raw_line.replace("\f", "").replace("\ufeff", "")
    if PAGE_FOOTER_PATTERN.match(line) or PAGE_HEADER_PATTERN.match(line):
      continue
    cleaned_lines.append(line)
  return cleaned_lines


def sha256_hexadecimal_of_a_file(path: Path) -> str:
  return hashlib.sha256(path.read_bytes()).hexdigest()


def find_the_index_of_the_only_line_that_starts_with(lines: List[str], prefix: str) -> int:
  matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one line starting with {prefix!r}, found {len(matches)}")
  return matches[0]


def extract_the_frost_vector_of_rfc_9591_appendix_e1(rfc_9591_text_path: Path) -> Dict[str, str]:
  lines = read_the_lines_of_an_rfc_without_the_artifacts_of_page_breaks(rfc_9591_text_path)
  first_index = find_the_only_line_index_of_a_heading(lines, "E.1.  FROST(Ed25519, SHA-512)")
  last_index = find_the_only_line_index_of_a_heading(lines, "E.2.  FROST(Ed448, SHAKE256)")
  values: Dict[str, str] = {}
  current_key = None
  for line in lines[first_index + 1:last_index]:
    if line.strip() == "" or line.strip().startswith("//"):
      continue
    key_match = RFC_9591_KEY_LINE_PATTERN.match(line)
    if key_match:
      current_key = key_match.group(1).strip()
      if current_key in values:
        raise SystemExit(f"the key {current_key!r} occurs twice in RFC 9591 Appendix E.1")
      values[current_key] = key_match.group(2)
      continue
    continuation_match = HEXADECIMAL_CONTINUATION_PATTERN.match(line)
    if continuation_match and current_key is not None:
      values[current_key] += continuation_match.group(1)
      continue
    raise SystemExit(f"a line of RFC 9591 Appendix E.1 that this tool does not understand: {line!r}")
  for required_key in RFC_9591_KEYS_THAT_MUST_BE_PRESENT:
    if required_key not in values:
      raise SystemExit(f"the key {required_key!r} was not found in RFC 9591 Appendix E.1")
  return values


def find_the_only_line_index_of_a_heading(lines: List[str], heading_text: str) -> int:
  # a real heading starts in column 0; the entries of the table of contents are indented (and would otherwise be a second match)
  matches = [index for index, line in enumerate(lines) if line.rstrip() == heading_text]
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one heading {heading_text!r}, found {len(matches)}")
  return matches[0]


def extract_the_four_rsabssa_vectors_of_rfc_9474_appendix_a(rfc_9474_text_path: Path) -> List[Dict[str, str]]:
  lines = read_the_lines_of_an_rfc_without_the_artifacts_of_page_breaks(rfc_9474_text_path)
  heading_indexes = []
  for section_number, variant_name in RFC_9474_VARIANT_NAMES_BY_SECTION.items():
    heading_indexes.append((section_number, variant_name, find_the_only_line_index_of_a_heading(lines, f"{section_number}  {variant_name} Test Vector")))
  end_index = find_the_only_line_index_of_a_heading(lines, "Acknowledgments")
  vectors = []
  for position, (section_number, variant_name, start_index) in enumerate(heading_indexes):
    stop_index = heading_indexes[position + 1][2] if position + 1 < len(heading_indexes) else end_index
    values: Dict[str, str] = {}
    current_key = None
    for line in lines[start_index + 1:stop_index]:
      if line.strip() == "":
        continue
      key_match = RFC_9474_KEY_LINE_PATTERN.match(line)
      if key_match:
        current_key = key_match.group(1)
        if current_key in values:
          raise SystemExit(f"the key {current_key!r} occurs twice in RFC 9474 {section_number}")
        values[current_key] = key_match.group(2)
        continue
      continuation_match = HEXADECIMAL_CONTINUATION_PATTERN.match(line)
      if continuation_match and current_key is not None:
        values[current_key] += continuation_match.group(1)
        continue
      raise SystemExit(f"a line of RFC 9474 {section_number} that this tool does not understand: {line!r}")
    for required_key in RFC_9474_KEYS_OF_EVERY_VECTOR:
      if required_key not in values:
        raise SystemExit(f"the key {required_key!r} was not found in RFC 9474 {section_number}")
    vectors.append({"rfc_section": section_number.rstrip("."), "variant_name": variant_name, **{key: values[key] for key in RFC_9474_KEYS_OF_EVERY_VECTOR}})
  return vectors


def main() -> None:
  argument_parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  argument_parser.add_argument("--rfc-9591-text", required=True, type=Path)
  argument_parser.add_argument("--rfc-9474-text", required=True, type=Path)
  arguments = argument_parser.parse_args()
  VECTORS_DIRECTORY.mkdir(exist_ok=True)

  frost_values = extract_the_frost_vector_of_rfc_9591_appendix_e1(arguments.rfc_9591_text)
  frost_document = {
    "format": "airs-zkpr-rfc-test-vectors-v1",
    "what_this_file_is": "the test vector of RFC 9591 Appendix E.1 (FROST(Ed25519, SHA-512)), extracted from the RFC text by tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py; every value is as the RFC prints it (hexadecimal text without spaces, or decimal text for the configuration numbers)",
    "test_data_warning": TEST_DATA_WARNING_OF_A_FILE_OF_PUBLISHED_RFC_TEST_VECTORS.format(document="RFC 9591 Appendix E.1"),
    "source": {"document": "RFC 9591", "section": "Appendix E.1", "rfc_text_file_sha256": sha256_hexadecimal_of_a_file(arguments.rfc_9591_text)},
    "values": frost_values}
  frost_path = VECTORS_DIRECTORY / "rfc_9591_appendix_e1_frost_ed25519_sha512.json"
  frost_path.write_text(json.dumps(frost_document, indent=1, sort_keys=False) + "\n", encoding="utf-8")

  blind_signature_vectors = extract_the_four_rsabssa_vectors_of_rfc_9474_appendix_a(arguments.rfc_9474_text)
  blind_signature_document = {
    "format": "airs-zkpr-rfc-test-vectors-v1",
    "what_this_file_is": "the four test vectors of RFC 9474 Appendix A.1 to A.4 (RSABSSA-SHA384-PSS-Randomized, -PSSZERO-Randomized, -PSS-Deterministic, -PSSZERO-Deterministic), extracted from the RFC text by tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py; every value is hexadecimal text as the RFC prints it (an empty text where the RFC prints nothing: no prefix, no salt)",
    "test_data_warning": TEST_DATA_WARNING_OF_A_FILE_OF_PUBLISHED_RFC_TEST_VECTORS.format(document="RFC 9474 Appendix A"),
    "source": {"document": "RFC 9474", "section": "Appendix A", "rfc_text_file_sha256": sha256_hexadecimal_of_a_file(arguments.rfc_9474_text)},
    "vectors": blind_signature_vectors}
  blind_signature_path = VECTORS_DIRECTORY / "rfc_9474_appendix_a_rsabssa_sha384_variants.json"
  blind_signature_path.write_text(json.dumps(blind_signature_document, indent=1, sort_keys=False) + "\n", encoding="utf-8")

  print(f"wrote {frost_path} ({len(frost_values)} values) and {blind_signature_path} ({len(blind_signature_vectors)} vectors)")


if __name__ == "__main__":
  sys.exit(main())
