"""Phase 7 gate C7.6 R14 SEALED EVIDENCE (own code, in BOTH languages): a record of claims is committed with one fresh salt per claim (the disclosure form of RFC 9901 Section 4.2: base64url of the JSON array
[salt, name, value], digest = base64url of SHA-256 of that text), the commitment of the record is the RFC 9162 tree hash of the claims' sorted digests, an append-only log in the form of RFC 9162 (Merkle tree
hash with the 0x00 and 0x01 prefixes, signed tree heads by Ed25519 with a timestamp, inclusion proofs, consistency proofs) stores the commitment together with the REAL R1 nickname of the committer at the
scope of the log, and later the committer DISCLOSES chosen claims and proves with a second REAL R1 presentation (a Groth16 proof of this repository) that it is the party that logged the record.

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R1 parameters built (`make parameters`); Node 20. No network. About 10 real presentations (3 to 4 s each to make, 1 to 2 s
each to check): about 1 to 1.5 minutes (46 s when it was first run to the end, 79.1 s on 2026-12-17).

What this file writes itself (never taken from the library it tests, tools/phase7_sealed_evidence_gate_helpers.py): the Merkle tree hash, the inclusion path and the consistency proof as the RECURSIVE definitions of
RFC 9162 Section 2.1 (the library works with bit-by-bit iterative steps), the recursive reconstruction that is the gate's own verifier of both proofs, the seven-leaf example of RFC 9162 Section 2.1.5 with its
named nodes, the disclosure text of RFC 9901 Section 4.2.1 with its own JSON string escaping and the examples of RFC 9901 (typed here from the RFC text: the family_name disclosure with its digest, three other
encodings of the same claim and the array-element disclosure of Section 4.2.2), the commitment of a record, the bundle digest, the log entry, the signed text of a tree head, the two challenges that cover a
submission and a disclosure, every expected reason code and every expected count (typed here); the two standard Ed25519 verifiers (the `cryptography` package and, in a process of its own, `crypto.verify` of Node).

Checks (all GATED; the JavaScript library is driven through one Node session, so both languages run the same scenario with the same inputs):
  1. THE ORACLES AND BOTH LIBRARIES AGREE: the examples of RFC 9901 (disclosure, digest, three encodings of one claim that must all parse to the same claim and hash as typed, the array-element disclosure refused);
     the disclosure text of many claims (quotes, backslashes, control characters, DEL, U+2028, characters above U+FFFF, the longest allowed value) equals the oracle's in both languages; the log entry, the signed
     text of a tree head, the bundle digest and both covering challenges equal the oracle's; neither R14 file imports a third-party library (own code and the standard Ed25519 of the language).
  2. THE RFC 9162 CORE: for EVERY size from 0 to 17 the tree hash, for every leaf of every size the inclusion path, for EVERY pair of sizes from 1 to 17 the consistency proof equal the recursive oracle's, in both
     languages; every proof is accepted by BOTH languages' verifiers and by the gate's own recursive verifier; thousands of damaged proofs (one bit of each element, a dropped, an added and a swapped element, a
     wrong leaf, index, size or root) get from each language's verifier exactly the verdict of the oracle (the gate's own recursive verifier, which holds what a verifier holds: sizes, roots and a list of hashes,
     and no leaf; a proof whose shape fits two sizes, such as the proof of 1 to 3 that also fits 1 to 4, is accepted for both by the RFC's algorithm, so the sizes of a head are bound only by the head's
     signature; the first version of this gate compared with the roots of the gate's own leaves and was wrong about exactly that); the seven-leaf example of RFC 9162 Section 2.1.5 (named nodes, four
     inclusion proofs, three consistency proofs); the requests that the tree cannot answer are refused with their reason codes.
  3. THE HONEST FLOW WITH REAL PRESENTATIONS, once with the party in Python and once with the party in JavaScript, the log of the party's language and a replica log in the other language that gets the same
     submission: the record commitment, the log entries, the signed tree heads (Ed25519 is deterministic) and the proofs are IDENTICAL in both languages and equal the oracle's; both tree heads verify under
     both standard Ed25519 verifiers over the oracle's signed text; the disclosure is accepted by both languages' verifiers with exactly the chosen claims and the committer's nickname; nothing else of the
     record (no other name, value or salt) is in what the verifier receives; an earlier tree head proves the earlier time.
  4. THE REFUSALS OF A DISCLOSURE, each with its own reason code and the same in both languages: a changed value or salt, a claim that was not committed, the path of another tree, swapped positions, a repeated
     claim, a bundle of another size, every malformed bundle and disclosure, every damaged inclusion proof, another entry, a malformed entry, every damaged or foreign tree head (signature, timestamp, size, root,
     another log, another key, the future with its boundary), the time limit with its boundary, the presentation made for another bundle, another challenge, another origin, a list that is not trusted, another
     agent (valid proof, other nickname), a replay, and a presentation that is not an object.
  5. THE SUBMISSION AND THE LOG'S HONESTY: submissions with a presentation for another commitment or count or challenge, a replay, another origin or period, an untrusted list, no object; entries that the log
     refuses to hold; and what a MONITOR does with two tree heads and a consistency proof: accepts an honest extension (several size pairs), refuses a forked log, a log that forgot an entry, a damaged,
     an extended or an empty proof, heads out of order, a damaged signature and another log's head.
  6. THE SALTS: random salts are 32 octets, never repeat, and make two records of the same claims differ; without the claim's salt a guess at a small-range value cannot be tested against the commitment (the
     gate tries every value of 0 to 99 with ten wrong salts: no leaf; with the true salt exactly one); the order of the claims does not change the commitment.
  7. WHAT IT DOES NOT DO (shown): a claim is disclosed exactly or not at all (no range or order proof; the verifier has no parameter for one); the log proves WHEN and WHO, not that a claim is true (a false claim is
     disclosed and accepted); the time is the log's own word (a head that a dishonest log back-dated is accepted by a verifier that holds no other head, and refused by a monitor that holds the honest one); the
     number of claims is visible (in the entry and in the bundle, no decoys); the nickname of the committer is in the log for everybody who reads it.
  8. NOTHING PRIVATE, THE LIMITS AND THE NEGATIVE CONTROLS: every text of the run (presentations, bundles, entries, heads, the texts that a record and a log show about themselves, every refusal message) is
     scanned for the committers' secrets, every salt, every claim value and the log's signing seed; none is found; the limits of a record, a claim, a log identifier, a seed, a tree head and an entry are the same in
     both languages; the oracles are not vacuous and both standard verifiers refuse a head with one bit changed.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_6_r14_sealed_evidence.json
Approximate runtime: about 1 to 1.5 minutes (79.1 s on the shared machine on 2026-12-17 with other jobs running, see `total_seconds` in the evidence file; 46 s when it was first run to the end).
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import inspect
import json
import re
import secrets
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
import phase7_sealed_evidence_gate_helpers as evidence_helpers  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from phase7_node_session import AsMap, NodeSessionDrivingTheJavascriptRecipes  # noqa: E402

NUMBER_OF_CHECKS = 8
NOW = phase7_helpers.PHASE_7_WORLD_CLOCK_UNIX_SECONDS
LOG_ORIGIN = "https://evidence-log.example"
OTHER_ORIGIN = "https://other-evidence-log.example"
LOG_IDENTIFIER = "evidence-log-one"
OTHER_LOG_IDENTIFIER = "evidence-log-two"
SIGNING_SEED_OF_THE_LOG = bytes(range(32))  # TEST DATA
SIGNING_SEED_OF_ANOTHER_LOG = bytes(range(100, 132))  # TEST DATA
POSITION_IN_THE_AGENTS_LIST_OF_THE_COMMITTER = 7
POSITION_IN_THE_AGENTS_LIST_OF_ANOTHER_AGENT = 8
CLAIMS_OF_THE_RECORD = {  # TEST DATA: a delivery record
  "delivery_id": "D-1001", "delivered_at": "2026-12-15T10:00:00Z", "temperature_celsius": "4", "signed_by": "carrier-77", "destination": "warehouse 12"}
NAMES_OF_THE_CHOSEN_CLAIMS = ["delivery_id", "temperature_celsius"]
NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED = ["delivered_at", "signed_by", "destination"]
NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY = 3
NUMBER_OF_FILLER_ENTRIES_AFTER_THE_COMMITTERS_ENTRY = 2
TIMESTAMP_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION = NOW - 600
TIMESTAMP_OF_THE_FINAL_HEAD = NOW - 300
SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION = NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY + 1
SIZE_OF_THE_FINAL_HEAD = SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION + NUMBER_OF_FILLER_ENTRIES_AFTER_THE_COMMITTERS_ENTRY
MAXIMUM_CLAIMS_IN_A_RECORD = 4096
MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE = 4096
MAXIMUM_CLOCK_SKEW_IN_SECONDS = 300
LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY = 2 ** 53 - 1
# A canonical nonzero challenge text that no verifier of this gate ever issued (its top octet 0x12 keeps the value below the field's modulus)
FRESH_CHALLENGE_WIRE_TEXT_FOR_THE_TESTS_OF_THE_PURE_FUNCTIONS = "0x" + "12" * 31 + "15"

# RFC 9901 Section 4.2.1 and 4.2.3 (typed from the RFC text): the disclosure of family_name = "M\u00f6bius" with the salt below, and its digest.
RFC_9901_SALT_OF_THE_EXAMPLE = "_26bc4LT-ac6q2KI6cBW5es"
RFC_9901_DISCLOSURE_OF_THE_EXAMPLE = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
RFC_9901_DIGEST_OF_THE_EXAMPLE = "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"
# Section 4.2.1 says that these three strings "are all valid and encode the same claim value": the Unicode umlaut written as an escape, no white space, newline characters between the elements.
RFC_9901_OTHER_ENCODINGS_OF_THE_SAME_CLAIM = [
  "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNXHUwMGY2Yml1cyJd",
  "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd",
  "WwoiXzI2YmM0TFQtYWM2cTJLSTZjQlc1ZXMiLAoiZmFtaWx5X25hbWUiLAoiTcO2Yml1cyIKXQ"]
# Section 4.2.2: the disclosure of an ARRAY ELEMENT (two elements). R14 holds object properties only, so it must refuse it.
RFC_9901_DISCLOSURE_OF_AN_ARRAY_ELEMENT = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


def require_the_refusal(action: Callable[[], Any], expected_reason_code: str, description: str) -> None:
  """The call must be refused by the library with exactly this reason code (the text of the refusal is kept for the secret scan of check 8)."""
  try:
    action()
  except evidence_helpers.SealedEvidenceLibraryRefusal as refusal:
    _STATE["texts_to_scan"].append(str(refusal))
    require_that(refusal.reason_code == expected_reason_code, f"{description}: the reason code", f"expected {expected_reason_code!r}, got {refusal.reason_code!r} ({refusal.error_name})")
    return
  raise AssertionError(f"{description}: expected a refusal with {expected_reason_code!r} but the call returned")


# ------------------------------------------------------------------------------------------------------------------------------------ the libraries and the worlds of this gate

def get_the_libraries_and_worlds() -> Dict[str, Any]:
  if "session" not in _STATE:
    began = time.time()
    session = NodeSessionDrivingTheJavascriptRecipes(evidence_helpers.MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R14)
    _STATE["session"] = session
    _STATE["python"] = evidence_helpers.SealedEvidenceInPython()
    _STATE["javascript"] = evidence_helpers.SealedEvidenceInJavascript(session)
    _STATE["agents_world"] = load_or_build_test_world("phase7_agents", 100, "phase7-agents-list", 1, NOW - 3600)
    _STATE["other_world"] = load_or_build_test_world("phase7_other_publisher", 100, "phase7-other-list", 1, NOW - 3600)
    _STATE["texts_to_scan"] = []
    _STATE["secrets_to_scan_for"] = {}
    _STATE["strings_that_must_not_appear"] = {}
    print(f"      (the Node session and the worlds of the agents were ready in {time.time() - began:.1f} s)")
  return _STATE


def close_the_node_session() -> None:
  if "session" in _STATE:
    _STATE["session"].close()


def the_other_language_name(language_name: str) -> str:
  return "javascript" if language_name == "python" else "python"


def remember_a_text_for_the_secret_scan(text_or_value: Any) -> None:
  _STATE["texts_to_scan"].append(text_or_value if isinstance(text_or_value, str) else json.dumps(text_or_value, sort_keys=True, default=lambda value: bytes(value).hex()))


def remember_a_secret_for_the_secret_scan(what_it_is: str, secret_text_or_scalar: Any) -> None:
  _STATE["secrets_to_scan_for"][what_it_is] = secret_text_or_scalar


def make_a_random_fresh_challenge_wire_text() -> str:
  """A fresh challenge of a verifier: 31 random octets, read big-endian, written as 0x and 64 hexadecimal digits (the top octet is zero, so the value is below the field's modulus)."""
  return "0x" + format(int.from_bytes(secrets.token_bytes(31), "big"), "064x")


def make_the_test_salts_of_the_claims(claims: Dict[str, str], seed_text: str) -> Dict[str, str]:
  """TEST DATA: one salt per claim (32 octets in base64url, 43 characters), derived from a seed text and the claim name, so that the gate knows every salt (to scan for it and to compute the oracle)."""
  return {name: base64.urlsafe_b64encode(hashlib.sha256(f"airs-zkpr-gate-c7-6/test-salt/{seed_text}/{name}".encode("utf-8")).digest()).decode("ascii").rstrip("=") for name in claims}


def flip_one_bit_of_a_hexadecimal_text(hexadecimal_text: str, character_position: int = 0) -> str:
  """The same text with one bit of one hexadecimal digit changed (still lowercase hexadecimal of the same length)."""
  digit = int(hexadecimal_text[character_position], 16) ^ 1
  return hexadecimal_text[:character_position] + format(digit, "x") + hexadecimal_text[character_position + 1:]


# ------------------------------------------------------------------------------------------------------------------------------------ check 1: the oracles, the RFC 9901 examples and the imports

TEXTS_OF_THE_CLAIMS_FOR_THE_ORACLE_COMPARISONS = [
  ("delivery_id", "D-1001"), ("x", ""), ("", "an empty name"), ("quote", 'she said "no"'), ("backslash", "C:\\temp\\new"), ("controls", "tab\there\nnewline\rreturn\bback\fform"),
  ("low_controls", "".join(chr(code_point) for code_point in range(0, 32))), ("del_and_line_separators", "a\u007fb\u2028c\u2029d"), ("umlaut", "M\u00f6bius"),
  ("japanese", "\u5c71\u7530\u592a\u90ce"), ("above_the_basic_plane", "smile \U0001F600 and \U00010348"), ("slash_and_apostrophe", "a/b'c"),
  ("longest_value", "v" * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE), ("longest_value_of_four_octet_characters", "\U0001F600" * (MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE // 4))]


def run_check_1_the_oracles_the_rfc_9901_examples_and_the_imports(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the oracles and both libraries agree, the examples of RFC 9901 hold, and no third-party library is imported")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both_libraries = (python_library, javascript_library)
  # --- the oracle itself reproduces the RFC's example (so that its agreement with the libraries means something)
  require_that(evidence_helpers.oracle_disclosure_text(RFC_9901_SALT_OF_THE_EXAMPLE, "family_name", "M\u00f6bius") == RFC_9901_DISCLOSURE_OF_THE_EXAMPLE, "the gate's own oracle makes the disclosure of RFC 9901 Section 4.2.1")
  require_that(evidence_helpers.oracle_digest_text_of_a_disclosure(RFC_9901_DISCLOSURE_OF_THE_EXAMPLE) == RFC_9901_DIGEST_OF_THE_EXAMPLE, "the gate's own oracle makes the digest of RFC 9901 Section 4.2.3")
  for library in both_libraries:
    require_that(library.make_the_disclosure_text_of_one_claim("family_name", "M\u00f6bius", RFC_9901_SALT_OF_THE_EXAMPLE) == RFC_9901_DISCLOSURE_OF_THE_EXAMPLE,
                 f"{library.language_name}: the disclosure of the example of RFC 9901 Section 4.2.1")
    require_that(library.compute_the_digest_text_of_a_disclosure(RFC_9901_DISCLOSURE_OF_THE_EXAMPLE) == RFC_9901_DIGEST_OF_THE_EXAMPLE, f"{library.language_name}: the digest of the example of RFC 9901 Section 4.2.3")
    require_that(library.parse_a_disclosure_text(RFC_9901_DISCLOSURE_OF_THE_EXAMPLE) == (RFC_9901_SALT_OF_THE_EXAMPLE, "family_name", "M\u00f6bius"), f"{library.language_name}: the example parses to its three texts")
    digests_of_the_encodings = set()
    for other_encoding in RFC_9901_OTHER_ENCODINGS_OF_THE_SAME_CLAIM:
      require_that(library.parse_a_disclosure_text(other_encoding) == (RFC_9901_SALT_OF_THE_EXAMPLE, "family_name", "M\u00f6bius"),
                   f"{library.language_name}: another encoding of the same claim (RFC 9901 Section 4.2.1) parses to the same three texts", other_encoding[:24])
      digest_text = library.compute_the_digest_text_of_a_disclosure(other_encoding)
      require_that(digest_text == evidence_helpers.oracle_digest_text_of_a_disclosure(other_encoding), f"{library.language_name}: the digest of another encoding is taken over the text as it is, as the RFC says")
      require_that(digest_text != RFC_9901_DIGEST_OF_THE_EXAMPLE, f"{library.language_name}: another encoding has another digest (the digest is over the encoded text, not over the claim)")
      digests_of_the_encodings.add(digest_text)
    require_that(len(digests_of_the_encodings) == 3, f"{library.language_name}: the three other encodings have three different digests")
    require_the_refusal(lambda: library.parse_a_disclosure_text(RFC_9901_DISCLOSURE_OF_AN_ARRAY_ELEMENT), "disclosure_malformed",
                        f"{library.language_name}: the disclosure of an array element (RFC 9901 Section 4.2.2, two elements) is not a claim of a record")
    # the digest function is public: a text that is not base64url has no digest (found by the mutation meta-test: a JavaScript pattern without its start anchor took any text and gave it a digest)
    for text_that_is_not_base64url in ("ab+/cd", "ab cd", "ab=", "\u00e9tude", "ab\ncd", "ab\n", 5, None):
      require_the_refusal(lambda: library.compute_the_digest_text_of_a_disclosure(text_that_is_not_base64url), "disclosure_malformed",
                          f"{library.language_name}: a text that is not base64url has no digest ({text_that_is_not_base64url!r})")
  print("      the example of RFC 9901 (disclosure and digest) is reproduced by the oracle and both libraries; three other encodings parse and hash as the RFC says; an array-element disclosure is refused; "
        "eight texts that are not base64url have no digest")

  # --- the disclosure text of many claims: the oracle writes the JSON string escaping itself
  number_of_comparisons = 0
  for claim_name, claim_value in TEXTS_OF_THE_CLAIMS_FOR_THE_ORACLE_COMPARISONS:
    salt_text = base64.urlsafe_b64encode(hashlib.sha256(claim_name.encode("utf-8") + b"/salt").digest()).decode("ascii").rstrip("=")
    expected_disclosure = evidence_helpers.oracle_disclosure_text(salt_text, claim_name, claim_value)
    for library in both_libraries:
      disclosure = library.make_the_disclosure_text_of_one_claim(claim_name, claim_value, salt_text)
      require_that(disclosure == expected_disclosure, f"{library.language_name}: the disclosure text of a claim equals the oracle's", f"{claim_name!r}")
      require_that(library.compute_the_digest_text_of_a_disclosure(disclosure) == evidence_helpers.oracle_digest_text_of_a_disclosure(disclosure), f"{library.language_name}: the digest equals the oracle's", f"{claim_name!r}")
      require_that(library.parse_a_disclosure_text(disclosure) == (salt_text, claim_name, claim_value), f"{library.language_name}: the disclosure parses back to the same three texts", f"{claim_name!r}")
      number_of_comparisons += 1
  print(f"      {number_of_comparisons} disclosures of claims with quotes, backslashes, control characters, DEL, U+2028, characters above U+FFFF and the longest values equal the oracle's (own JSON escaping) and parse back")

  # --- the log entry, the signed text of a tree head, the bundle digest and the two covering challenges
  nickname_wire_text = "0x" + "ab" * 32
  commitment = hashlib.sha256(b"a record commitment for the comparison").digest()
  for claim_count in (1, 2, 5, MAXIMUM_CLAIMS_IN_A_RECORD):
    expected_entry = evidence_helpers.oracle_log_entry_octets(nickname_wire_text, commitment, claim_count)
    for library in both_libraries:
      require_that(library.make_the_log_entry_octets(nickname_wire_text, commitment, claim_count) == expected_entry, f"{library.language_name}: the log entry equals the oracle's", f"count {claim_count}")
      require_that(library.parse_the_log_entry_octets(expected_entry) == (nickname_wire_text, commitment, claim_count), f"{library.language_name}: the oracle's entry parses to its three parts", f"count {claim_count}")
  for identifier, size, timestamp in (("a", 0, 0), (LOG_IDENTIFIER, 6, NOW), ("x" * 64, LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY, LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY), ("a-b-c", 2 ** 40, 1)):
    root = hashlib.sha256(f"{identifier}{size}".encode("ascii")).digest()
    for library in both_libraries:
      require_that(library.compute_the_signed_text_octets_of_a_tree_head(identifier, size, timestamp, root) == evidence_helpers.oracle_signed_text_of_a_tree_head(identifier, size, timestamp, root),
                   f"{library.language_name}: the signed text of a tree head equals the oracle's", f"{identifier!r} {size} {timestamp}")
  record_for_the_bundle = {language_name: libraries[language_name].seal_a_record_of_claims(CLAIMS_OF_THE_RECORD, make_the_test_salts_of_the_claims(CLAIMS_OF_THE_RECORD, "bundle-digest")) for language_name in ("python", "javascript")}
  for chosen_names in (["delivery_id"], NAMES_OF_THE_CHOSEN_CLAIMS, list(CLAIMS_OF_THE_RECORD)):
    bundle = python_library.make_a_disclosure_bundle(record_for_the_bundle["python"], chosen_names)
    require_that(javascript_library.make_a_disclosure_bundle(record_for_the_bundle["javascript"], chosen_names) == bundle, "both languages make the same bundle for the same record, salts and chosen claims", f"{chosen_names}")
    expected_bundle_digest = evidence_helpers.oracle_digest_octets_of_a_disclosure_bundle(bundle)
    for library in both_libraries:
      require_that(library.compute_the_digest_octets_of_a_disclosure_bundle(bundle) == expected_bundle_digest, f"{library.language_name}: the bundle digest equals the oracle's", f"{chosen_names}")
      for entry_index in (0, 3, 2 ** 40):
        fresh = make_a_random_fresh_challenge_wire_text()
        require_that(library.make_the_challenge_that_covers_a_disclosure(fresh, entry_index, bundle) == evidence_helpers.oracle_challenge_that_covers_a_disclosure(fresh, entry_index, bundle),
                     f"{library.language_name}: the challenge that covers a disclosure equals the oracle's", f"index {entry_index}")
  for claim_count in (1, 5, MAXIMUM_CLAIMS_IN_A_RECORD):
    for library in both_libraries:
      fresh = make_a_random_fresh_challenge_wire_text()
      require_that(library.make_the_challenge_that_covers_a_record_commitment(fresh, commitment, claim_count) == evidence_helpers.oracle_challenge_that_covers_a_submission(fresh, commitment, claim_count),
                   f"{library.language_name}: the challenge that covers a submission equals the oracle's", f"count {claim_count}")
  print("      the log entry, the signed text of a tree head, the bundle digest, the challenge of a submission and the challenge of a disclosure of both libraries equal the gate's own definitions")

  # --- the imports of the two R14 files: the standard library, `cryptography` (Ed25519), this package
  python_recipe_path = PROJECT_ROOT / "recipes" / "r14-sealed-evidence" / "python" / "sealed_evidence.py"
  imported_top_level_python_names = set()
  for node in ast.walk(ast.parse(python_recipe_path.read_text(encoding="utf-8"))):
    if isinstance(node, ast.Import):
      imported_top_level_python_names.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
      imported_top_level_python_names.add(node.module.split(".")[0])
  allowed_python_names = {"__future__", "base64", "hashlib", "json", "re", "secrets", "struct", "threading", "time", "typing", "airs_zero_knowledge_privacy_recipes", "cryptography"}
  require_that(len(imported_top_level_python_names) >= 8 and "cryptography" in imported_top_level_python_names, "the scan of the Python imports finds the imports that the file has (the scan is not vacuous)", f"{sorted(imported_top_level_python_names)}")
  require_that(imported_top_level_python_names <= allowed_python_names, "the Python R14 file imports only the standard library, this package and `cryptography`", f"{sorted(imported_top_level_python_names - allowed_python_names)}")
  javascript_recipe_text = (PROJECT_ROOT / "recipes" / "r14-sealed-evidence" / "javascript" / "sealed_evidence.mjs").read_text(encoding="utf-8")
  imported_javascript_specifiers = set(re.findall(r'\bfrom\s+"([^"]+)"', javascript_recipe_text)) | set(re.findall(r'\bimport\s+"([^"]+)"', javascript_recipe_text))
  require_that(len(imported_javascript_specifiers) >= 5 and "node:crypto" in imported_javascript_specifiers, "the scan of the JavaScript imports finds the imports that the file has (the scan is not vacuous)", f"{sorted(imported_javascript_specifiers)}")
  third_party_javascript_specifiers = sorted(specifier for specifier in imported_javascript_specifiers if not (specifier.startswith("node:") or specifier.startswith(".")))
  require_that(not third_party_javascript_specifiers, "the JavaScript R14 file imports only `node:` modules and files of this package", f"{third_party_javascript_specifiers}")
  evidence["imports_of_the_two_r14_files"] = {"python": sorted(imported_top_level_python_names), "javascript": sorted(imported_javascript_specifiers)}
  evidence["number_of_disclosure_comparisons"] = number_of_comparisons


# ------------------------------------------------------------------------------------------------------------------------------------ check 2: the RFC 9162 core against the recursive oracle

NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 = 17
# Leaf data of different lengths, including the empty text and data that looks like a node (0x01 followed by two hashes), so that the 0x00 and 0x01 prefixes matter.
LEAF_DATA_OF_THE_TREES_OF_CHECK_2: List[bytes] = [b"", b"\x00", b"\x01" + hashlib.sha256(b"left").digest() + hashlib.sha256(b"right").digest()] + [bytes([index]) * (index % 5 + 1) for index in range(3, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2)]


def the_verdict_that_the_oracle_gives_to_an_inclusion_proof(leaf_hash: bytes, leaf_index: Any, tree_size: Any, path: List[bytes], root_hash: bytes) -> bool:
  """The gate's own verdict (recursive reconstruction written from the definition of PATH); an index or size that is not a whole number is no proof."""
  if not all(isinstance(number, int) and not isinstance(number, bool) for number in (leaf_index, tree_size)):
    return False
  implied_root = evidence_helpers.oracle_root_that_an_inclusion_path_implies(leaf_hash, leaf_index, tree_size, path)
  return implied_root is not None and implied_root == root_hash


def make_the_damaged_versions_of_an_inclusion_proof(leaf_hash: bytes, leaf_index: int, tree_size: int, path: List[bytes], root_hash: bytes) -> List[Tuple[str, bytes, Any, Any, List[bytes], bytes]]:
  """(what was damaged, leaf hash, index, size, path, root): every case is one change of an honest proof."""
  damaged: List[Tuple[str, bytes, Any, Any, List[bytes], bytes]] = []
  for position, element in enumerate(path):
    flipped = bytes([element[0] ^ 1]) + element[1:]
    damaged.append((f"one bit of path element {position}", leaf_hash, leaf_index, tree_size, path[:position] + [flipped] + path[position + 1:], root_hash))
  if path:
    damaged.append(("the last path element dropped", leaf_hash, leaf_index, tree_size, path[:-1], root_hash))
    damaged.append(("the first path element dropped", leaf_hash, leaf_index, tree_size, path[1:], root_hash))
  damaged.append(("an element added at the end", leaf_hash, leaf_index, tree_size, path + [hashlib.sha256(b"extra").digest()], root_hash))
  damaged.append(("an element added at the start", leaf_hash, leaf_index, tree_size, [hashlib.sha256(b"extra").digest()] + path, root_hash))
  if len(path) >= 2 and path[0] != path[1]:
    damaged.append(("the first two path elements swapped", leaf_hash, leaf_index, tree_size, [path[1], path[0]] + path[2:], root_hash))
  damaged.append(("another leaf hash", hashlib.sha256(b"another leaf").digest(), leaf_index, tree_size, path, root_hash))
  damaged.append(("the index one higher", leaf_hash, leaf_index + 1, tree_size, path, root_hash))
  if leaf_index > 0:
    damaged.append(("the index one lower", leaf_hash, leaf_index - 1, tree_size, path, root_hash))
  damaged.append(("the size one higher", leaf_hash, leaf_index, tree_size + 1, path, root_hash))
  if tree_size > 1:
    damaged.append(("the size one lower", leaf_hash, leaf_index, tree_size - 1, path, root_hash))
  damaged.append(("another root", leaf_hash, leaf_index, tree_size, path, hashlib.sha256(b"another root").digest()))
  # a root that differs from the right one in its LAST octet only (found by the mutation meta-test: a verifier that compared 31 of the 32 octets of the roots survived the damages above, which all change
  # the first octet of a hash or change the whole root)
  damaged.append(("the root with its last octet changed", leaf_hash, leaf_index, tree_size, path, root_hash[:-1] + bytes([root_hash[-1] ^ 1])))
  damaged.append(("a negative index", leaf_hash, -1, tree_size, path, root_hash))
  damaged.append(("a leaf hash of 31 octets", leaf_hash[:-1], leaf_index, tree_size, path, root_hash))
  damaged.append(("a boolean as the index", leaf_hash, True, tree_size, path, root_hash))
  return damaged


def make_the_damaged_versions_of_a_consistency_proof(first_size: int, second_size: int, first_root: bytes, second_root: bytes, proof: List[bytes]) -> List[Tuple[str, int, int, bytes, bytes, List[bytes]]]:
  damaged: List[Tuple[str, int, int, bytes, bytes, List[bytes]]] = []
  for position, element in enumerate(proof):
    flipped = bytes([element[0] ^ 1]) + element[1:]
    damaged.append((f"one bit of proof element {position}", first_size, second_size, first_root, second_root, proof[:position] + [flipped] + proof[position + 1:]))
  if proof:
    damaged.append(("the last element dropped", first_size, second_size, first_root, second_root, proof[:-1]))
    damaged.append(("the first element dropped", first_size, second_size, first_root, second_root, proof[1:]))
  damaged.append(("an element added at the end", first_size, second_size, first_root, second_root, proof + [hashlib.sha256(b"extra").digest()]))
  damaged.append(("an element added at the start", first_size, second_size, first_root, second_root, [hashlib.sha256(b"extra").digest()] + proof))
  if len(proof) >= 2 and proof[0] != proof[1]:
    damaged.append(("the first two elements swapped", first_size, second_size, first_root, second_root, [proof[1], proof[0]] + proof[2:]))
  damaged.append(("another first root", first_size, second_size, hashlib.sha256(b"other first").digest(), second_root, proof))
  damaged.append(("another second root", first_size, second_size, first_root, hashlib.sha256(b"other second").digest(), proof))
  # roots that differ from the right ones in their LAST octet only (see make_the_damaged_versions_of_an_inclusion_proof)
  damaged.append(("the first root with its last octet changed", first_size, second_size, first_root[:-1] + bytes([first_root[-1] ^ 1]), second_root, proof))
  damaged.append(("the second root with its last octet changed", first_size, second_size, first_root, second_root[:-1] + bytes([second_root[-1] ^ 1]), proof))
  damaged.append(("the roots swapped", first_size, second_size, second_root, first_root, proof))
  damaged.append(("the first size one higher", first_size + 1, second_size, first_root, second_root, proof))
  if first_size > 1:
    damaged.append(("the first size one lower", first_size - 1, second_size, first_root, second_root, proof))
  damaged.append(("the second size one higher", first_size, second_size + 1, first_root, second_root, proof))
  damaged.append(("the second size one lower", first_size, second_size - 1, first_root, second_root, proof))
  damaged.append(("the sizes exchanged", second_size, first_size, first_root, second_root, proof))
  damaged.append(("a first size of zero", 0, second_size, first_root, second_root, proof))
  return damaged


def run_check_2_the_rfc_9162_core_against_the_recursive_oracle(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "the RFC 9162 core equals the recursive oracle for every size, every inclusion proof and every consistency proof, and refuses what the oracle refuses, in both languages")
  both_libraries = (libraries["python"], libraries["javascript"])
  data = LEAF_DATA_OF_THE_TREES_OF_CHECK_2
  require_that(len(data) == NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2, "the trees of check 2 have the number of leaves that the text of the check says")
  trees = {library.language_name: library.new_tree(data) for library in both_libraries}
  # --- the three small hashes
  for library in both_libraries:
    require_that(library.hash_the_data_of_one_leaf(b"abc") == evidence_helpers.oracle_hash_of_a_leaf(b"abc"), f"{library.language_name}: a leaf hash is SHA-256 of 0x00 and the data")
    require_that(library.hash_two_child_nodes(b"\x11" * 32, b"\x22" * 32) == evidence_helpers.oracle_hash_of_two_children(b"\x11" * 32, b"\x22" * 32), f"{library.language_name}: a node hash is SHA-256 of 0x01 and the two children")
    require_that(library.hash_of_the_empty_tree() == hashlib.sha256(b"").digest(), f"{library.language_name}: the hash of the empty tree is SHA-256 of the empty text")
    for number in range(2, 70):
      require_that(library.largest_power_of_two_smaller_than(number) == evidence_helpers.oracle_largest_power_of_two_smaller_than(number), f"{library.language_name}: the largest power of two smaller than {number}")
    require_that(library.hash_the_data_of_one_leaf(b"\x11" * 32 + b"\x22" * 32) != library.hash_two_child_nodes(b"\x11" * 32, b"\x22" * 32),
                 f"{library.language_name}: a leaf whose data looks like two children does not hash as the node of those children (the prefixes keep leaves and nodes apart)")
  # --- every size, every leaf, every pair
  number_of_inclusion_proofs = 0
  number_of_consistency_proofs = 0
  number_of_damaged_inclusion_proofs = 0
  number_of_damaged_consistency_proofs = 0
  number_of_damaged_inclusion_proofs_that_the_oracle_refuses = 0
  number_of_damaged_consistency_proofs_that_the_oracle_refuses = 0
  descriptions_of_the_damages_that_the_oracle_accepts_in_some_cases: Dict[str, Set[str]] = {"inclusion": set(), "consistency": set()}
  for tree_size in range(0, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1):
    expected_root = evidence_helpers.oracle_merkle_tree_hash(data[:tree_size])
    for library in both_libraries:
      require_that(library.tree_hash_of_the_first_leaves(trees[library.language_name], tree_size) == expected_root, f"{library.language_name}: the tree hash of the first {tree_size} leaves equals the oracle's")
  for library in both_libraries:
    for leaf_index in range(NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2):
      require_that(library.leaf_hash_at(trees[library.language_name], leaf_index) == evidence_helpers.oracle_hash_of_a_leaf(data[leaf_index]), f"{library.language_name}: the leaf hash at {leaf_index} equals the oracle's")
  for tree_size in range(1, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1):
    root = evidence_helpers.oracle_merkle_tree_hash(data[:tree_size])
    for leaf_index in range(tree_size):
      expected_path = evidence_helpers.oracle_inclusion_path(leaf_index, data[:tree_size])
      leaf_hash = evidence_helpers.oracle_hash_of_a_leaf(data[leaf_index])
      require_that(the_verdict_that_the_oracle_gives_to_an_inclusion_proof(leaf_hash, leaf_index, tree_size, expected_path, root), "the oracle's own proof is accepted by the oracle's own verifier", f"{leaf_index} of {tree_size}")
      made_by = {library.language_name: library.inclusion_proof_of_the_core(trees[library.language_name], leaf_index, tree_size) for library in both_libraries}
      for language_name, made_path in made_by.items():
        require_that(made_path == expected_path, f"{language_name}: the inclusion path of leaf {leaf_index} in a tree of {tree_size} equals the oracle's")
      for library in both_libraries:
        require_that(library.verify_an_inclusion_proof_of_the_core(leaf_hash, leaf_index, tree_size, expected_path, root), f"{library.language_name}: the verifier accepts the inclusion proof", f"{leaf_index} of {tree_size}")
        number_of_inclusion_proofs += 1
      for description, damaged_leaf_hash, damaged_index, damaged_size, damaged_path, damaged_root in make_the_damaged_versions_of_an_inclusion_proof(leaf_hash, leaf_index, tree_size, expected_path, root):
        expected_verdict = the_verdict_that_the_oracle_gives_to_an_inclusion_proof(damaged_leaf_hash, damaged_index, damaged_size, damaged_path, damaged_root)
        number_of_damaged_inclusion_proofs_that_the_oracle_refuses += 0 if expected_verdict else 1
        if expected_verdict:
          descriptions_of_the_damages_that_the_oracle_accepts_in_some_cases["inclusion"].add(description)
        for library in both_libraries:
          require_that(library.verify_an_inclusion_proof_of_the_core(damaged_leaf_hash, damaged_index, damaged_size, damaged_path, damaged_root) == expected_verdict,
                       f"{library.language_name}: the verifier gives the oracle's verdict ({expected_verdict}) to an inclusion proof with {description}", f"{leaf_index} of {tree_size}")
          number_of_damaged_inclusion_proofs += 1
  for second_size in range(1, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1):
    second_root = evidence_helpers.oracle_merkle_tree_hash(data[:second_size])
    for first_size in range(1, second_size + 1):
      first_root = evidence_helpers.oracle_merkle_tree_hash(data[:first_size])
      expected_proof = [] if first_size == second_size else evidence_helpers.oracle_consistency_proof(first_size, data[:second_size])
      require_that(evidence_helpers.oracle_is_a_valid_consistency_proof(first_size, second_size, first_root, second_root, expected_proof, data), "the oracle's own proof is valid for the oracle", f"{first_size} to {second_size}")
      require_that(oracle_verdict_for_a_consistency_proof(first_size, second_size, first_root, second_root, expected_proof), "the oracle's own proof is accepted by the gate's data-free verifier", f"{first_size} to {second_size}")
      for library in both_libraries:
        require_that(library.consistency_proof_of_the_core(trees[library.language_name], first_size, second_size) == expected_proof,
                     f"{library.language_name}: the consistency proof between {first_size} and {second_size} equals the oracle's")
        require_that(library.verify_a_consistency_proof_of_the_core(first_size, second_size, first_root, second_root, expected_proof),
                     f"{library.language_name}: the verifier accepts the consistency proof", f"{first_size} to {second_size}")
        number_of_consistency_proofs += 1
      for description, damaged_first_size, damaged_second_size, damaged_first_root, damaged_second_root, damaged_proof in make_the_damaged_versions_of_a_consistency_proof(
          first_size, second_size, first_root, second_root, expected_proof):
        expected_verdict = oracle_verdict_for_a_consistency_proof(damaged_first_size, damaged_second_size, damaged_first_root, damaged_second_root, damaged_proof)
        number_of_damaged_consistency_proofs_that_the_oracle_refuses += 0 if expected_verdict else 1
        if expected_verdict:
          descriptions_of_the_damages_that_the_oracle_accepts_in_some_cases["consistency"].add(description)
        for library in both_libraries:
          require_that(library.verify_a_consistency_proof_of_the_core(damaged_first_size, damaged_second_size, damaged_first_root, damaged_second_root, damaged_proof) == expected_verdict,
                       f"{library.language_name}: the verifier gives the oracle's verdict ({expected_verdict}) to a consistency proof with {description}", f"{first_size} to {second_size}")
          number_of_damaged_consistency_proofs += 1
  # the damaged proofs are not all accepted and not all refused: the oracle's verdicts are not vacuous (most are refused; the few that the shape of a proof fits for two sizes are accepted by the oracle and by both libraries)
  require_that(number_of_damaged_inclusion_proofs_that_the_oracle_refuses * 5 >= number_of_damaged_inclusion_proofs // 2 * 4 and number_of_damaged_consistency_proofs_that_the_oracle_refuses * 5 >= number_of_damaged_consistency_proofs // 2 * 4,
               "the oracle refuses at least 80 percent of the damaged proofs (so the comparison with the libraries is not vacuous)",
               f"inclusion {number_of_damaged_inclusion_proofs_that_the_oracle_refuses} of {number_of_damaged_inclusion_proofs // 2}, consistency {number_of_damaged_consistency_proofs_that_the_oracle_refuses} of {number_of_damaged_consistency_proofs // 2}")
  require_that(number_of_damaged_inclusion_proofs_that_the_oracle_refuses < number_of_damaged_inclusion_proofs // 2 or number_of_damaged_consistency_proofs_that_the_oracle_refuses < number_of_damaged_consistency_proofs // 2,
               "the oracle accepts some of the damaged proofs (a size that a proof's shape fits as well), so the verdicts are not all the same")
  print(f"      sizes 0 to 17: every tree hash, {number_of_inclusion_proofs} inclusion proofs and {number_of_consistency_proofs} consistency proofs (two languages) equal the oracle's and are accepted by both verifiers and the oracle's own;")
  print(f"      {number_of_damaged_inclusion_proofs // 2} damaged inclusion proofs and {number_of_damaged_consistency_proofs // 2} damaged consistency proofs got the oracle's verdict from both languages ({number_of_damaged_inclusion_proofs} and "
        f"{number_of_damaged_consistency_proofs} verdicts; the oracle refuses {number_of_damaged_inclusion_proofs_that_the_oracle_refuses} and {number_of_damaged_consistency_proofs_that_the_oracle_refuses} of the proofs and accepts the others)")
  print(f"      damages that the oracle accepts in some cases (not damaging there): inclusion {sorted(descriptions_of_the_damages_that_the_oracle_accepts_in_some_cases['inclusion'])}; consistency {sorted(descriptions_of_the_damages_that_the_oracle_accepts_in_some_cases['consistency'])}")
  evidence["rfc_9162_comparisons"] = {"inclusion_proofs": number_of_inclusion_proofs, "consistency_proofs": number_of_consistency_proofs, "damaged_inclusion_proofs": number_of_damaged_inclusion_proofs,
                                      "damaged_consistency_proofs": number_of_damaged_consistency_proofs, "damaged_inclusion_proofs_that_the_oracle_refuses": number_of_damaged_inclusion_proofs_that_the_oracle_refuses,
                                      "damaged_consistency_proofs_that_the_oracle_refuses": number_of_damaged_consistency_proofs_that_the_oracle_refuses}

  # --- the seven-leaf example of RFC 9162 Section 2.1.5, with its named nodes (typed from the RFC)
  seven = [f"d{index}".encode("ascii") for index in range(7)]
  node = evidence_helpers.oracle_hash_of_two_children
  a, b, c, d, e, f = (evidence_helpers.oracle_hash_of_a_leaf(item) for item in seven[:6])
  j = evidence_helpers.oracle_hash_of_a_leaf(seven[6])
  g, h, i = node(a, b), node(c, d), node(e, f)
  k, l = node(g, h), node(i, j)
  root_of_the_seven = node(k, l)
  for library in both_libraries:
    tree = library.new_tree(seven)
    require_that(library.tree_hash_of_the_first_leaves(tree, 7) == root_of_the_seven, f"{library.language_name}: the root of the seven-leaf tree of RFC 9162 Section 2.1.5 is hash = (k, l)")
    require_that(library.tree_hash_of_the_first_leaves(tree, 4) == k, f"{library.language_name}: hash1 of the example (four leaves) is k")
    require_that(library.tree_hash_of_the_first_leaves(tree, 3) == node(g, c), f"{library.language_name}: hash0 of the example (three leaves) is (g, c)")
    require_that(library.tree_hash_of_the_first_leaves(tree, 6) == node(k, i), f"{library.language_name}: hash2 of the example (six leaves) is (k, i)")
    for leaf_index, expected in ((0, [b, h, l]), (3, [c, g, l]), (4, [f, j, k]), (6, [i, k])):
      require_that(library.inclusion_proof_of_the_core(tree, leaf_index, 7) == expected, f"{library.language_name}: the inclusion proof for d{leaf_index} is the one that the RFC names")
    for first_size, expected in ((3, [c, d, g, l]), (4, [l]), (6, [i, j, k])):
      require_that(library.consistency_proof_of_the_core(tree, first_size, 7) == expected, f"{library.language_name}: the consistency proof PROOF({first_size}, D[7]) is the one that the RFC names")
  print("      the seven-leaf example of RFC 9162 Section 2.1.5: the root, hash0, hash1, hash2, four inclusion proofs and three consistency proofs are the ones that the RFC names (both languages)")

  # --- what a tree cannot answer
  for library in both_libraries:
    tree = trees[library.language_name]
    for description, action, expected_reason in (
        ("a tree hash of a size above the number of leaves", lambda: library.tree_hash_of_the_first_leaves(tree, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1), "tree_size_out_of_range"),
        ("a tree hash of a negative size", lambda: library.tree_hash_of_the_first_leaves(tree, -1), "tree_size_out_of_range"),
        ("an inclusion proof for size 0", lambda: library.inclusion_proof_of_the_core(tree, 0, 0), "tree_size_out_of_range"),
        ("an inclusion proof for a size above the number of leaves", lambda: library.inclusion_proof_of_the_core(tree, 0, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1), "tree_size_out_of_range"),
        ("an inclusion proof for an index equal to the size", lambda: library.inclusion_proof_of_the_core(tree, 5, 5), "leaf_index_out_of_range"),
        ("an inclusion proof for a negative index", lambda: library.inclusion_proof_of_the_core(tree, -1, 5), "leaf_index_out_of_range"),
        ("a consistency proof from size 0", lambda: library.consistency_proof_of_the_core(tree, 0, 5), "tree_size_out_of_range"),
        ("a consistency proof to a size above the number of leaves", lambda: library.consistency_proof_of_the_core(tree, 3, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2 + 1), "tree_size_out_of_range"),
        ("a consistency proof from a larger to a smaller size", lambda: library.consistency_proof_of_the_core(tree, 6, 5), "tree_size_out_of_range"),
        ("the leaf hash at an index equal to the number of leaves", lambda: library.leaf_hash_at(tree, NUMBER_OF_LEAVES_OF_THE_TREES_OF_CHECK_2), "leaf_index_out_of_range")):
      require_the_refusal(action, expected_reason, f"{library.language_name}: {description}")
  print("      the ten requests that a tree cannot answer are refused with the same reason codes by both languages")


def oracle_verdict_for_a_consistency_proof(first_size: Any, second_size: Any, first_root: bytes, second_root: bytes, proof: List[bytes]) -> bool:
  """The gate's verdict on a (possibly damaged) consistency proof: the DATA-FREE recursive reconstruction (the same information that a verifier holds: two sizes, two roots and a list). It is not
  asked whether the roots are those of the leaves that the gate holds: a head that states a wrong size is a claim of the signer, and a proof whose shape fits both sizes is accepted for both (see
  oracle_roots_that_a_consistency_proof_implies); the first version of this gate compared with the true roots of the gate's own leaves and was wrong about exactly such a pair (1 to 4 with the roots of 1 and 3)."""
  if not all(isinstance(size, int) and not isinstance(size, bool) for size in (first_size, second_size)):
    return False
  implied_roots = evidence_helpers.oracle_roots_that_a_consistency_proof_implies(first_size, second_size, first_root, proof)
  return implied_roots is not None and implied_roots == (bytes(first_root), bytes(second_root))


# ------------------------------------------------------------------------------------------------------------------------------------ the honest scenario that checks 3 to 7 build on

def the_public_key_hexadecimal_of_a_seed(signing_seed_octets: bytes) -> str:
  return Ed25519PrivateKey.from_private_bytes(signing_seed_octets).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def sign_a_tree_head_with_the_gates_own_key(signing_seed_octets: bytes, log_identifier: str, tree_size: int, timestamp_unix_seconds: int, root_hash_octets: bytes) -> Dict[str, Any]:
  """A signed tree head made WITHOUT the library: the oracle's signed text, signed with the `cryptography` package. The gate uses it to forge heads (another key, a back-dated time, a time in the future)."""
  signed_text = evidence_helpers.oracle_signed_text_of_a_tree_head(log_identifier, tree_size, timestamp_unix_seconds, root_hash_octets)
  return {"log_identifier": log_identifier, "tree_size": tree_size, "timestamp_unix_seconds": timestamp_unix_seconds, "root_hash_hexadecimal": bytes(root_hash_octets).hex(),
          "signature_hexadecimal": Ed25519PrivateKey.from_private_bytes(signing_seed_octets).sign(signed_text).hex()}


def make_the_filler_entry(index: int) -> Tuple[str, bytes, int]:
  """TEST DATA: the entry of another party in the log (a nickname, a commitment and a count that mean nothing)."""
  return "0x" + format(index + 1, "064x"), hashlib.sha256(f"filler record {index}".encode("ascii")).digest(), 2 + index % 3


def make_the_honest_scenario(libraries: Dict[str, Any], party_language_name: str) -> Dict[str, Any]:
  """The party and its log in one language, a replica log in the other language that gets the same submission: everything that checks 3 to 7 need, with two REAL R1 presentations (the submission and
  the disclosure) made by the party's language. The test salts are known to the gate, so that it can compute the oracle's commitment and scan for the salts of the claims that stay undisclosed."""
  agents_world = libraries["agents_world"]
  party = libraries[party_language_name]
  committer_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_COMMITTER]
  remember_a_secret_for_the_secret_scan(f"the secret of the committer (scenario of the {party_language_name} party)", committer_secret)
  salts = make_the_test_salts_of_the_claims(CLAIMS_OF_THE_RECORD, f"scenario-{party_language_name}")
  for name, salt_text in salts.items():
    _STATE["strings_that_must_not_appear"][f"the salt of the claim {name} (scenario of the {party_language_name} party)"] = salt_text
  for name in NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED:
    # the whole disclosure text of an undisclosed claim (the base64url of the JSON array of its salt, name and value) is as secret as the salt and the value, and it holds neither of them in plain form: found by
    # the mutation meta-test, where a printed form of a record that showed the disclosures passed the scan for the salts and the values
    _STATE["strings_that_must_not_appear"][f"the disclosure of the claim {name} (scenario of the {party_language_name} party)"] = evidence_helpers.oracle_disclosure_text(salts[name], name, CLAIMS_OF_THE_RECORD[name])
  records = {name: libraries[name].seal_a_record_of_claims(CLAIMS_OF_THE_RECORD, salts) for name in ("python", "javascript")}
  logs = {name: libraries[name].new_log(LOG_IDENTIFIER, SIGNING_SEED_OF_THE_LOG) for name in ("python", "javascript")}
  number_of_fillers_appended = [0]

  def append_the_next_filler_to_both_logs() -> None:
    for name in ("python", "javascript"):
      libraries[name].append_an_entry(logs[name], *make_the_filler_entry(number_of_fillers_appended[0]))
    number_of_fillers_appended[0] += 1

  for _ in range(NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY):
    append_the_next_filler_to_both_logs()
  fresh_challenge_of_the_submission = make_a_random_fresh_challenge_wire_text()
  challenge_of_the_submission = party.make_the_challenge_that_covers_a_record_commitment(fresh_challenge_of_the_submission, records[party_language_name].commitment_octets, records[party_language_name].claim_count)
  submission_presentation = party.create_the_presentation_that_goes_with_a_challenge(agents_world, committer_secret, LOG_ORIGIN, challenge_of_the_submission, NOW)
  remember_a_text_for_the_secret_scan(submission_presentation)
  submission_verdicts = {}
  for name in ("python", "javascript"):
    submission_verdicts[name] = libraries[name].verify_a_submission_and_append_it_to_the_log(
      logs[name], submission_presentation, records[name].commitment_octets, records[name].claim_count, fresh_challenge_of_the_submission, LOG_ORIGIN, agents_world, libraries[name].make_a_challenge_registry(), NOW)
  entry_index = NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY
  heads_right_after_the_submission = {name: libraries[name].sign_a_tree_head(logs[name], TIMESTAMP_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION) for name in ("python", "javascript")}
  inclusion_proofs_right_after_the_submission = {name: libraries[name].make_an_inclusion_proof(logs[name], entry_index, SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION) for name in ("python", "javascript")}
  for _ in range(NUMBER_OF_FILLER_ENTRIES_AFTER_THE_COMMITTERS_ENTRY):
    append_the_next_filler_to_both_logs()
  final_heads = {name: libraries[name].sign_a_tree_head(logs[name], TIMESTAMP_OF_THE_FINAL_HEAD) for name in ("python", "javascript")}
  inclusion_proofs_of_the_final_head = {name: libraries[name].make_an_inclusion_proof(logs[name], entry_index, SIZE_OF_THE_FINAL_HEAD) for name in ("python", "javascript")}
  consistency_proofs_between_the_heads = {name: libraries[name].make_a_consistency_proof(logs[name], SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION, SIZE_OF_THE_FINAL_HEAD) for name in ("python", "javascript")}
  bundle = party.make_a_disclosure_bundle(records[party_language_name], NAMES_OF_THE_CHOSEN_CLAIMS)
  fresh_challenge_of_the_disclosure = make_a_random_fresh_challenge_wire_text()
  challenge_of_the_disclosure = party.make_the_challenge_that_covers_a_disclosure(fresh_challenge_of_the_disclosure, entry_index, bundle)
  disclosure_presentation = party.create_the_presentation_that_goes_with_a_challenge(agents_world, committer_secret, LOG_ORIGIN, challenge_of_the_disclosure, NOW)
  remember_a_text_for_the_secret_scan(disclosure_presentation)
  remember_a_text_for_the_secret_scan(bundle)
  for name in ("python", "javascript"):
    for text in libraries[name].texts_that_a_record_shows_about_itself(records[name]) + libraries[name].texts_that_a_log_shows_about_itself(logs[name]):
      remember_a_text_for_the_secret_scan(text)
  return {
    "party_language_name": party_language_name, "salts": salts, "records": records, "logs": logs, "submission_presentation": submission_presentation,
    "fresh_challenge_of_the_submission": fresh_challenge_of_the_submission, "submission_verdicts": submission_verdicts, "entry_index": entry_index,
    "heads_right_after_the_submission": heads_right_after_the_submission, "inclusion_proofs_right_after_the_submission": inclusion_proofs_right_after_the_submission,
    "final_heads": final_heads, "inclusion_proofs_of_the_final_head": inclusion_proofs_of_the_final_head, "consistency_proofs_between_the_heads": consistency_proofs_between_the_heads,
    "bundle": bundle, "fresh_challenge_of_the_disclosure": fresh_challenge_of_the_disclosure, "disclosure_presentation": disclosure_presentation,
    "log_public_key_hexadecimal": logs[party_language_name].public_key_hexadecimal, "number_of_fillers_appended": number_of_fillers_appended[0]}


def verify_a_disclosure_of_the_scenario(library: Any, libraries: Dict[str, Any], scenario: Dict[str, Any], **overrides: Any) -> Any:
  """The verifier of one language on the artifacts of a scenario (the party's own log supplies the entry, the head and the proof). Any argument can be replaced by name; a fresh single-use registry
  is made unless one is given."""
  party_language_name = scenario["party_language_name"]
  party_log = scenario["logs"][party_language_name]
  parameters: Dict[str, Any] = dict(
    disclosure_bundle=scenario["bundle"], disclosure_presentation=scenario["disclosure_presentation"], entry_octets=libraries[party_language_name].get_the_entry_octets(party_log, scenario["entry_index"]),
    entry_index=scenario["entry_index"], inclusion_path_hexadecimal_texts=scenario["inclusion_proofs_of_the_final_head"][party_language_name], tree_head=scenario["final_heads"][party_language_name],
    trusted_log_identifier=LOG_IDENTIFIER, trusted_log_public_key_hexadecimal=scenario["log_public_key_hexadecimal"],
    fresh_challenge_wire_text_of_the_verifier=scenario["fresh_challenge_of_the_disclosure"], log_origin=LOG_ORIGIN, world_of_the_agents=libraries["agents_world"],
    challenge_registry=library.make_a_challenge_registry(), now_unix_seconds=NOW)
  parameters.update(overrides)
  return library.verify_a_disclosure_of_sealed_evidence(**parameters)


# ------------------------------------------------------------------------------------------------------------------------------------ check 3: the honest flow with real presentations

def run_check_3_the_honest_flow_with_real_presentations_in_both_languages(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "the honest flow with real presentations: the party in Python and the party in JavaScript, replica logs, identical artifacts, both verifiers, and nothing else of the record is shown")
  agents_world = libraries["agents_world"]
  both_names = ("python", "javascript")
  public_key_hexadecimal = the_public_key_hexadecimal_of_a_seed(SIGNING_SEED_OF_THE_LOG)
  scenarios = {}
  for party_language_name in both_names:
    began = time.time()
    scenario = make_the_honest_scenario(libraries, party_language_name)
    scenarios[party_language_name] = scenario
    party = libraries[party_language_name]
    # --- the record and the log: the oracle's commitment, the same in both languages
    salts = scenario["salts"]
    oracle_disclosures = {name: evidence_helpers.oracle_disclosure_text(salts[name], name, value) for name, value in CLAIMS_OF_THE_RECORD.items()}
    expected_commitment = evidence_helpers.oracle_record_commitment(list(oracle_disclosures.values()))
    expected_order_of_the_names = [name for _digest, name in sorted((evidence_helpers.oracle_digest_octets_of_a_disclosure(text), name) for name, text in oracle_disclosures.items())]
    for name in both_names:
      handle = scenario["records"][name]
      require_that(handle.commitment_octets == expected_commitment and handle.claim_count == len(CLAIMS_OF_THE_RECORD),
                   f"{name}: the commitment of the record is the RFC 9162 tree hash of the sorted digests of the disclosures, as the oracle makes it")
      require_that(libraries[name].claim_names_of_a_record(handle) == expected_order_of_the_names, f"{name}: the claims are kept in the order of their sorted digests")
      require_that(scenario["logs"][name].public_key_hexadecimal == public_key_hexadecimal, f"{name}: the log's public key is the one that `cryptography` derives from the seed")
    # --- the submission: both languages accept, the entry index is the same, the entry is the oracle's
    nickname = scenario["submission_presentation"]["nickname"]
    for name in both_names:
      verdict = scenario["submission_verdicts"][name]
      require_that(verdict.is_accepted and verdict.reason_code is None and verdict.entry_index == scenario["entry_index"], f"{name}: the submission of the {party_language_name} party is accepted at entry {scenario['entry_index']}", f"{verdict}")
    expected_entry = evidence_helpers.oracle_log_entry_octets(nickname, expected_commitment, len(CLAIMS_OF_THE_RECORD))
    for name in both_names:
      require_that(libraries[name].get_the_entry_octets(scenario["logs"][name], scenario["entry_index"]) == expected_entry, f"{name}: the log entry is the oracle's (label, nickname, commitment, count)")
      require_that(libraries[name].parse_the_log_entry_octets(expected_entry) == (nickname, expected_commitment, len(CLAIMS_OF_THE_RECORD)), f"{name}: the entry parses to the nickname of the presentation")
    # --- the entries, the heads and the proofs are IDENTICAL in both languages (Ed25519 signatures are deterministic) and equal the oracle's
    entries_of_the_log = [evidence_helpers.oracle_log_entry_octets(*make_the_filler_entry(index)) for index in range(NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY)] + [expected_entry] + [
      evidence_helpers.oracle_log_entry_octets(*make_the_filler_entry(index)) for index in range(NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY, NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY + NUMBER_OF_FILLER_ENTRIES_AFTER_THE_COMMITTERS_ENTRY)]
    require_that(len(entries_of_the_log) == SIZE_OF_THE_FINAL_HEAD, "the gate knows every entry of the log")
    for head_key, size, timestamp in (("heads_right_after_the_submission", SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION, TIMESTAMP_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION),
                                      ("final_heads", SIZE_OF_THE_FINAL_HEAD, TIMESTAMP_OF_THE_FINAL_HEAD)):
      require_that(scenario[head_key]["python"] == scenario[head_key]["javascript"], f"the tree head of size {size} made by the Python log and by the JavaScript log are identical (same signature)")
      head = scenario[head_key][party_language_name]
      expected_root = evidence_helpers.oracle_merkle_tree_hash(entries_of_the_log[:size])
      require_that(head["log_identifier"] == LOG_IDENTIFIER and head["tree_size"] == size and head["timestamp_unix_seconds"] == timestamp and head["root_hash_hexadecimal"] == expected_root.hex(),
                   f"the tree head of size {size} says what the oracle computes (identifier, size, time, root)", f"{head}")
      signed_text = evidence_helpers.oracle_signed_text_of_a_tree_head(LOG_IDENTIFIER, size, timestamp, expected_root)
      signature = bytes.fromhex(head["signature_hexadecimal"])
      public_key_octets = bytes.fromhex(public_key_hexadecimal)
      require_that(evidence_helpers.verify_an_ed25519_signature_with_the_cryptography_package(public_key_octets, signed_text, signature), f"the signature of the head of size {size} verifies under the `cryptography` package over the oracle's signed text")
      require_that(evidence_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node([(public_key_octets, signed_text, signature)]) == [True],
                   f"the signature of the head of size {size} verifies under `crypto.verify` of Node over the oracle's signed text")
      for name in both_names:
        require_that(libraries[name].verify_a_signed_tree_head(head, LOG_IDENTIFIER, public_key_hexadecimal, NOW) == (size, timestamp, expected_root), f"{name}: the library accepts the head and reads its size, time and root")
    require_that(scenario["inclusion_proofs_right_after_the_submission"]["python"] == scenario["inclusion_proofs_right_after_the_submission"]["javascript"], "the inclusion proofs of the early head are identical in both languages")
    require_that(scenario["inclusion_proofs_of_the_final_head"]["python"] == scenario["inclusion_proofs_of_the_final_head"]["javascript"] and
                 scenario["consistency_proofs_between_the_heads"]["python"] == scenario["consistency_proofs_between_the_heads"]["javascript"], "the inclusion proof of the final head and the consistency proof between the heads are identical in both languages")
    require_that([bytes.fromhex(text) for text in scenario["inclusion_proofs_of_the_final_head"][party_language_name]] == evidence_helpers.oracle_inclusion_path(scenario["entry_index"], entries_of_the_log),
                 "the inclusion proof of the entry equals the oracle's PATH over the oracle's entries")
    require_that([bytes.fromhex(text) for text in scenario["consistency_proofs_between_the_heads"][party_language_name]] ==
                 evidence_helpers.oracle_consistency_proof(SIZE_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION, entries_of_the_log), "the consistency proof between the two heads equals the oracle's PROOF over the oracle's entries")
    # --- the disclosure: both languages accept it, with exactly the chosen claims
    expected_claims = {name: CLAIMS_OF_THE_RECORD[name] for name in NAMES_OF_THE_CHOSEN_CLAIMS}
    require_that(scenario["bundle"]["claim_count"] == len(CLAIMS_OF_THE_RECORD) and [item["disclosure"] for item in scenario["bundle"]["items"]] == [oracle_disclosures[name] for name in NAMES_OF_THE_CHOSEN_CLAIMS],
                 "the bundle holds exactly the oracle's disclosures of the chosen claims, in the order chosen")
    for verifier_name in both_names:
      verdict = verify_a_disclosure_of_the_scenario(libraries[verifier_name], libraries, scenario)
      require_that(verdict.is_accepted and verdict.reason_code is None and verdict.disclosed_claims == expected_claims and verdict.committer_nickname_wire_text == nickname and
                   verdict.logged_no_later_than_unix_seconds == TIMESTAMP_OF_THE_FINAL_HEAD, f"{verifier_name}: the disclosure by the {party_language_name} party is accepted with exactly the chosen claims, the committer's nickname and the head's time", f"{verdict}")
    # --- an earlier head proves an earlier time (and a monitor sees that the later head extends it)
    for verifier_name in both_names:
      verdict = verify_a_disclosure_of_the_scenario(libraries[verifier_name], libraries, scenario, tree_head=scenario["heads_right_after_the_submission"][party_language_name],
                                                    inclusion_path_hexadecimal_texts=scenario["inclusion_proofs_right_after_the_submission"][party_language_name],
                                                    must_have_been_logged_no_later_than_unix_seconds=TIMESTAMP_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION)
      require_that(verdict.is_accepted and verdict.logged_no_later_than_unix_seconds == TIMESTAMP_OF_THE_HEAD_RIGHT_AFTER_THE_SUBMISSION,
                   f"{verifier_name}: the earlier head proves the earlier time and meets a limit that equals it", f"{verdict}")
      libraries[verifier_name].verify_that_a_later_tree_head_extends_an_earlier_one(
        scenario["heads_right_after_the_submission"][party_language_name], scenario["final_heads"][party_language_name], scenario["consistency_proofs_between_the_heads"][party_language_name],
        LOG_IDENTIFIER, public_key_hexadecimal, NOW)
    # --- what the verifier receives holds nothing else of the record
    received = json.dumps({"bundle": scenario["bundle"], "entry": expected_entry.hex(), "heads": scenario["final_heads"][party_language_name], "proof": scenario["inclusion_proofs_of_the_final_head"][party_language_name]}, sort_keys=True)
    for name in NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED:
      for what_is_looked_for in (name, CLAIMS_OF_THE_RECORD[name], salts[name]):
        require_that(what_is_looked_for not in received, f"what the verifier receives does not contain {what_is_looked_for!r} (a claim that stays undisclosed)")
    salts_in_the_bundle = sorted(party.parse_a_disclosure_text(item["disclosure"])[0] for item in scenario["bundle"]["items"])
    require_that(salts_in_the_bundle == sorted(salts[name] for name in NAMES_OF_THE_CHOSEN_CLAIMS), "the salts in the bundle are exactly those of the chosen claims")
    print(f"      {party_language_name} party: commitment, entries, heads, proofs identical in both languages and equal to the oracle's; two standard verifiers accept the heads; both languages accept the disclosure ({time.time() - began:.1f} s)")
  require_that(scenarios["python"]["submission_presentation"]["nickname"] == scenarios["javascript"]["submission_presentation"]["nickname"],
               "the Python party and the JavaScript party have the same nickname at this log (a function of the secret and the scope)")
  _STATE["scenario_of_the_python_party"] = scenarios["python"]
  _STATE["scenario_of_the_javascript_party"] = scenarios["javascript"]
  evidence["honest_flows"] = {"parties": list(both_names), "claims_in_the_record": len(CLAIMS_OF_THE_RECORD), "claims_disclosed": len(NAMES_OF_THE_CHOSEN_CLAIMS), "real_presentations": 4}


# ------------------------------------------------------------------------------------------------------------------------------------ check 4: the refusals of a disclosure

_DELETE_THIS_MEMBER = object()


def make_a_copy_with_one_member_changed(dictionary: Dict[str, Any], member_name: str, new_value: Any) -> Dict[str, Any]:
  copied = copy.deepcopy(dictionary)
  if new_value is _DELETE_THIS_MEMBER:
    del copied[member_name]
  else:
    copied[member_name] = new_value
  return copied


def make_a_bundle_with_one_member_changed(bundle: Dict[str, Any], item_index: Optional[int], member_name: str, new_value: Any) -> Dict[str, Any]:
  """item_index None changes a member of the bundle; otherwise a member of that item."""
  copied = copy.deepcopy(bundle)
  target = copied if item_index is None else copied["items"][item_index]
  if new_value is _DELETE_THIS_MEMBER:
    del target[member_name]
  else:
    target[member_name] = new_value
  return copied


def require_the_disclosure_verdicts_of_a_table(libraries: Dict[str, Any], scenario: Dict[str, Any], table_name: str, cases: List[Tuple[str, str, Dict[str, Any]]]) -> int:
  """Every case is (description, expected reason code, arguments to replace). BOTH languages must refuse with exactly that reason and show nothing of the claims. A verifier that refuses shows no
  claim, no nickname and no time (a verdict of a refusal holds nothing but the reason)."""
  number_of_verdicts = 0
  for description, expected_reason_code, replaced_arguments in cases:
    for library in (libraries["python"], libraries["javascript"]):
      verdict = verify_a_disclosure_of_the_scenario(library, libraries, scenario, **replaced_arguments)
      require_that(not verdict.is_accepted and verdict.reason_code == expected_reason_code, f"{library.language_name}: {table_name}: {description}: the verdict",
                   f"expected the refusal {expected_reason_code!r}, got is_accepted={verdict.is_accepted} reason={verdict.reason_code!r}")
      require_that(verdict.disclosed_claims is None and verdict.committer_nickname_wire_text is None and verdict.logged_no_later_than_unix_seconds is None,
                   f"{library.language_name}: {table_name}: {description}: a refusal shows no claim, no nickname and no time")
      number_of_verdicts += 1
  return number_of_verdicts


def make_the_malformed_bundle_cases(bundle: Dict[str, Any]) -> List[Tuple[str, Any]]:
  """(description, the damaged bundle); each is refused with bundle_malformed."""
  one_item = bundle["items"][0]
  path_of_the_item = one_item["inclusion_path"]
  longest_text = "A" * (4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE)
  cases: List[Tuple[str, Any]] = [
    ("the bundle is a list", [bundle]), ("the bundle is nothing", None), ("the bundle is a text", "bundle"),
    ("an extra member in the bundle", make_a_bundle_with_one_member_changed(bundle, None, "extra", 1)),
    ("the items are missing", make_a_bundle_with_one_member_changed(bundle, None, "items", _DELETE_THIS_MEMBER)),
    ("the claim count is missing", make_a_bundle_with_one_member_changed(bundle, None, "claim_count", _DELETE_THIS_MEMBER)),
    ("the claim count is a boolean", make_a_bundle_with_one_member_changed(bundle, None, "claim_count", True)),
    ("the claim count is zero", make_a_bundle_with_one_member_changed(bundle, None, "claim_count", 0)),
    ("the claim count is above the maximum", make_a_bundle_with_one_member_changed(bundle, None, "claim_count", MAXIMUM_CLAIMS_IN_A_RECORD + 1)),
    ("the claim count is a text", make_a_bundle_with_one_member_changed(bundle, None, "claim_count", str(bundle["claim_count"]))),
    ("no items", make_a_bundle_with_one_member_changed(bundle, None, "items", [])),
    ("the items are an object", make_a_bundle_with_one_member_changed(bundle, None, "items", dict(one_item))),
    ("more items than claims", make_a_bundle_with_one_member_changed(bundle, None, "items", [one_item] * (bundle["claim_count"] + 1))),
    ("an item is a text", make_a_bundle_with_one_member_changed(bundle, None, "items", ["item"])),
    ("an extra member in an item", make_a_bundle_with_one_member_changed(bundle, 0, "extra", 1)),
    ("an item without a path", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", _DELETE_THIS_MEMBER)),
    ("an item without a disclosure", make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", _DELETE_THIS_MEMBER)),
    ("an item without a leaf index", make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", _DELETE_THIS_MEMBER)),
    ("the disclosure is a number", make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", 5)),
    ("the disclosure is longer than the limit", make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", longest_text + "A")),
    ("the leaf index is negative", make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", -1)),
    ("the leaf index equals the claim count", make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", bundle["claim_count"])),
    ("the leaf index is a text", make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", "3")),
    ("the leaf index is a boolean", make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", True)),
    ("the path is a text", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", "".join(path_of_the_item))),
    ("the path has 33 hashes", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", [hashlib.sha256(bytes([index])).hexdigest() for index in range(33)])),
    ("a path hash in capital letters", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", [path_of_the_item[0].upper()] + path_of_the_item[1:])),
    ("a path hash of 63 digits", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", [path_of_the_item[0][:-1]] + path_of_the_item[1:])),
    ("a path hash of 65 digits", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", [path_of_the_item[0] + "0"] + path_of_the_item[1:])),
    ("a path hash that is a number", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", [5] + path_of_the_item[1:])),
    ("a path hash that is not hexadecimal", make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", ["g" * 64] + path_of_the_item[1:]))]
  return cases


def make_the_malformed_disclosure_texts(salt_text: str, claim_name: str, claim_value: str) -> List[Tuple[str, str]]:
  """(description, a disclosure text that is not a valid disclosure of a claim); each is refused with disclosure_malformed. Everything is made by the gate's own encoder."""
  encode = evidence_helpers.encode_octets_as_base64url_text_without_padding_by_the_gate
  valid = evidence_helpers.oracle_disclosure_text(salt_text, claim_name, claim_value)
  cases: List[Tuple[str, str]] = [
    ("padding at the end", valid + "="), ("the standard alphabet (plus and slash)", "ab+/cd"), ("a space inside", valid[:4] + " " + valid[4:]), ("a newline after the text", valid + "\n"), ("an empty text", ""),
    ("a length that no base64 text has", valid + "A" * ((1 - len(valid)) % 4)),
    ("a JSON object", encode(b'{"a": "b", "c": "d"}')), ("a JSON array of two elements (an array element of RFC 9901)", RFC_9901_DISCLOSURE_OF_AN_ARRAY_ELEMENT),
    ("a JSON array of four elements", encode(b'["s", "n", "v", "x"]')), ("a number as the value", encode(b'["s", "n", 5]')), ("a null as the value", encode(b'["s", "n", null]')),
    ("a number as the name", encode(b'["s", 5, "v"]')), ("a nested array as the value", encode(b'["s", "n", ["v"]]')), ("not JSON", encode(b"not json")),
    ("JSON text with trailing text", encode(b'["s", "n", "v"] x')), ("a UTF-8 text that is not valid", encode(b'["s", "n", "\xff"]')),
    ("a lone surrogate in a JSON escape", encode(b'["s", "\\ud800", "v"]')),
    # a byte order mark is not JSON (RFC 8259 Section 8.1): found by the mutation meta-test, where a JavaScript decoder that drops the mark at the start accepted what Python refuses
    ("a byte order mark before the JSON array", encode(b'\xef\xbb\xbf["s", "n", "v"]'))]
  # A text whose last character has bits that the decoded octets do not use: the same octets, another text. The canonical form must be required.
  for extra_characters in range(0, 4):
    candidate = evidence_helpers.oracle_disclosure_text(salt_text, claim_name, claim_value + "x" * extra_characters)
    if len(candidate) % 4 in (2, 3):
      alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
      for replacement in alphabet:
        modified = candidate[:-1] + replacement
        if modified != candidate and base64.urlsafe_b64decode(modified + "=" * (-len(modified) % 4)) == base64.urlsafe_b64decode(candidate + "=" * (-len(candidate) % 4)):
          cases.append(("the same octets in a text that is not the canonical form", modified))
          break
      break
  return cases


def run_check_4_the_refusals_of_a_disclosure(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "the refusals of a disclosure: every damage gets its own reason code, the same in both languages, and a refusal shows nothing of the claims")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  scenario = _STATE["scenario_of_the_python_party"]
  agents_world, other_world = libraries["agents_world"], libraries["other_world"]
  bundle = scenario["bundle"]
  head = scenario["final_heads"]["python"]
  inclusion_path = scenario["inclusion_proofs_of_the_final_head"]["python"]
  entry_octets = python_library.get_the_entry_octets(scenario["logs"]["python"], scenario["entry_index"])
  filler_entry_octets = python_library.get_the_entry_octets(scenario["logs"]["python"], 0)
  root_hash = bytes.fromhex(head["root_hash_hexadecimal"])
  salt_text, claim_name, claim_value = python_library.parse_a_disclosure_text(bundle["items"][0]["disclosure"])
  second_salt_text, second_claim_name, second_claim_value = python_library.parse_a_disclosure_text(bundle["items"][1]["disclosure"])
  number_of_verdicts = 0
  table_sizes: Dict[str, int] = {}

  # --- claims that are not in the committed record
  path_of_the_right_length = [hashlib.sha256(f"another tree {position}".encode("ascii")).hexdigest() for position in range(len(bundle["items"][0]["inclusion_path"]))]
  claim_cases = [
    ("a changed value", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", evidence_helpers.oracle_disclosure_text(salt_text, claim_name, "D-9999")))),
    ("a changed salt", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", evidence_helpers.oracle_disclosure_text("X" * 43, claim_name, claim_value)))),
    ("a changed claim name", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", evidence_helpers.oracle_disclosure_text(salt_text, "delivery_number", claim_value)))),
    ("a claim that was never committed", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", evidence_helpers.oracle_disclosure_text(salt_text, "owner", "somebody")))),
    ("the path of another tree (the right length, other hashes)", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", path_of_the_right_length))),
    ("the path of the other claim", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(make_a_bundle_with_one_member_changed(bundle, 0, "inclusion_path", bundle["items"][1]["inclusion_path"]),
                                                                                                                         1, "inclusion_path", bundle["items"][0]["inclusion_path"]))),
    ("the leaf indexes of the two claims swapped", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", bundle["items"][1]["leaf_index"]),
                                                                                                                                    1, "leaf_index", bundle["items"][0]["leaf_index"]))),
    ("a leaf index one higher (modulo the claim count)", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "leaf_index", (bundle["items"][0]["leaf_index"] + 1) % bundle["claim_count"]))),
    # the positions of the claims in the record are those of the sorted digests of the scenario's test salts (the same in every run, different in another scenario): with one claim fewer the bundle is a
    # malformed one (a position beyond its own count) when the last leaf of the record is among the disclosed ones, and a record of another size otherwise; the verdict is computed from the positions
    # (the libraries check the form of a bundle before they compare sizes; the first run of this gate expected claim_not_in_the_record and met this order)
    ("a record of another size (one claim fewer)", "bundle_malformed" if max(item["leaf_index"] for item in bundle["items"]) >= bundle["claim_count"] - 1 else "claim_not_in_the_record",
     dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, None, "claim_count", bundle["claim_count"] - 1))),
    ("a claim count that does not exceed the position of a disclosed claim", "bundle_malformed",
     dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, None, "claim_count", max(item["leaf_index"] for item in bundle["items"])))),
    ("a record of another size (one claim more)", "claim_not_in_the_record", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, None, "claim_count", bundle["claim_count"] + 1))),
    ("the same claim disclosed twice", "claim_name_repeated", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, None, "items", [bundle["items"][0], bundle["items"][0]])))]
  table_sizes["claims"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "claims", claim_cases)
  number_of_verdicts += table_sizes["claims"]
  print(f"      {table_sizes['claims']} verdicts: a changed value, salt or name, a claim that was never committed, another tree's path, swapped positions, another record size and a repeated claim are refused (claim_not_in_the_record, claim_name_repeated)")

  # --- a bundle or a disclosure that is malformed
  bundle_cases = [(description, "bundle_malformed", dict(disclosure_bundle=damaged_bundle)) for description, damaged_bundle in make_the_malformed_bundle_cases(bundle)]
  table_sizes["bundles"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "malformed bundles", bundle_cases)
  disclosure_cases = [(description, "disclosure_malformed", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, 0, "disclosure", text)))
                      for description, text in make_the_malformed_disclosure_texts(salt_text, claim_name, claim_value)]
  table_sizes["disclosures"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "malformed disclosures", disclosure_cases)
  number_of_verdicts += table_sizes["bundles"] + table_sizes["disclosures"]
  print(f"      {table_sizes['bundles']} malformed bundles (bundle_malformed) and {table_sizes['disclosures']} malformed disclosures (disclosure_malformed) are refused")

  # --- the claim count of a record of ONE claim. The table above changes the bundle of a record of several claims, where `true` (which equals one in Python) also contradicts the number of items and the
  # positions of the claims; here nothing else is wrong, so only the form of the claim count can refuse it (found by the mutation meta-test: a verifier that took `true` for one survived the table).
  for library in (python_library, javascript_library):
    record_of_one_claim = library.seal_a_record_of_claims({"only": "claim"})
    honest_bundle_of_one_claim = library.make_a_disclosure_bundle(record_of_one_claim, ["only"])
    require_that(library.verify_the_disclosed_claims_against_a_record_commitment(honest_bundle_of_one_claim, record_of_one_claim.commitment_octets, 1) == {"only": "claim"},
                 f"{library.language_name}: the bundle of a record of one claim is accepted")
    require_the_refusal(lambda: library.verify_the_disclosed_claims_against_a_record_commitment(make_a_bundle_with_one_member_changed(honest_bundle_of_one_claim, None, "claim_count", True),
                                                                                              record_of_one_claim.commitment_octets, 1),
                        "bundle_malformed", f"{library.language_name}: the claim count `true` in the bundle of a record of one claim")
  print("      the bundle of a record of one claim is accepted, and refused when its claim count is written as the boolean `true`")

  # --- the entry and its inclusion proof
  def damaged_entry(description: str, new_entry_octets: Any) -> Tuple[str, str, Dict[str, Any]]:
    return (description, "log_entry_malformed", dict(entry_octets=new_entry_octets))
  entry_cases = [
    damaged_entry("an entry of one octet fewer", entry_octets[:-1]), damaged_entry("an entry of one octet more", entry_octets + b"\x00"), damaged_entry("a label with one bit changed", bytes([entry_octets[0] ^ 1]) + entry_octets[1:]),
    damaged_entry("a claim count of zero", entry_octets[:-4] + struct.pack(">I", 0)), damaged_entry("a claim count above the maximum", entry_octets[:-4] + struct.pack(">I", MAXIMUM_CLAIMS_IN_A_RECORD + 1)),
    damaged_entry("an entry that is a text", "an entry"), damaged_entry("an empty entry", b""),
    ("an entry that is the entry of another party (the same index and path)", "entry_not_in_the_log", dict(entry_octets=filler_entry_octets)),
    ("an entry with another nickname (the same commitment and count)", "entry_not_in_the_log", dict(entry_octets=entry_octets[:len(entry_octets) - 68] + bytes([entry_octets[-68] ^ 1]) + entry_octets[len(entry_octets) - 67:])),
    ("an entry with another commitment", "entry_not_in_the_log", dict(entry_octets=entry_octets[:-5] + bytes([entry_octets[-5] ^ 1]) + entry_octets[-4:])),
    ("an entry with another claim count (still in range)", "entry_not_in_the_log", dict(entry_octets=entry_octets[:-4] + struct.pack(">I", 4))),
    ("another entry index", "entry_not_in_the_log", dict(entry_index=2)), ("the index of the entry after it", "entry_not_in_the_log", dict(entry_index=scenario["entry_index"] + 1)),
    ("an index equal to the tree size", "entry_not_in_the_log", dict(entry_index=SIZE_OF_THE_FINAL_HEAD)), ("a negative index", "entry_not_in_the_log", dict(entry_index=-1)),
    ("an index that is a text", "entry_not_in_the_log", dict(entry_index=str(scenario["entry_index"]))), ("an index that is a boolean", "entry_not_in_the_log", dict(entry_index=True)),
    ("an inclusion proof that is nothing", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=None)), ("an inclusion proof that is a text", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts="".join(inclusion_path))),
    ("an inclusion proof without its last hash", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=inclusion_path[:-1])),
    ("an inclusion proof without its first hash", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=inclusion_path[1:])),
    ("an inclusion proof with a hash added", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=inclusion_path + [hashlib.sha256(b"extra").hexdigest()])),
    ("an empty inclusion proof", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=[])),
    ("an inclusion proof with a hash in capital letters", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=[inclusion_path[0].upper()] + inclusion_path[1:])),
    ("an inclusion proof with a hash of 63 digits", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=[inclusion_path[0][:-1]] + inclusion_path[1:])),
    ("an inclusion proof with a hash that is a number", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=[5] + inclusion_path[1:])),
    ("the proof of the early head under the final head", "entry_not_in_the_log", dict(inclusion_path_hexadecimal_texts=scenario["inclusion_proofs_right_after_the_submission"]["python"])),
    ("the early head with the proof of the final head", "entry_not_in_the_log", dict(tree_head=scenario["heads_right_after_the_submission"]["python"]))]
  for position, path_hash in enumerate(inclusion_path):
    entry_cases.append((f"one bit of inclusion proof hash {position}", "entry_not_in_the_log",
                        dict(inclusion_path_hexadecimal_texts=inclusion_path[:position] + [flip_one_bit_of_a_hexadecimal_text(path_hash, 5)] + inclusion_path[position + 1:])))
  table_sizes["entries"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "entries and inclusion proofs", entry_cases)
  number_of_verdicts += table_sizes["entries"]
  print(f"      {table_sizes['entries']} verdicts: malformed entries (log_entry_malformed) and an entry, an index or an inclusion proof that does not lead to the head (entry_not_in_the_log) are refused")

  # --- the tree head
  def head_with(member_name: str, new_value: Any) -> Dict[str, Any]:
    return make_a_copy_with_one_member_changed(head, member_name, new_value)
  bits_changed_in_the_signature = flip_one_bit_of_a_hexadecimal_text(head["signature_hexadecimal"], 10)
  head_of_another_key = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_ANOTHER_LOG, LOG_IDENTIFIER, SIZE_OF_THE_FINAL_HEAD, TIMESTAMP_OF_THE_FINAL_HEAD, root_hash)
  head_in_the_future = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, LOG_IDENTIFIER, SIZE_OF_THE_FINAL_HEAD, NOW + MAXIMUM_CLOCK_SKEW_IN_SECONDS + 1, root_hash)
  head_of_the_log_that_names_another_log = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, OTHER_LOG_IDENTIFIER, SIZE_OF_THE_FINAL_HEAD, TIMESTAMP_OF_THE_FINAL_HEAD, root_hash)
  other_public_key_hexadecimal = the_public_key_hexadecimal_of_a_seed(SIGNING_SEED_OF_ANOTHER_LOG)
  head_cases: List[Tuple[str, str, Dict[str, Any]]] = []
  for description, value in (("nothing", None), ("a list", []), ("a text", "a head"), ("a number", 5)):
    head_cases.append((f"a tree head that is {description}", "tree_head_malformed", dict(tree_head=value)))
  head_cases.append(("a tree head with an extra member", "tree_head_malformed", dict(tree_head=head_with("extra", 1))))
  for member_name in ("log_identifier", "tree_size", "timestamp_unix_seconds", "root_hash_hexadecimal", "signature_hexadecimal"):
    head_cases.append((f"a tree head without {member_name}", "tree_head_malformed", dict(tree_head=head_with(member_name, _DELETE_THIS_MEMBER))))
  for description, member_name, value in (
      ("a root hash in capital letters", "root_hash_hexadecimal", head["root_hash_hexadecimal"].upper()), ("a root hash of 62 digits", "root_hash_hexadecimal", head["root_hash_hexadecimal"][:-2]),
      ("a signature of 126 digits", "signature_hexadecimal", head["signature_hexadecimal"][:-2]), ("a signature in capital letters", "signature_hexadecimal", head["signature_hexadecimal"].upper()),
      ("a negative tree size", "tree_size", -1), ("a tree size that is a boolean", "tree_size", True), ("a tree size of 2^53", "tree_size", 2 ** 53), ("a tree size that is a text", "tree_size", "6"),
      ("a tree size with a fraction", "tree_size", 6.5), ("a negative timestamp", "timestamp_unix_seconds", -1), ("a timestamp that is a text", "timestamp_unix_seconds", str(TIMESTAMP_OF_THE_FINAL_HEAD)),
      ("a timestamp of 2^53", "timestamp_unix_seconds", 2 ** 53), ("a log identifier with capital letters", "log_identifier", "Evidence-Log-One"), ("a log identifier that is a number", "log_identifier", 5),
      ("a log identifier of 65 characters", "log_identifier", "a" * 65), ("an empty log identifier", "log_identifier", ""), ("a log identifier with two hyphens in a row", "log_identifier", "evidence--log-one")):
    head_cases.append((description, "tree_head_malformed", dict(tree_head=head_with(member_name, value))))
  head_cases += [
    ("a head that names another log", "tree_head_from_another_log", dict(tree_head=head_of_the_log_that_names_another_log)),
    ("a verifier that trusts another log identifier", "tree_head_from_another_log", dict(trusted_log_identifier=OTHER_LOG_IDENTIFIER)),
    ("one bit of the signature", "tree_head_signature_invalid", dict(tree_head=head_with("signature_hexadecimal", bits_changed_in_the_signature))),
    ("a signature of zeros", "tree_head_signature_invalid", dict(tree_head=head_with("signature_hexadecimal", "00" * 64))),
    ("one bit of the root hash", "tree_head_signature_invalid", dict(tree_head=head_with("root_hash_hexadecimal", flip_one_bit_of_a_hexadecimal_text(head["root_hash_hexadecimal"], 3)))),
    ("a tree size one higher", "tree_head_signature_invalid", dict(tree_head=head_with("tree_size", SIZE_OF_THE_FINAL_HEAD + 1))),
    ("a timestamp one second later", "tree_head_signature_invalid", dict(tree_head=head_with("timestamp_unix_seconds", TIMESTAMP_OF_THE_FINAL_HEAD + 1))),
    ("a head signed by another key", "tree_head_signature_invalid", dict(tree_head=head_of_another_key)),
    ("a verifier that trusts another key", "tree_head_signature_invalid", dict(trusted_log_public_key_hexadecimal=other_public_key_hexadecimal)),
    ("a verifier whose trusted key is in capital letters", "tree_head_malformed", dict(trusted_log_public_key_hexadecimal=scenario["log_public_key_hexadecimal"].upper())),
    ("a verifier whose trusted key is too short", "tree_head_malformed", dict(trusted_log_public_key_hexadecimal=scenario["log_public_key_hexadecimal"][:-2])),
    ("a head one second beyond the clock skew", "tree_head_from_the_future", dict(tree_head=head_in_the_future)),
    ("a verifier whose clock is far behind the head", "tree_head_from_the_future", dict(now_unix_seconds=TIMESTAMP_OF_THE_FINAL_HEAD - MAXIMUM_CLOCK_SKEW_IN_SECONDS - 1)),
    ("a time limit one second before the head's time", "logged_too_late", dict(must_have_been_logged_no_later_than_unix_seconds=TIMESTAMP_OF_THE_FINAL_HEAD - 1)),
    ("a time limit of zero", "logged_too_late", dict(must_have_been_logged_no_later_than_unix_seconds=0))]
  table_sizes["heads"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "tree heads and the time limit", head_cases)
  number_of_verdicts += table_sizes["heads"]
  print(f"      {table_sizes['heads']} verdicts: a tree head that is malformed, of another log, signed by another key, damaged in any member, in the future or too late for the limit is refused with its own reason")

  # --- the boundaries are the right way round: these are ACCEPTED (so that the tables above are not refusing everything)
  head_at_the_edge_of_the_clock_skew = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, LOG_IDENTIFIER, SIZE_OF_THE_FINAL_HEAD, NOW + MAXIMUM_CLOCK_SKEW_IN_SECONDS, root_hash)
  for description, replaced_arguments, expected_time in (
      ("a head exactly at the end of the clock skew", dict(tree_head=head_at_the_edge_of_the_clock_skew), NOW + MAXIMUM_CLOCK_SKEW_IN_SECONDS),
      ("a time limit equal to the head's time", dict(must_have_been_logged_no_later_than_unix_seconds=TIMESTAMP_OF_THE_FINAL_HEAD), TIMESTAMP_OF_THE_FINAL_HEAD),
      ("a verifier whose clock is exactly at the head's time minus the skew", dict(now_unix_seconds=TIMESTAMP_OF_THE_FINAL_HEAD - MAXIMUM_CLOCK_SKEW_IN_SECONDS), TIMESTAMP_OF_THE_FINAL_HEAD)):
    for library in (python_library, javascript_library):
      verdict = verify_a_disclosure_of_the_scenario(library, libraries, scenario, **replaced_arguments)
      require_that(verdict.is_accepted and verdict.logged_no_later_than_unix_seconds == expected_time, f"{library.language_name}: {description} is accepted", f"{verdict}")
  print("      the boundaries are accepted: a head exactly at the end of the clock skew, a time limit equal to the head's time and a clock exactly at the skew limit (both languages)")

  # --- the presentation: made for another bundle, another challenge, by another agent; the scope, the list, the replay and the proof
  agents_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_COMMITTER]
  other_agents_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_ANOTHER_AGENT]
  remember_a_secret_for_the_secret_scan("the secret of the other agent of the agents' list", other_agents_secret)
  bundle_of_one_claim = python_library.make_a_disclosure_bundle(scenario["records"]["python"], ["delivery_id"])
  challenge_of_the_standard_bundle = evidence_helpers.oracle_challenge_that_covers_a_disclosure(scenario["fresh_challenge_of_the_disclosure"], scenario["entry_index"], bundle)
  presentation_of_the_other_agent = python_library.create_the_presentation_that_goes_with_a_challenge(agents_world, other_agents_secret, LOG_ORIGIN, challenge_of_the_standard_bundle, NOW)
  presentation_for_the_bundle_of_one_claim = python_library.create_the_presentation_that_goes_with_a_challenge(
    agents_world, agents_secret, LOG_ORIGIN, evidence_helpers.oracle_challenge_that_covers_a_disclosure(scenario["fresh_challenge_of_the_disclosure"], scenario["entry_index"], bundle_of_one_claim), NOW)
  other_fresh_challenge = make_a_random_fresh_challenge_wire_text()
  presentation_under_another_fresh_challenge = python_library.create_the_presentation_that_goes_with_a_challenge(
    agents_world, agents_secret, LOG_ORIGIN, evidence_helpers.oracle_challenge_that_covers_a_disclosure(other_fresh_challenge, scenario["entry_index"], bundle), NOW)
  for presentation in (presentation_of_the_other_agent, presentation_for_the_bundle_of_one_claim, presentation_under_another_fresh_challenge):
    remember_a_text_for_the_secret_scan(presentation)
  require_that(presentation_of_the_other_agent["nickname"] != scenario["submission_presentation"]["nickname"], "the other agent has another nickname at the log (so a refusal for 'not the committer' means something)")
  presentation_with_the_proof_of_the_other_agent = make_a_copy_with_one_member_changed(scenario["disclosure_presentation"], "proof", presentation_of_the_other_agent["proof"])
  presentation_cases = [
    ("a presentation that is nothing", "presentation_not_an_object", dict(disclosure_presentation=None)), ("a presentation that is a list", "presentation_not_an_object", dict(disclosure_presentation=[])),
    ("a presentation that is a text", "presentation_not_an_object", dict(disclosure_presentation="a proof")),
    ("a presentation made for a bundle of one claim, shown with the bundle of two (a claim added)", "challenge_mismatch", dict(disclosure_presentation=presentation_for_the_bundle_of_one_claim)),
    ("the presentation of the two-claim bundle shown with a bundle of one claim (a claim dropped)", "challenge_mismatch", dict(disclosure_bundle=bundle_of_one_claim)),
    ("the same two claims in the other order", "challenge_mismatch", dict(disclosure_bundle=make_a_bundle_with_one_member_changed(bundle, None, "items", list(reversed(bundle["items"]))))),
    ("a presentation made under another fresh challenge", "challenge_mismatch", dict(disclosure_presentation=presentation_under_another_fresh_challenge)),
    ("a verifier whose fresh challenge is another one", "challenge_mismatch", dict(fresh_challenge_wire_text_of_the_verifier=other_fresh_challenge)),
    ("another origin of the log", "scope_mismatch", dict(log_origin=OTHER_ORIGIN)), ("another nickname period", "scope_mismatch", dict(nickname_period="another-period")),
    ("a list that the verifier does not trust", "root_not_trusted", dict(world_of_the_agents=other_world)),
    ("a presentation of another agent of the same list (a valid proof, another nickname)", "discloser_is_not_the_committer", dict(disclosure_presentation=presentation_of_the_other_agent)),
    ("the proof of another agent in the committer's presentation", "proof_invalid", dict(disclosure_presentation=presentation_with_the_proof_of_the_other_agent))]
  table_sizes["presentations"] = require_the_disclosure_verdicts_of_a_table(libraries, scenario, "presentations", presentation_cases)
  number_of_verdicts += table_sizes["presentations"]
  print(f"      {table_sizes['presentations']} verdicts: a presentation for another bundle, challenge, origin, period or list, of another agent, with a foreign proof or that is no object is refused (the bundle and the position are covered by the challenge)")
  # --- a replay with the same registry is refused; the same presentation with another registry is accepted (replay protection is the verifier's state)
  for library in (python_library, javascript_library):
    registry = library.make_a_challenge_registry()
    first = verify_a_disclosure_of_the_scenario(library, libraries, scenario, challenge_registry=registry)
    second = verify_a_disclosure_of_the_scenario(library, libraries, scenario, challenge_registry=registry)
    require_that(first.is_accepted and not second.is_accepted and second.reason_code == "challenge_already_used", f"{library.language_name}: the same disclosure shown twice to one verifier is accepted once", f"{first} then {second}")
    third = verify_a_disclosure_of_the_scenario(library, libraries, scenario, challenge_registry=library.make_a_challenge_registry())
    require_that(third.is_accepted, f"{library.language_name}: a verifier with another registry has no memory of the first disclosure", f"{third}")
    number_of_verdicts += 3
  print("      a replay to the same verifier is refused (challenge_already_used); a verifier with another registry accepts it (the memory is the verifier's)")
  # --- the oracle's expected reason codes were typed in this file; the number of verdicts is part of the evidence
  evidence["refusals_of_a_disclosure"] = {"verdicts_in_both_languages": number_of_verdicts, "tables": table_sizes}


# ------------------------------------------------------------------------------------------------------------------------------------ check 5: the submission and the log's honesty

def make_a_log_with_the_entries_of_a_list_of_numbers(library: Any, entry_numbers: List[int], timestamps_after_each_group: List[Tuple[int, int]], seed: bytes = SIGNING_SEED_OF_THE_LOG,
                                                     identifier: str = LOG_IDENTIFIER) -> Tuple[Any, Dict[int, Dict[str, Any]]]:
  """A log that holds the filler entries with the given numbers (the entry's content is a function of the number) and the heads that it signed when it had the given sizes: timestamps_after_each_group
  is a list of (size, timestamp): a head is signed when the log has that size. Returns the log and the heads by size."""
  log = library.new_log(identifier, seed)
  heads: Dict[int, Dict[str, Any]] = {}
  wanted = dict(timestamps_after_each_group)
  if 0 in wanted:
    heads[0] = library.sign_a_tree_head(log, wanted[0])
  for entry_number in entry_numbers:
    library.append_an_entry(log, *make_the_filler_entry(entry_number))
    size = library.number_of_entries(log)
    if size in wanted:
      heads[size] = library.sign_a_tree_head(log, wanted[size])
  return log, heads


def run_check_5_the_submission_and_the_logs_honesty(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "the submission (a presentation for this commitment and no other), the entries that a log refuses, and what a monitor does with two tree heads")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both_libraries = (python_library, javascript_library)
  scenario = _STATE["scenario_of_the_python_party"]
  agents_world, other_world = libraries["agents_world"], libraries["other_world"]
  presentation = scenario["submission_presentation"]
  commitment = scenario["records"]["python"].commitment_octets
  claim_count = scenario["records"]["python"].claim_count
  fresh_challenge = scenario["fresh_challenge_of_the_submission"]
  number_of_verdicts = 0
  # --- the submission: what the presentation covers
  other_commitment = hashlib.sha256(b"another commitment").digest()
  for library in both_libraries:
    log = library.new_log(LOG_IDENTIFIER, SIGNING_SEED_OF_THE_LOG)
    for index in range(NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY):
      library.append_an_entry(log, *make_the_filler_entry(index))
    # the log hands out the octets of an entry and keeps its own (found by reading the JavaScript library for the class of defect that the mutation calibration of R11 had shown, a library that hands out or keeps
    # its own object: the log handed out the Buffer that it holds, so a caller that changed the octets changed the entry; a Python log hands out `bytes`, which nobody can change)
    require_that(library.show_that_the_octets_of_an_entry_that_the_log_handed_out_cannot_change_what_the_log_holds(log, 0),
                 f"{library.language_name}: changing the octets of an entry that the log handed out does not change the entry that the log holds")
    base_arguments: Dict[str, Any] = dict(presentation=presentation, record_commitment_octets=commitment, claim_count=claim_count, fresh_challenge_wire_text_of_the_log=fresh_challenge, log_origin=LOG_ORIGIN,
                                          world_of_the_agents=agents_world, now_unix_seconds=NOW)
    cases = [
      ("a presentation made for another commitment", "challenge_mismatch", dict(record_commitment_octets=other_commitment)),
      ("a commitment of 31 octets", "challenge_mismatch", dict(record_commitment_octets=commitment[:-1])),
      ("another claim count", "challenge_mismatch", dict(claim_count=claim_count - 1)), ("another claim count (higher)", "challenge_mismatch", dict(claim_count=claim_count + 1)),
      ("another fresh challenge of the log", "challenge_mismatch", dict(fresh_challenge_wire_text_of_the_log=make_a_random_fresh_challenge_wire_text())),
      ("another origin of the log", "scope_mismatch", dict(log_origin=OTHER_ORIGIN)), ("another nickname period", "scope_mismatch", dict(nickname_period="another-period")),
      ("a list that the log does not trust", "root_not_trusted", dict(world_of_the_agents=other_world)), ("a presentation that is nothing", "presentation_not_an_object", dict(presentation=None)),
      ("a presentation that is a list", "presentation_not_an_object", dict(presentation=[]))]
    for description, expected_reason_code, replaced_arguments in cases:
      arguments = dict(base_arguments)
      arguments.update(replaced_arguments)
      entries_before = library.number_of_entries(log)
      verdict = library.verify_a_submission_and_append_it_to_the_log(log, arguments["presentation"], arguments["record_commitment_octets"], arguments["claim_count"], arguments["fresh_challenge_wire_text_of_the_log"],
                                                                     arguments["log_origin"], arguments["world_of_the_agents"], library.make_a_challenge_registry(), arguments["now_unix_seconds"],
                                                                     arguments.get("nickname_period"))
      require_that(not verdict.is_accepted and verdict.reason_code == expected_reason_code and verdict.entry_index is None, f"{library.language_name}: a submission with {description}", f"{verdict}")
      require_that(library.number_of_entries(log) == entries_before, f"{library.language_name}: a refused submission appends nothing ({description})")
      number_of_verdicts += 1
    registry = library.make_a_challenge_registry()
    first = library.verify_a_submission_and_append_it_to_the_log(log, presentation, commitment, claim_count, fresh_challenge, LOG_ORIGIN, agents_world, registry, NOW)
    entries_after_the_first = library.number_of_entries(log)
    second = library.verify_a_submission_and_append_it_to_the_log(log, presentation, commitment, claim_count, fresh_challenge, LOG_ORIGIN, agents_world, registry, NOW)
    require_that(first.is_accepted and first.entry_index == NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY and entries_after_the_first == NUMBER_OF_FILLER_ENTRIES_BEFORE_THE_COMMITTERS_ENTRY + 1,
                 f"{library.language_name}: the honest submission is accepted once and appended", f"{first}")
    require_that(not second.is_accepted and second.reason_code == "challenge_already_used" and library.number_of_entries(log) == entries_after_the_first, f"{library.language_name}: a replayed submission is refused and appends nothing", f"{second}")
    number_of_verdicts += 2
  print(f"      {number_of_verdicts} submission verdicts: a presentation for another commitment, count, challenge, origin, period or list, no object, and a replay are refused and append nothing; the honest one is appended once")

  # --- entries that a log refuses to hold (malformed content never enters the tree)
  good_nickname, good_commitment, good_count = make_the_filler_entry(0)
  entry_cases = [
    ("a nickname without the prefix", ("00" * 32, good_commitment, good_count)), ("a nickname in capital letters", ("0x" + "AB" * 32, good_commitment, good_count)),
    ("a nickname of 63 digits", ("0x" + "a" * 63, good_commitment, good_count)), ("a nickname of 65 digits", ("0x" + "a" * 65, good_commitment, good_count)),
    ("a nickname with a newline after it", ("0x" + "ab" * 32 + "\n", good_commitment, good_count)), ("a nickname that is nothing", (None, good_commitment, good_count)),
    # found by the mutation meta-test: a pattern without its start anchor took the wire text of a nickname with a letter in front of it
    ("a nickname with a letter in front of the 0x", ("z0x" + "ab" * 32, good_commitment, good_count)),
    ("a nickname that is a number", (5, good_commitment, good_count)), ("a commitment of 31 octets", (good_nickname, good_commitment[:-1], good_count)),
    ("a commitment of 33 octets", (good_nickname, good_commitment + b"\x00", good_count)), ("a commitment that is a text", (good_nickname, "a" * 64, good_count)),
    ("a claim count of zero", (good_nickname, good_commitment, 0)), ("a claim count above the maximum", (good_nickname, good_commitment, MAXIMUM_CLAIMS_IN_A_RECORD + 1)),
    ("a claim count that is negative", (good_nickname, good_commitment, -1)), ("a claim count that is a boolean", (good_nickname, good_commitment, True)),
    ("a claim count that is a text", (good_nickname, good_commitment, "3"))]
  for library in both_libraries:
    log = library.new_log(LOG_IDENTIFIER, SIGNING_SEED_OF_THE_LOG)
    for description, arguments in entry_cases:
      require_the_refusal(lambda: library.append_an_entry(log, *arguments), "log_entry_malformed", f"{library.language_name}: an entry with {description}")
      require_that(library.number_of_entries(log) == 0, f"{library.language_name}: a refused entry is not in the log ({description})")
    require_that(library.append_an_entry(log, good_nickname, good_commitment, MAXIMUM_CLAIMS_IN_A_RECORD) == 0, f"{library.language_name}: the largest claim count is accepted")
    for description, action, reason in (
        ("an entry at the index of the tree size", lambda: library.get_the_entry_octets(log, 1), "entry_not_in_the_log"), ("an entry at a negative index", lambda: library.get_the_entry_octets(log, -1), "entry_not_in_the_log"),
        ("an entry at an index that is a boolean", lambda: library.get_the_entry_octets(log, True), "entry_not_in_the_log"),
        ("an inclusion proof beyond the entries", lambda: library.make_an_inclusion_proof(log, 0, 2), "entry_not_in_the_log"), ("an inclusion proof for a missing entry", lambda: library.make_an_inclusion_proof(log, 1, 1), "entry_not_in_the_log"),
        ("an inclusion proof for size zero", lambda: library.make_an_inclusion_proof(log, 0, 0), "entry_not_in_the_log"), ("a consistency proof from size zero", lambda: library.make_a_consistency_proof(log, 0, 1), "tree_sizes_invalid"),
        ("a consistency proof to a size beyond the entries", lambda: library.make_a_consistency_proof(log, 1, 2), "tree_sizes_invalid"), ("a consistency proof backwards", lambda: library.make_a_consistency_proof(log, 2, 1), "tree_sizes_invalid")):
      require_the_refusal(action, reason, f"{library.language_name}: {description}")
  print(f"      {len(entry_cases)} malformed entries are refused by both logs and never appended; the largest claim count is accepted; the proofs of a log that cannot be made are refused with their reasons")

  # --- the monitor: two signed heads and a consistency proof
  entry_numbers_of_the_honest_log = list(range(20, 29))  # nine entries
  sizes_and_times_of_the_heads = [(0, NOW - 1000), (3, NOW - 900), (5, NOW - 600), (9, NOW - 300)]
  honest_logs = {library.language_name: make_a_log_with_the_entries_of_a_list_of_numbers(library, entry_numbers_of_the_honest_log, sizes_and_times_of_the_heads) for library in both_libraries}
  public_key_hexadecimal = the_public_key_hexadecimal_of_a_seed(SIGNING_SEED_OF_THE_LOG)
  require_that(honest_logs["python"][1] == honest_logs["javascript"][1], "the heads of the honest log of the two languages are identical")
  heads = honest_logs["python"][1]
  number_of_monitor_verdicts = 0

  def run_the_monitor(library: Any, earlier_head: Any, later_head: Any, proof: Any, **replaced: Any) -> Optional[str]:
    """None when the monitor accepts, else the reason code of its refusal."""
    arguments = dict(trusted_log_identifier=LOG_IDENTIFIER, trusted_log_public_key_hexadecimal=public_key_hexadecimal, now_unix_seconds=NOW)
    arguments.update(replaced)
    try:
      library.verify_that_a_later_tree_head_extends_an_earlier_one(earlier_head, later_head, proof, arguments["trusted_log_identifier"], arguments["trusted_log_public_key_hexadecimal"], arguments["now_unix_seconds"])
    except evidence_helpers.SealedEvidenceLibraryRefusal as refusal:
      _STATE["texts_to_scan"].append(str(refusal))
      return refusal.reason_code
    return None

  for library in both_libraries:
    log = honest_logs[library.language_name][0]
    for first_size, second_size in ((0, 3), (0, 9), (3, 5), (3, 9), (5, 9), (3, 3), (9, 9), (0, 0)):
      earlier = heads.get(first_size)
      later = heads.get(second_size)
      proof = [] if first_size in (0, second_size) else library.make_a_consistency_proof(log, first_size, second_size)
      require_that(run_the_monitor(library, earlier, later, proof) is None, f"{library.language_name}: the monitor accepts the honest extension from size {first_size} to size {second_size}")
      number_of_monitor_verdicts += 1
  # logs that are not append-only: a fork, a log that forgot an entry, a log that changed the first entry; and (below) a fork that starts after the monitor's head
  entry_numbers_of_the_logs_that_are_not_append_only = {
    "a fork at the third entry": [20, 21, 90] + list(range(23, 29)), "a log that forgot the second entry": [20] + list(range(22, 29)), "a log with another first entry": [91] + list(range(21, 29))}
  for library in both_libraries:
    for name, entry_numbers in entry_numbers_of_the_logs_that_are_not_append_only.items():
      later_size = len(entry_numbers)
      forked_log, heads_of_the_forked_log = make_a_log_with_the_entries_of_a_list_of_numbers(library, entry_numbers, [(later_size, NOW - 300)])
      for earlier_size in (3, 5):
        proof_of_the_fork = library.make_a_consistency_proof(forked_log, earlier_size, later_size)
        require_that(run_the_monitor(library, heads[earlier_size], heads_of_the_forked_log[later_size], proof_of_the_fork) == "log_is_not_append_only",
                     f"{library.language_name}: the monitor with the honest head of size {earlier_size} refuses {name}")
        number_of_monitor_verdicts += 1
    # a fork after the monitor's head is consistent with that head (nothing is wrong for a monitor that holds the fifth head) and inconsistent with the ninth head of the honest log
    fork_in_this_language = make_a_log_with_the_entries_of_a_list_of_numbers(library, list(range(20, 25)) + [92, 93, 94, 95], [(9, NOW - 300)])
    require_that(fork_in_this_language[1][9]["root_hash_hexadecimal"] != heads[9]["root_hash_hexadecimal"], "the fork after the fifth entry has another root than the honest log")
    proof_of_the_late_fork = library.make_a_consistency_proof(fork_in_this_language[0], 5, 9)
    require_that(run_the_monitor(library, heads[5], fork_in_this_language[1][9], proof_of_the_late_fork) is None, f"{library.language_name}: a fork after the entries that the monitor knows is not visible to a monitor that holds only the fifth head")
    require_that(run_the_monitor(library, heads[9], fork_in_this_language[1][9], []) == "log_is_not_append_only", f"{library.language_name}: two different heads of the same size are refused by the monitor that holds the ninth head")
    number_of_monitor_verdicts += 2
    # damaged proofs and heads
    honest_proof = library.make_a_consistency_proof(honest_logs[library.language_name][0], 3, 9)
    damaged_proofs = [("a proof with a bit changed", [flip_one_bit_of_a_hexadecimal_text(honest_proof[0], 4)] + honest_proof[1:]), ("a proof without its last hash", honest_proof[:-1]),
                      ("a proof with a hash added", honest_proof + [hashlib.sha256(b"extra").hexdigest()]), ("an empty proof", []), ("a proof of hashes in capital letters", [honest_proof[0].upper()] + honest_proof[1:]),
                      ("a proof that is nothing", None), ("a proof with a number in it", [5] + honest_proof[1:])]
    for description, damaged in damaged_proofs:
      require_that(run_the_monitor(library, heads[3], heads[9], damaged) == "log_is_not_append_only", f"{library.language_name}: the monitor refuses {description}")
      number_of_monitor_verdicts += 1
    require_that(run_the_monitor(library, heads[0], heads[9], honest_proof) == "log_is_not_append_only", f"{library.language_name}: a proof from the empty tree must be empty")
    require_that(run_the_monitor(library, heads[5], heads[3], []) == "tree_heads_out_of_order", f"{library.language_name}: the heads in the wrong order (size) are refused")
    head_that_is_smaller_in_time = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, LOG_IDENTIFIER, 9, NOW - 301 - 3600, bytes.fromhex(heads[9]["root_hash_hexadecimal"]))
    require_that(run_the_monitor(library, heads[5], head_that_is_smaller_in_time, honest_proof) == "tree_heads_out_of_order", f"{library.language_name}: a later head that is older than the earlier head is refused")
    # a head that is LATER in time but smaller in size (a log that took entries back) is out of order by its size alone; without the test of the sizes only the proof would refuse it, with another reason
    # (found by the mutation meta-test: both languages passed with the test of the sizes removed)
    head_that_is_later_in_time_and_smaller_in_size = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, LOG_IDENTIFIER, 3, NOW - 100, bytes.fromhex(heads[3]["root_hash_hexadecimal"]))
    require_that(run_the_monitor(library, heads[5], head_that_is_later_in_time_and_smaller_in_size, []) == "tree_heads_out_of_order", f"{library.language_name}: a later head that has fewer entries than the earlier head is refused")
    require_that(run_the_monitor(library, heads[3], make_a_copy_with_one_member_changed(heads[9], "signature_hexadecimal", flip_one_bit_of_a_hexadecimal_text(heads[9]["signature_hexadecimal"], 9)), honest_proof) == "tree_head_signature_invalid",
                 f"{library.language_name}: the monitor refuses a later head with a damaged signature")
    require_that(run_the_monitor(library, make_a_copy_with_one_member_changed(heads[3], "signature_hexadecimal", flip_one_bit_of_a_hexadecimal_text(heads[3]["signature_hexadecimal"], 9)), heads[9], honest_proof) == "tree_head_signature_invalid",
                 f"{library.language_name}: the monitor refuses an earlier head with a damaged signature")
    require_that(run_the_monitor(library, heads[3], sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, OTHER_LOG_IDENTIFIER, 9, NOW - 300, bytes.fromhex(heads[9]["root_hash_hexadecimal"])), honest_proof) == "tree_head_from_another_log",
                 f"{library.language_name}: the monitor refuses the head of another log")
    require_that(run_the_monitor(library, heads[3], heads[9], honest_proof, now_unix_seconds=NOW - 300 - MAXIMUM_CLOCK_SKEW_IN_SECONDS - 1) == "tree_head_from_the_future", f"{library.language_name}: a monitor whose clock is far behind refuses the heads")
    number_of_monitor_verdicts += 8
  print(f"      {number_of_monitor_verdicts} monitor verdicts in both languages: honest extensions accepted (including from the empty tree); a fork, a forgotten or changed entry, a damaged, empty, extended or missing proof, heads out of order, a damaged signature and another log's head refused")
  # THE LOCK OF THE LOG. The module says "Thread-safe (one lock)"; no row appended from more than one thread, so a log without its lock was not seen (found by reading the module in the mutation
  # calibration of 2026-12-17). THIS IS A STRESS ROW AND SAYS SO: the honest log never fails it; a log without its lock fails it when two appends interleave between the list of entries and the tree,
  # which the row makes likely by asking the interpreter to switch threads every microsecond. It has no deterministic form through the public interface: the log takes the entry as octets, and
  # nothing of the caller runs while it holds the lock. The JavaScript twin has one thread: nothing to test there.
  # MEASURED on 2026-12-17 (a scratch script, 30 runs of each, the mutant `r14_python_the_log_appends_without_its_lock`): against the log without its lock EVERY run saw entries that were not the leaf of the tree at
  # their index (12 to 133 of the 200 entries; no run saw a repeated index or an error); against the unchanged log no run saw anything.
  number_of_threads_of_the_stress_row, appends_per_thread_of_the_stress_row = 8, 25
  number_of_entries_of_the_stress_row = number_of_threads_of_the_stress_row * appends_per_thread_of_the_stress_row
  log_of_the_stress_row = python_library.new_log("log-of-the-stress-row", SIGNING_SEED_OF_THE_LOG)
  indexes_returned_in_each_thread: List[List[int]] = [[] for _ in range(number_of_threads_of_the_stress_row)]
  problems_raised_in_the_threads: List[BaseException] = []

  def append_the_filler_entries_of_one_thread(thread_number: int) -> None:
    try:
      for position_in_the_thread in range(appends_per_thread_of_the_stress_row):
        entry_number = 1000 + thread_number * appends_per_thread_of_the_stress_row + position_in_the_thread
        indexes_returned_in_each_thread[thread_number].append(python_library.append_an_entry(log_of_the_stress_row, *make_the_filler_entry(entry_number)))
    except BaseException as problem:  # the gate must see what a thread raised, so it is kept and shown below
      problems_raised_in_the_threads.append(problem)

  threads_of_the_stress_row = [threading.Thread(target=append_the_filler_entries_of_one_thread, args=(thread_number,)) for thread_number in range(number_of_threads_of_the_stress_row)]
  switch_interval_before_the_stress_row = sys.getswitchinterval()
  sys.setswitchinterval(1e-6)
  try:
    for one_thread in threads_of_the_stress_row:
      one_thread.start()
    for one_thread in threads_of_the_stress_row:
      one_thread.join(180)
  finally:
    sys.setswitchinterval(switch_interval_before_the_stress_row)
  require_that(not any(one_thread.is_alive() for one_thread in threads_of_the_stress_row) and not problems_raised_in_the_threads,
               f"python log: {number_of_threads_of_the_stress_row} threads that append {appends_per_thread_of_the_stress_row} entries each all end without an error (raised: {problems_raised_in_the_threads!r})")
  require_that(sorted(index for indexes_of_one_thread in indexes_returned_in_each_thread for index in indexes_of_one_thread) == list(range(number_of_entries_of_the_stress_row))
               and python_library.number_of_entries(log_of_the_stress_row) == number_of_entries_of_the_stress_row,
               "python log: appends from several threads at once get every index from 0 to the last once and the log holds all of them")
  head_of_the_stress_row = python_library.sign_a_tree_head(log_of_the_stress_row, NOW)
  root_of_the_stress_row = bytes.fromhex(head_of_the_stress_row["root_hash_hexadecimal"])
  entry_numbers_whose_entry_is_not_in_the_tree_at_its_index = []
  for entry_index in range(number_of_entries_of_the_stress_row):
    try:
      python_library.verify_that_an_entry_is_in_a_signed_tree_head(python_library.get_the_entry_octets(log_of_the_stress_row, entry_index), entry_index,
                                                                   python_library.make_an_inclusion_proof(log_of_the_stress_row, entry_index, number_of_entries_of_the_stress_row), number_of_entries_of_the_stress_row, root_of_the_stress_row)
    except evidence_helpers.SealedEvidenceLibraryRefusal:
      entry_numbers_whose_entry_is_not_in_the_tree_at_its_index.append(entry_index)
  require_that(not entry_numbers_whose_entry_is_not_in_the_tree_at_its_index,
               f"python log: after appends from several threads at once, every entry of the log is the leaf of the tree at the same index (entries that are not: {entry_numbers_whose_entry_is_not_in_the_tree_at_its_index[:10]})")
  require_that({python_library.get_the_entry_octets(log_of_the_stress_row, entry_index) for entry_index in range(number_of_entries_of_the_stress_row)} ==
               {python_library.make_the_log_entry_octets(*make_the_filler_entry(1000 + entry_number)) for entry_number in range(number_of_entries_of_the_stress_row)},
               "python log: the log holds each of the appended entries exactly once after appends from several threads at once")
  print(f"      {number_of_entries_of_the_stress_row} entries appended by {number_of_threads_of_the_stress_row} threads at once (switch interval 1 microsecond): every index once, every entry at the leaf of its own index, every entry once (a stress row)")
  evidence["submission_and_monitor"] = {"submission_verdicts": number_of_verdicts, "monitor_verdicts": number_of_monitor_verdicts, "malformed_entries": len(entry_cases),
                                        "entries_appended_by_threads_at_once": number_of_entries_of_the_stress_row}


# ------------------------------------------------------------------------------------------------------------------------------------ check 6: the salts

def run_check_6_the_salts(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "the salts: 32 random octets per claim that never repeat, a guess at a small value cannot be tested without the claim's salt, and the order of the claims is not in the commitment")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both_libraries = (python_library, javascript_library)
  salts_seen_in_both_languages = set()
  number_of_random_salts = 0
  for library in both_libraries:
    commitments = set()
    for _round in range(10):
      record = library.seal_a_record_of_claims(CLAIMS_OF_THE_RECORD)
      bundle = library.make_a_disclosure_bundle(record, list(CLAIMS_OF_THE_RECORD))
      commitments.add(record.commitment_octets)
      require_that(sorted(item["leaf_index"] for item in bundle["items"]) == list(range(len(CLAIMS_OF_THE_RECORD))), f"{library.language_name}: a bundle of every claim holds every position once")
      for item in bundle["items"]:
        salt_text, name, value = library.parse_a_disclosure_text(item["disclosure"])
        require_that(re.fullmatch(r"[A-Za-z0-9_-]{43}", salt_text) is not None and len(base64.urlsafe_b64decode(salt_text + "=")) == 32, f"{library.language_name}: a salt is 32 octets (43 base64url characters)", salt_text)
        require_that(salt_text not in salts_seen_in_both_languages, f"{library.language_name}: a random salt never repeats (not within a language, not between the two languages)")
        salts_seen_in_both_languages.add(salt_text)
        number_of_random_salts += 1
        require_that(CLAIMS_OF_THE_RECORD[name] == value, f"{library.language_name}: the disclosure holds the claim that was sealed")
    require_that(len(commitments) == 10, f"{library.language_name}: ten records of the same claims have ten different commitments (the salts are fresh every time)")
    texts_of_one_claim = {library.make_the_disclosure_text_of_one_claim("name", "value") for _ in range(25)}
    require_that(len(texts_of_one_claim) == 25, f"{library.language_name}: the disclosure of one claim is different every time (a fresh salt each)")
  print(f"      {number_of_random_salts} random salts of two languages are 32 octets each and all different; ten records of the same claims have ten different commitments in each language")

  # --- a guess at a small-range value cannot be tested without the claim's salt
  scenario = _STATE["scenario_of_the_python_party"]
  true_digests = {evidence_helpers.oracle_digest_text_of_a_disclosure(evidence_helpers.oracle_disclosure_text(scenario["salts"][name], name, value)) for name, value in CLAIMS_OF_THE_RECORD.items()}
  require_that(len(true_digests) == len(CLAIMS_OF_THE_RECORD), "the digests of the five claims are different")
  guessed_claim_name, true_value = "temperature_celsius", CLAIMS_OF_THE_RECORD["temperature_celsius"]
  wrong_salts = [base64.urlsafe_b64encode(hashlib.sha256(f"airs-zkpr-gate-c7-6/wrong-salt/{index}".encode("ascii")).digest()).decode("ascii").rstrip("=") for index in range(10)]
  number_of_guesses = 0
  for library in both_libraries:
    for guessed_value in range(100):
      for wrong_salt in wrong_salts:
        digest = library.compute_the_digest_text_of_a_disclosure(library.make_the_disclosure_text_of_one_claim(guessed_claim_name, str(guessed_value), wrong_salt))
        require_that(digest not in true_digests, f"{library.language_name}: a guess at the value {guessed_value} with a wrong salt matches no digest of the record")
        number_of_guesses += 1
      digest_with_the_true_salt = library.compute_the_digest_text_of_a_disclosure(library.make_the_disclosure_text_of_one_claim(guessed_claim_name, str(guessed_value), scenario["salts"][guessed_claim_name]))
      require_that((digest_with_the_true_salt in true_digests) == (str(guessed_value) == true_value), f"{library.language_name}: with the true salt exactly the true value (and no other) matches", f"{guessed_value}")
      number_of_guesses += 1
  print(f"      {number_of_guesses} guesses (the values 0 to 99 with ten wrong salts and with the true salt, two languages): only the true value with the true salt matches a digest of the record")

  # --- the order of the claims and the order of the insertion is not in the commitment; the claims are kept in the order of their digests
  salts = make_the_test_salts_of_the_claims(CLAIMS_OF_THE_RECORD, "order-test")
  reversed_claims = {name: CLAIMS_OF_THE_RECORD[name] for name in reversed(list(CLAIMS_OF_THE_RECORD))}
  expected_commitment = evidence_helpers.oracle_record_commitment([evidence_helpers.oracle_disclosure_text(salts[name], name, value) for name, value in CLAIMS_OF_THE_RECORD.items()])
  for library in both_libraries:
    forward = library.seal_a_record_of_claims(CLAIMS_OF_THE_RECORD, salts)
    backward = library.seal_a_record_of_claims(reversed_claims, salts)
    require_that(forward.commitment_octets == backward.commitment_octets == expected_commitment, f"{library.language_name}: the commitment does not depend on the order in which the claims were given")
    require_that(library.claim_names_of_a_record(forward) == library.claim_names_of_a_record(backward), f"{library.language_name}: the claims are kept in the same order whatever order they were given in")
  print("      the commitment is the same whatever order the claims are given in (both languages, equal to the oracle's)")
  evidence["salts"] = {"random_salts_checked": number_of_random_salts, "guesses_checked": number_of_guesses}


# ------------------------------------------------------------------------------------------------------------------------------------ check 7: what it does not do

def run_check_7_what_it_does_not_do(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "what it does not do (shown): no range or order proof, no check that a claim is true, a time that is the log's own word, a visible number of claims and a visible nickname")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both_libraries = (python_library, javascript_library)
  agents_world = libraries["agents_world"]
  scenario = _STATE["scenario_of_the_python_party"]
  committer_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_COMMITTER]
  # --- a claim is disclosed exactly or not at all: the verdict holds only the exact texts, a range cannot stand in for a value, and the verifier has no parameter that could ask for a proof about a hidden value
  for library in both_libraries:
    verdict = verify_a_disclosure_of_the_scenario(library, libraries, scenario)
    require_that(verdict.is_accepted and all(isinstance(value, str) for value in verdict.disclosed_claims.values()) and verdict.disclosed_claims == {name: CLAIMS_OF_THE_RECORD[name] for name in NAMES_OF_THE_CHOSEN_CLAIMS},
                 f"{library.language_name}: a disclosure shows the exact texts of the chosen claims and nothing about the others", f"{verdict}")
  salt_text = scenario["salts"]["temperature_celsius"]
  bundle_of_a_range = copy.deepcopy(scenario["bundle"])
  position_of_the_temperature = [python_library.parse_a_disclosure_text(item["disclosure"])[1] for item in bundle_of_a_range["items"]].index("temperature_celsius")
  bundle_of_a_range["items"][position_of_the_temperature]["disclosure"] = evidence_helpers.oracle_disclosure_text(salt_text, "temperature_celsius", ">= 2")
  require_that(require_the_disclosure_verdicts_of_a_table(libraries, scenario, "a range in place of a value", [("a range text with the true salt", "claim_not_in_the_record", dict(disclosure_bundle=bundle_of_a_range))]) == 2,
               "a statement about a range cannot be disclosed in place of the value (both languages refuse it)")
  names_of_the_parameters_of_the_python_verifier = list(inspect.signature(python_library.recipe.verify_a_disclosure_of_sealed_evidence).parameters)
  words_that_would_ask_for_a_proof_about_a_hidden_value = ("range", "greater", "less_than", "at_least", "at_most", "predicate", "bound", "threshold", "comparison")
  require_that(len(names_of_the_parameters_of_the_python_verifier) >= 10 and "disclosure_bundle" in names_of_the_parameters_of_the_python_verifier, "the scan of the verifier's parameter names finds the parameters that the verifier has (the scan is not vacuous)")
  require_that(not [name for name in names_of_the_parameters_of_the_python_verifier if any(word in name for word in words_that_would_ask_for_a_proof_about_a_hidden_value)],
               "the verifier has no parameter that could ask for a proof about a hidden value", f"{names_of_the_parameters_of_the_python_verifier}")
  print("      a disclosure shows the exact texts and nothing about the other claims; a range text is refused in place of a value; the verifier has no parameter for a range or an order")

  # --- the log proves WHEN and WHO, not that a claim is true: a false claim is sealed, logged, disclosed and accepted
  false_claims = {"delivery_id": "D-2002", "temperature_celsius": "999"}  # TEST DATA: the truth is 4 degrees; nobody checks
  salts = make_the_test_salts_of_the_claims(false_claims, "false-claims")
  record = python_library.seal_a_record_of_claims(false_claims, salts)
  log = python_library.new_log(LOG_IDENTIFIER, SIGNING_SEED_OF_THE_LOG)
  fresh_challenge_of_the_submission = make_a_random_fresh_challenge_wire_text()
  submission_presentation = python_library.create_the_presentation_that_goes_with_a_challenge(
    agents_world, committer_secret, LOG_ORIGIN, evidence_helpers.oracle_challenge_that_covers_a_submission(fresh_challenge_of_the_submission, record.commitment_octets, record.claim_count), NOW)
  verdict_of_the_submission = python_library.verify_a_submission_and_append_it_to_the_log(
    log, submission_presentation, record.commitment_octets, record.claim_count, fresh_challenge_of_the_submission, LOG_ORIGIN, agents_world, python_library.make_a_challenge_registry(), NOW)
  require_that(verdict_of_the_submission.is_accepted, "the log accepts a record of false claims (it checks who, not what)", f"{verdict_of_the_submission}")
  head = python_library.sign_a_tree_head(log, NOW - 100)
  bundle = python_library.make_a_disclosure_bundle(record, ["temperature_celsius"])
  fresh_challenge_of_the_disclosure = make_a_random_fresh_challenge_wire_text()
  disclosure_presentation = python_library.create_the_presentation_that_goes_with_a_challenge(
    agents_world, committer_secret, LOG_ORIGIN, evidence_helpers.oracle_challenge_that_covers_a_disclosure(fresh_challenge_of_the_disclosure, 0, bundle), NOW)
  for presentation in (submission_presentation, disclosure_presentation):
    remember_a_text_for_the_secret_scan(presentation)
  for library in both_libraries:
    verdict = library.verify_a_disclosure_of_sealed_evidence(
      disclosure_bundle=bundle, disclosure_presentation=disclosure_presentation, entry_octets=python_library.get_the_entry_octets(log, 0), entry_index=0,
      inclusion_path_hexadecimal_texts=python_library.make_an_inclusion_proof(log, 0, 1), tree_head=head, trusted_log_identifier=LOG_IDENTIFIER, trusted_log_public_key_hexadecimal=log.public_key_hexadecimal,
      fresh_challenge_wire_text_of_the_verifier=fresh_challenge_of_the_disclosure, log_origin=LOG_ORIGIN, world_of_the_agents=agents_world, challenge_registry=library.make_a_challenge_registry(), now_unix_seconds=NOW)
    require_that(verdict.is_accepted and verdict.disclosed_claims == {"temperature_celsius": "999"}, f"{library.language_name}: a disclosure of a false claim is accepted (the log proves when and who, not that the claim is true)", f"{verdict}")
  print("      a false claim (999 degrees) is sealed, logged and disclosed, and both verifiers accept it: the evidence shows WHEN and WHO, not that it is true")

  # --- the time is the log's own word: a log that back-dates a head is believed by a verifier that holds no other head, and caught by a monitor that holds the honest one
  backdated_timestamp = NOW - 30 * 24 * 3600
  root_hash = bytes.fromhex(scenario["final_heads"]["python"]["root_hash_hexadecimal"])
  backdated_head = sign_a_tree_head_with_the_gates_own_key(SIGNING_SEED_OF_THE_LOG, LOG_IDENTIFIER, SIZE_OF_THE_FINAL_HEAD, backdated_timestamp, root_hash)
  ten_days_before_now = NOW - 10 * 24 * 3600
  for library in both_libraries:
    believed = verify_a_disclosure_of_the_scenario(library, libraries, scenario, tree_head=backdated_head, must_have_been_logged_no_later_than_unix_seconds=ten_days_before_now)
    require_that(believed.is_accepted and believed.logged_no_later_than_unix_seconds == backdated_timestamp, f"{library.language_name}: a verifier that holds no other head believes the back-dated head", f"{believed}")
    honest = verify_a_disclosure_of_the_scenario(library, libraries, scenario, must_have_been_logged_no_later_than_unix_seconds=ten_days_before_now)
    require_that(not honest.is_accepted and honest.reason_code == "logged_too_late", f"{library.language_name}: the same limit refuses the honest head", f"{honest}")
    reason_of_the_monitor = None
    try:
      library.verify_that_a_later_tree_head_extends_an_earlier_one(
        scenario["heads_right_after_the_submission"]["python"], backdated_head, scenario["consistency_proofs_between_the_heads"]["python"], LOG_IDENTIFIER, scenario["log_public_key_hexadecimal"], NOW)
    except evidence_helpers.SealedEvidenceLibraryRefusal as refusal:
      reason_of_the_monitor = refusal.reason_code
    require_that(reason_of_the_monitor == "tree_heads_out_of_order", f"{library.language_name}: a monitor that holds the honest earlier head refuses the back-dated head")
  print("      a back-dated head is believed by a verifier that holds no other head (and defeats its time limit); a monitor that holds the honest earlier head refuses it")

  # --- the number of claims and the nickname are visible to everybody who reads the log; no decoys
  nickname, commitment, claim_count = python_library.parse_the_log_entry_octets(python_library.get_the_entry_octets(scenario["logs"]["python"], scenario["entry_index"]))
  require_that(claim_count == len(CLAIMS_OF_THE_RECORD) == scenario["bundle"]["claim_count"] and nickname == scenario["submission_presentation"]["nickname"],
               "the number of claims (the entry and the bundle) and the committer's nickname are in what everybody reads")
  record_of_one_claim = [library.seal_a_record_of_claims({"only": "claim"}, {"only": scenario["salts"]["delivery_id"]}) for library in both_libraries]
  expected_leaf_hash = evidence_helpers.oracle_hash_of_a_leaf(evidence_helpers.oracle_digest_octets_of_a_disclosure(evidence_helpers.oracle_disclosure_text(scenario["salts"]["delivery_id"], "only", "claim")))
  for handle in record_of_one_claim:
    require_that(handle.claim_count == 1 and handle.commitment_octets == expected_leaf_hash, "a record of one claim has one leaf and no decoys: its commitment is the leaf hash of the claim's digest")
  print("      the entry shows the nickname and the number of claims; a record of one claim has one leaf (no decoy digests are added)")

  # --- a claim is text: a number is written as text by the caller
  for library in both_libraries:
    for description, value in (("a number", 4), ("nothing", None), ("a boolean", True), ("a list", ["4"]), ("an object", {"a": "4"})):
      require_the_refusal(lambda: library.seal_a_record_of_claims({"temperature_celsius": value}), "claim_malformed", f"{library.language_name}: a claim value that is {description}")
  print("      a claim value that is a number, nothing, a boolean, a list or an object is refused in both languages (claims are text)")
  evidence["what_it_does_not_do"] = {"false_claim_accepted": True, "backdated_head_believed_without_a_monitor": True, "backdated_head_caught_by_a_monitor": True}


# ------------------------------------------------------------------------------------------------------------------------------------ check 8: nothing private, the limits, the negative controls

def find_what_must_not_appear_in_texts(texts: List[str], secret_scalars_by_description: Dict[str, int], strings_by_description: Dict[str, str]) -> List[str]:
  """The gate's scanner: every text is searched for each secret scalar (decimal, hexadecimal with and without 0x, 32 octets big-endian and little-endian as hexadecimal), for each string (a salt, a seed in
  its forms, a claim value) and returns what it found. Hexadecimal is compared in lowercase."""
  needles: Dict[str, List[str]] = {}
  for description, scalar in secret_scalars_by_description.items():
    needles[description] = [str(scalar), format(scalar, "x"), format(scalar, "064x"), scalar.to_bytes(32, "big").hex(), scalar.to_bytes(32, "little").hex()]
  for description, text in strings_by_description.items():
    needles[description] = [text]
  findings = []
  for index, text in enumerate(texts):
    lowered = text.lower()
    for description, forms in needles.items():
      for form in forms:
        if form in text or form.lower() in lowered:
          findings.append(f"text {index} contains {description}")
          break
  return findings


def run_check_8_nothing_private_the_limits_and_the_negative_controls(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "nothing private in any text of the run, the limits are the same in both languages, and the negative controls show that the scans and the tables are not vacuous")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both_libraries = (python_library, javascript_library)
  scenario = _STATE["scenario_of_the_python_party"]
  agents_world = libraries["agents_world"]
  # --- the limits of records, claims, logs, seeds and the pure functions
  number_of_limit_cases = 0
  many_claims = {f"claim-{index}": "v" for index in range(MAXIMUM_CLAIMS_IN_A_RECORD)}
  for library in both_libraries:
    require_that(library.seal_a_record_of_claims(many_claims).claim_count == MAXIMUM_CLAIMS_IN_A_RECORD, f"{library.language_name}: a record of the maximum number of claims is accepted")
    longest = library.seal_a_record_of_claims({"n" * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE: "v" * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE})
    require_that(longest.claim_count == 1, f"{library.language_name}: a claim name and a value of the maximum length are accepted")
    for description, action, reason in (
        ("a record of one claim more than the maximum", lambda: library.seal_a_record_of_claims({**many_claims, "one-more": "v"}), "record_malformed"),
        ("a record without claims", lambda: library.seal_a_record_of_claims({}), "record_malformed"),
        ("a claim name of 4097 octets", lambda: library.seal_a_record_of_claims({"n" * (MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE + 1): "v"}), "claim_malformed"),
        ("a claim value of 4097 octets", lambda: library.seal_a_record_of_claims({"n": "v" * (MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE + 1)}), "claim_malformed"),
        ("a claim value of 1025 characters of four octets", lambda: library.seal_a_record_of_claims({"n": "\U0001F600" * (MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE // 4 + 1)}), "claim_malformed"),
        ("a claim value with an unpaired surrogate", lambda: library.seal_a_record_of_claims({"n": "a\ud800b"}), "claim_malformed"),
        ("a claim name with an unpaired surrogate", lambda: library.seal_a_record_of_claims({"a\udfffb": "v"}), "claim_malformed"),
        ("a salt of 4097 octets", lambda: library.make_the_disclosure_text_of_one_claim("n", "v", "s" * (MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE + 1)), "claim_malformed"),
        ("a disclosure bundle of a name that is not in the record", lambda: library.make_a_disclosure_bundle(longest, ["another"]), "claim_not_in_the_record")):
      require_the_refusal(action, reason, f"{library.language_name}: {description}")
      number_of_limit_cases += 1
    for identifier in ("a", "a" * 64, "a-b-c", "0-9", "evidence-log-one"):
      require_that(library.new_log(identifier, SIGNING_SEED_OF_THE_LOG).log_identifier == identifier, f"{library.language_name}: the log identifier {identifier[:20]!r} is accepted")
    for identifier in ("", "A", "a_b", "-a", "a-", "a--b", "a" * 65, "\u00e9", "a b", "a\n", "a.b", 5, None):
      require_the_refusal(lambda: library.new_log(identifier, SIGNING_SEED_OF_THE_LOG), "log_malformed", f"{library.language_name}: the log identifier {identifier!r}")
      number_of_limit_cases += 1
    for seed in (SIGNING_SEED_OF_THE_LOG[:-1], SIGNING_SEED_OF_THE_LOG + b"\x00", b"", "a" * 32, None):
      require_the_refusal(lambda: library.new_log(LOG_IDENTIFIER, seed), "log_malformed", f"{library.language_name}: the signing seed {seed!r}")
      number_of_limit_cases += 1
    root_for_the_limits = hashlib.sha256(b"limits").digest()
    for description, arguments in (
        ("a tree size of 2^53", (LOG_IDENTIFIER, 2 ** 53, 0, root_for_the_limits)), ("a negative tree size", (LOG_IDENTIFIER, -1, 0, root_for_the_limits)), ("a timestamp of 2^53", (LOG_IDENTIFIER, 1, 2 ** 53, root_for_the_limits)),
        ("a negative timestamp", (LOG_IDENTIFIER, 1, -1, root_for_the_limits)), ("a tree size that is a boolean", (LOG_IDENTIFIER, True, 0, root_for_the_limits)), ("a root of 31 octets", (LOG_IDENTIFIER, 1, 0, root_for_the_limits[:-1])),
        ("an identifier with a capital letter", ("Log", 1, 0, root_for_the_limits)), ("an identifier of 65 characters", ("a" * 65, 1, 0, root_for_the_limits))):
      require_the_refusal(lambda: library.compute_the_signed_text_octets_of_a_tree_head(*arguments), "tree_head_malformed", f"{library.language_name}: the signed text of a head with {description}")
      number_of_limit_cases += 1
    path_of_32 = [hashlib.sha256(bytes([index])).hexdigest() for index in range(32)]
    bundle_for_the_limits = {"claim_count": MAXIMUM_CLAIMS_IN_A_RECORD, "items": [{"disclosure": "A" * (4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE), "leaf_index": MAXIMUM_CLAIMS_IN_A_RECORD - 1, "inclusion_path": path_of_32}]}
    library.validate_a_disclosure_bundle(bundle_for_the_limits)
    for description, damaged in (("a path of 33 hashes", make_a_bundle_with_one_member_changed(bundle_for_the_limits, 0, "inclusion_path", path_of_32 + [path_of_32[0]])),
                                 ("a disclosure of 16385 characters", make_a_bundle_with_one_member_changed(bundle_for_the_limits, 0, "disclosure", "A" * (4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE + 1))),
                                 ("a claim count above the maximum", make_a_bundle_with_one_member_changed(bundle_for_the_limits, None, "claim_count", MAXIMUM_CLAIMS_IN_A_RECORD + 1))):
      require_the_refusal(lambda: library.validate_a_disclosure_bundle(damaged), "bundle_malformed", f"{library.language_name}: a bundle with {description}")
      number_of_limit_cases += 1
  print(f"      the limits are the same in both languages: {number_of_limit_cases} refusals at the edges of records, claims, salts, log identifiers, seeds, tree heads and bundles; the largest of each is accepted")

  # --- every text of the run holds no secret, no salt, no claim value, no signing seed
  secret_scalars = dict(_STATE["secrets_to_scan_for"])
  strings_that_must_not_appear = dict(_STATE["strings_that_must_not_appear"])
  for seed_description, seed in (("the signing seed of the log", SIGNING_SEED_OF_THE_LOG), ("the signing seed of another log", SIGNING_SEED_OF_ANOTHER_LOG)):
    strings_that_must_not_appear[f"{seed_description} (hexadecimal)"] = seed.hex()
    strings_that_must_not_appear[f"{seed_description} (base64)"] = base64.b64encode(seed).decode("ascii")
    strings_that_must_not_appear[f"{seed_description} (base64url)"] = base64.urlsafe_b64encode(seed).decode("ascii").rstrip("=")
  for name in NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED:
    strings_that_must_not_appear[f"the value of the claim {name}"] = CLAIMS_OF_THE_RECORD[name]
  texts = list(_STATE["texts_to_scan"])
  # what the scan must look for, counted from the facts (so that a dropped or a merged entry shows): the salts of every claim in the scenarios of the two parties, three texts of each of two signing seeds,
  # the value of every claim that stays undisclosed, and the whole disclosure text of every undisclosed claim in the scenarios of the two parties
  expected_number_of_strings_to_look_for = 2 * len(CLAIMS_OF_THE_RECORD) + 3 * 2 + len(NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED) + 2 * len(NAMES_OF_THE_CLAIMS_THAT_STAY_UNDISCLOSED)
  require_that(len(secret_scalars) >= 2 and len(strings_that_must_not_appear) == expected_number_of_strings_to_look_for and len(texts) >= 50, "the scan has things to look for and texts to look in (it is not vacuous)",
               f"{len(secret_scalars)} secrets, {len(strings_that_must_not_appear)} strings (expected {expected_number_of_strings_to_look_for}), {len(texts)} texts")
  findings = find_what_must_not_appear_in_texts(texts, secret_scalars, strings_that_must_not_appear)
  require_that(not findings, "no text of the run contains a secret, a salt, an undisclosed claim value or a signing seed", f"{findings[:5]}")
  print(f"      {len(texts)} texts (presentations, bundles, heads, entries, what a record and a log show about themselves, every refusal message) hold none of {len(secret_scalars)} secrets and {len(strings_that_must_not_appear)} salts, seeds and values")

  # --- the negative controls
  planted_scalar = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_COMMITTER]
  for description, planted_text, scalars, strings in (
      ("a secret in decimal", f"the secret is {planted_scalar}", {"the secret": planted_scalar}, {}),
      ("a secret in hexadecimal in capital letters", "0x" + format(planted_scalar, "064x").upper(), {"the secret": planted_scalar}, {}),
      ("a salt", "salt=" + scenario["salts"]["destination"] + ";", {}, {"a salt": scenario["salts"]["destination"]}),
      ("a seed in base64", "seed " + base64.b64encode(SIGNING_SEED_OF_THE_LOG).decode("ascii"), {}, {"a seed": base64.b64encode(SIGNING_SEED_OF_THE_LOG).decode("ascii")}),
      ("a claim value", "dest: warehouse 12", {}, {"a value": "warehouse 12"})):
    require_that(find_what_must_not_appear_in_texts(["clean text", planted_text], scalars, strings) == ["text 1 contains " + next(iter({**scalars, **strings}))],
                 f"the scanner finds {description} that is planted in a text (and only there)")
  require_that(find_what_must_not_appear_in_texts(["clean text"], {"the secret": planted_scalar}, {"a salt": scenario["salts"]["destination"]}) == [], "the scanner reports nothing for a clean text")
  try:
    require_the_refusal(lambda: None, "a_reason", "the control that the call returns")
    raise AssertionError("the control did not fail")
  except AssertionError as problem:
    require_that("expected a refusal" in str(problem), "the refusal helper fails when the call is not refused", str(problem))
  try:
    require_the_refusal(lambda: python_library.parse_a_disclosure_text("!!"), "a_reason_that_is_not_the_real_one", "the control that the reason is wrong")
    raise AssertionError("the control did not fail")
  except AssertionError as problem:
    require_that("the reason code" in str(problem), "the refusal helper fails when the reason code is wrong", str(problem))
  # both standard verifiers refuse a head that has one bit changed (the oracle's text; the signature of the honest head)
  head = scenario["final_heads"]["python"]
  public_key_octets = bytes.fromhex(scenario["log_public_key_hexadecimal"])
  root = bytes.fromhex(head["root_hash_hexadecimal"])
  damaged_cases = [
    (public_key_octets, evidence_helpers.oracle_signed_text_of_a_tree_head(LOG_IDENTIFIER, head["tree_size"], head["timestamp_unix_seconds"], bytes([root[0] ^ 1]) + root[1:]), bytes.fromhex(head["signature_hexadecimal"])),
    (public_key_octets, evidence_helpers.oracle_signed_text_of_a_tree_head(LOG_IDENTIFIER, head["tree_size"] + 1, head["timestamp_unix_seconds"], root), bytes.fromhex(head["signature_hexadecimal"])),
    (public_key_octets, evidence_helpers.oracle_signed_text_of_a_tree_head(LOG_IDENTIFIER, head["tree_size"], head["timestamp_unix_seconds"], root), bytes.fromhex(flip_one_bit_of_a_hexadecimal_text(head["signature_hexadecimal"], 20)))]
  require_that(not any(evidence_helpers.verify_an_ed25519_signature_with_the_cryptography_package(*case) for case in damaged_cases), "the `cryptography` package refuses a head with one bit changed (root, size or signature)")
  require_that(evidence_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node(damaged_cases) == [False, False, False], "`crypto.verify` of Node refuses a head with one bit changed (root, size or signature)")
  # the bundle digest of the oracle and of both libraries changes with every member of the bundle
  digests = {evidence_helpers.oracle_digest_octets_of_a_disclosure_bundle(scenario["bundle"])}
  for damaged in (make_a_bundle_with_one_member_changed(scenario["bundle"], None, "claim_count", scenario["bundle"]["claim_count"] + 1), make_a_bundle_with_one_member_changed(scenario["bundle"], 0, "leaf_index", 0),
                  make_a_bundle_with_one_member_changed(scenario["bundle"], 0, "inclusion_path", scenario["bundle"]["items"][0]["inclusion_path"][:-1]),
                  make_a_bundle_with_one_member_changed(scenario["bundle"], 0, "disclosure", scenario["bundle"]["items"][1]["disclosure"]), make_a_bundle_with_one_member_changed(scenario["bundle"], None, "items", scenario["bundle"]["items"][:1])):
    digest = evidence_helpers.oracle_digest_octets_of_a_disclosure_bundle(damaged)
    require_that(digest not in digests, "the oracle's bundle digest changes with every member of the bundle")
    digests.add(digest)
    for library in both_libraries:
      require_that(library.compute_the_digest_octets_of_a_disclosure_bundle(damaged) == digest, f"{library.language_name}: the bundle digest of a damaged bundle equals the oracle's")
  print("      the scanner finds a planted secret, salt, seed and value (and only there), the refusal helper fails when it must, both standard Ed25519 verifiers refuse a head with one bit changed, and every member of a bundle changes its digest")
  evidence["nothing_private"] = {"texts_scanned": len(texts), "secrets_looked_for": len(secret_scalars), "strings_looked_for": len(strings_that_must_not_appear), "limit_cases": number_of_limit_cases}


CHECKS: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], None]]] = [
  ("the oracles, the examples of RFC 9901 and the imports", lambda libraries, evidence: run_check_1_the_oracles_the_rfc_9901_examples_and_the_imports(libraries, evidence)),
  ("the RFC 9162 core against the recursive oracle", lambda libraries, evidence: run_check_2_the_rfc_9162_core_against_the_recursive_oracle(libraries, evidence)),
  ("the honest flow with real presentations in both languages", lambda libraries, evidence: run_check_3_the_honest_flow_with_real_presentations_in_both_languages(libraries, evidence)),
  ("the refusals of a disclosure", lambda libraries, evidence: run_check_4_the_refusals_of_a_disclosure(libraries, evidence)),
  ("the submission and the log's honesty", lambda libraries, evidence: run_check_5_the_submission_and_the_logs_honesty(libraries, evidence)),
  ("the salts", lambda libraries, evidence: run_check_6_the_salts(libraries, evidence)),
  ("what it does not do", lambda libraries, evidence: run_check_7_what_it_does_not_do(libraries, evidence)),
  ("nothing private, the limits and the negative controls", lambda libraries, evidence: run_check_8_nothing_private_the_limits_and_the_negative_controls(libraries, evidence)),
]


def main() -> None:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the list of checks has the number of checks that the banners say")
  evidence: Dict[str, Any] = {"gate": "C7.6 R14 sealed evidence", "number_of_checks": NUMBER_OF_CHECKS, "check_seconds": {}}
  began = time.time()
  try:
    libraries = get_the_libraries_and_worlds()
    for _index, (name, check) in enumerate(CHECKS, start=1):
      check_began = time.time()
      check(libraries, evidence)
      evidence["check_seconds"][name] = round(time.time() - check_began, 1)
  finally:
    close_the_node_session()
  evidence["total_seconds"] = round(time.time() - began, 1)
  toolchain.write_evidence_json("phase_c7_6_r14_sealed_evidence", evidence)
  print(f"=== ALL PHASE 7 GATE C7.6 CHECKS PASS === ({evidence['total_seconds']:.0f} s)")


if __name__ == "__main__":
  main()
