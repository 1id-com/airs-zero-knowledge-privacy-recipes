"""Phase 1 gate C1.1 FROZEN DEFINITIONS AND STRICT ENCODINGS -- labels, string_to_field, field-element wire form, origins, scope strings, challenges.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.1, fork F14): spec/ holds the label table, field/scalar mapping, string_to_field, canonical encodings, error-code catalog and Merkle
conventions. Every decoder is STRICT: one accepted spelling per value, because a verifier that accepts two spellings of one value can be made to
disagree with another verifier. Each expected result below is written in this gate (not read from the library); BOTH languages must match it.

Checks -- GATED vs REPORTED:
  1. labels: GATED -- pairwise distinct names and values, each text 1..31 ASCII octets, each value non-zero and below the field prime.
  2. frozen snapshot: GATED -- the current spec/ contains everything frozen in vectors/frozen_specification_snapshot_for_release_0_1_0.json (additions
     allowed); negative controls on temporary copies: a changed label, a removed label, a removed error code, a changed convention value and a changed
     immutable file are each reported, and an ADDED label, error code and convention key are not.
  3. spec versions and fingerprints: GATED -- every spec file carries specification_version; the SHA-256 of each is recorded in the evidence.
  4. string_to_field known answers: GATED -- for 4 purposes x 14 texts the value equals the SHA-256 formula computed HERE with hashlib, in both languages;
     unknown purposes and lone-surrogate texts are refused by both; the example scope string of draft Appendix A is included.
  5. field-element wire form: GATED -- the canonical forms are accepted (and re-encode to the same text); 20 non-canonical forms are refused by both.
  6. origins: GATED -- 15 origins canonicalise to the expected text and 27 invalid ones are refused, in both languages.
  7. scope strings: GATED -- expected scope strings and a period-text boundary table (64 octets accepted, 65 refused, multi-byte counted in octets), both languages.
  8. challenges: GATED -- zero refused, canonical accepted; 2000 fresh challenges from each language are non-zero, below 2^248 and pairwise distinct.
  9. split_scope: GATED -- exactly three parts or refused.
 10. negative controls of this gate: GATED -- the comparison raises when an expected value is wrong, when a case expected to be refused is accepted, and when
     a case expected to be accepted is refused.

Artifact: evidence/phase_c1_1_frozen_definitions.json
Approximate runtime: 6 s.
"""
import copy
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import freeze_specification_snapshot as freezing  # noqa: E402

SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def run_on_both_sides(command, operations):
  python_outcomes = parity.run_batch_on_the_python_library(command, {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library(command, {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree on {command}: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  return python_outcomes, javascript_outcomes


def require_every_case_to_match_its_expectation(command, cases, description_of_the_group):
  """cases: list of (operation, expected) where expected is the exact accepted value, or the marker REFUSED."""
  operations = [operation for operation, _ in cases]
  python_outcomes, javascript_outcomes = run_on_both_sides(command, operations)
  for position, ((operation, expected), python_outcome, javascript_outcome) in enumerate(zip(cases, python_outcomes, javascript_outcomes)):
    for side_name, outcome in (("python", python_outcome), ("javascript", javascript_outcome)):
      if expected is REFUSED:
        if outcome["ok"]:
          raise AssertionError(f"{description_of_the_group} case {position} {json.dumps(operation)[:200]}: {side_name} ACCEPTED it (value {outcome['value']!r}); it must be refused")
      else:
        if not outcome["ok"]:
          raise AssertionError(f"{description_of_the_group} case {position} {json.dumps(operation)[:200]}: {side_name} REFUSED it ({outcome['error_kind']}); expected {expected!r}")
        if outcome["value"] != expected:
          raise AssertionError(f"{description_of_the_group} case {position} {json.dumps(operation)[:200]}: {side_name} returned {outcome['value']!r}; expected {expected!r}")
  accepted = sum(1 for _, expected in cases if expected is not REFUSED)
  print(f"      {description_of_the_group}: {len(cases)} cases ({accepted} accepted with the exact expected value, {len(cases) - accepted} refused) x 2 languages")
  return accepted, len(cases) - accepted


class _Refused:
  def __repr__(self):
    return "REFUSED"


REFUSED = _Refused()


def independent_string_to_field(purpose, text):
  digest = hashlib.sha256(b"airs-zkpr-v1/string-to-field/" + purpose.encode("ascii") + b"\x00" + text.encode("utf-8")).digest()
  return str(int.from_bytes(digest[:31], "big"))


def wire_text_of(value):
  return "0x" + format(value, "064x")


def main():
  check_count = 10
  evidence = {}

  print_check_banner(1, check_count, "labels: distinct, 1..31 ASCII octets, non-zero, below the field prime")
  labels = json.loads((SPECIFICATION_DIRECTORY / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
  names = [entry["name"] for entry in labels]
  texts = [entry["label_text"] for entry in labels]
  values = [int.from_bytes(text.encode("ascii"), "big") for text in texts]
  if len(set(names)) != len(names) or len(set(texts)) != len(texts) or len(set(values)) != len(values):
    raise AssertionError("label names, texts or values are not pairwise distinct")
  for name, text, value in zip(names, texts, values):
    if not (1 <= len(text.encode("ascii")) <= 31 and 0 < value < P):
      raise AssertionError(f"label {name} is out of range: {len(text)} octets, value {value}")
  print(f"      {len(labels)} labels, the longest is {max(len(text) for text in texts)} octets")
  print("      PASS")

  print_check_banner(2, check_count, "the current spec/ contains everything frozen (additions allowed); negative controls on copies")
  frozen_snapshot = freezing.load_frozen_snapshot()
  problems = freezing.list_problems_comparing_frozen_snapshot_to_specification_directory(frozen_snapshot)
  print(f"      problems against the frozen snapshot: {len(problems)}")
  if problems:
    raise AssertionError("the specification no longer contains what was frozen (re-freeze only deliberately, see tools/freeze_specification_snapshot.py): " + "; ".join(problems))

  def run_on_modified_copy(modification_name, modify, expect_a_problem):
    with tempfile.TemporaryDirectory(prefix="airs_zkpr_c1_1_") as temporary_directory_name:
      copy_directory = Path(temporary_directory_name) / "spec"
      shutil.copytree(SPECIFICATION_DIRECTORY, copy_directory)
      modify(copy_directory)
      found = freezing.list_problems_comparing_frozen_snapshot_to_specification_directory(frozen_snapshot, copy_directory)
    if expect_a_problem and not found:
      raise AssertionError(f"negative control failed: '{modification_name}' was NOT reported")
    if not expect_a_problem and found:
      raise AssertionError(f"'{modification_name}' is a permitted addition but was reported: {found}")
    print(f"      {modification_name}: {'reported' if expect_a_problem else 'accepted (a permitted addition)'}  [{len(found)} problem(s)]")

  def edit_json(directory, file_name, edit):
    document = json.loads((directory / file_name).read_text(encoding="utf-8"))
    edit(document)
    (directory / file_name).write_text(json.dumps(document, indent=1), encoding="utf-8")

  run_on_modified_copy("a label text changed", lambda d: edit_json(d, "hash_domain_separation_labels.json", lambda doc: doc["labels"][0].update(label_text="airs-zkpr-v1/changed")), True)
  # The FIRST label is removed (a frozen one, like the label changed above and like the error code removed below). It used to be the last one, which was a frozen label until Phase 6 (Level B) ADDED labels
  # at the end of the file (additions are permitted, check 2): removing a label that was never frozen is correctly not reported, so the control then tested nothing. The obligation is unchanged: the removal
  # of a frozen label must be reported.
  run_on_modified_copy("a label removed", lambda d: edit_json(d, "hash_domain_separation_labels.json", lambda doc: doc["labels"].pop(0)), True)
  run_on_modified_copy("an error code removed", lambda d: edit_json(d, "error_codes.json", lambda doc: doc["codes"].pop(0)), True)
  run_on_modified_copy("a convention value changed", lambda d: edit_json(d, "protocol_conventions.json", lambda doc: doc["merkle_tree"].update(default_depth=21)), True)
  run_on_modified_copy("an immutable file changed", lambda d: (d / "bn254_scalar_field_and_baby_jubjub_constants.json").write_text(
    (d / "bn254_scalar_field_and_baby_jubjub_constants.json").read_text(encoding="utf-8") + "\n"), True)
  run_on_modified_copy("a label ADDED", lambda d: edit_json(d, "hash_domain_separation_labels.json", lambda doc: doc["labels"].append(
    {"name": "added_for_test", "label_text": "airs-zkpr-v1/added", "used_in": "test"})), False)
  run_on_modified_copy("an error code ADDED", lambda d: edit_json(d, "error_codes.json", lambda doc: doc["codes"].append({"code": "added_for_test", "when": "test"})), False)
  run_on_modified_copy("a convention key ADDED", lambda d: edit_json(d, "protocol_conventions.json", lambda doc: doc.update(added_for_test={"x": 1})), False)
  print("      PASS")

  print_check_banner(3, check_count, "every authored spec file carries specification_version; the copied upstream file is byte-identical; SHA-256 of each recorded")
  # The Poseidon constants file is a byte-for-byte copy of an upstream file and must stay unmodified, so it cannot carry our version key: its identity is
  # its name (which names circomlibjs 0.1.7), the provenance statement in poseidon_bn254_parameters.json, and the byte-for-byte comparison below.
  upstream_copy_name = "poseidon_bn254_round_constants_and_mds_matrices_from_circomlibjs_0_1_7.json"
  fingerprints = {}
  for path in sorted(SPECIFICATION_DIRECTORY.glob("*.json")):
    sha256_hexadecimal = hashlib.sha256(path.read_bytes()).hexdigest()
    if path.name == upstream_copy_name:
      fingerprints[path.name] = {"specification_version": "not applicable (byte-identical copy of an upstream file)", "sha256": sha256_hexadecimal}
    else:
      version = json.loads(path.read_text(encoding="utf-8")).get("specification_version")
      if not (isinstance(version, int) and not isinstance(version, bool) and version >= 1):
        raise AssertionError(f"{path.name} has no integer specification_version >= 1")
      fingerprints[path.name] = {"specification_version": version, "sha256": sha256_hexadecimal}
    print(f"      {path.name}: version {fingerprints[path.name]['specification_version']}, sha256 {sha256_hexadecimal[:16]}...")
  parameters = json.loads((SPECIFICATION_DIRECTORY / "poseidon_bn254_parameters.json").read_text(encoding="utf-8"))
  if parameters["round_constants_and_mds_matrices_file"] != upstream_copy_name or "copied unmodified from circomlibjs 0.1.7" not in parameters["round_constants_and_mds_matrices_file_origin"]:
    raise AssertionError("poseidon_bn254_parameters.json no longer states the provenance of the constants file")
  original_upstream_file = PROJECT_ROOT / "node_modules" / "circomlibjs" / "src" / "poseidon_constants.json"
  if (SPECIFICATION_DIRECTORY / upstream_copy_name).read_bytes() != original_upstream_file.read_bytes():
    raise AssertionError("the Poseidon constants file is NOT byte-identical to circomlibjs 0.1.7's src/poseidon_constants.json although it is documented as copied unmodified")
  print("      the constants file is byte-identical to node_modules/circomlibjs/src/poseidon_constants.json (circomlibjs 0.1.7)")
  evidence["spec_file_fingerprints"] = fingerprints
  print("      PASS")

  print_check_banner(4, check_count, "string_to_field known answers (formula computed here with hashlib)")
  example_scope_string = "airs-ticket-v1|https://shop-a.example|2026-12"
  texts_for_string_to_field = [
    "", "a", example_scope_string, "Ünïcödé", "日本語のテキスト", "emoji \U0001F600 and more", "x" * 1000, "with\x00nul", "line\nbreak", "\u2028 separator",
    "\ufeffbom", "airs-ticket-v1|https://shop-a.example|", "ends with space ", "TRAILING\r\n"]
  cases = []
  for purpose in ("scope", "issuer", "request", "period"):
    for text in texts_for_string_to_field:
      cases.append(({"op": "string_to_field", "purpose": purpose, "text": text}, independent_string_to_field(purpose, text)))
  for bad_purpose in ("nickname", "", "Scope", "scope ", "SCOPE", None, 5):
    cases.append(({"op": "string_to_field", "purpose": bad_purpose, "text": "x"}, REFUSED))
  for lone_surrogate_text in ("\ud800", "abc\udc00def", "\udbff\udbff"):
    cases.append(({"op": "string_to_field", "purpose": "scope", "text": lone_surrogate_text}, REFUSED))
  cases.append(({"op": "string_to_field", "purpose": "scope", "text": 7}, REFUSED))
  accepted, refused = require_every_case_to_match_its_expectation("encoding_batch", cases, "string_to_field")
  evidence["string_to_field_cases"] = {"accepted": accepted, "refused": refused}
  evidence["example_scope_field_element_for_draft_appendix_a"] = independent_string_to_field("scope", example_scope_string)
  print(f"      scope field element of the Appendix A example scope string: {evidence['example_scope_field_element_for_draft_appendix_a']}")
  print("      PASS")

  print_check_banner(5, check_count, "field-element wire form is strict")
  canonical_values = [0, 1, 2, 255, 256, P // 2, P - 2, P - 1, 2 ** 248, 2 ** 253 - 1]
  cases = [({"op": "decode_field_wire", "text": wire_text_of(value)}, str(value)) for value in canonical_values]
  cases += [({"op": "encode_field_wire", "value": str(value)}, wire_text_of(value)) for value in canonical_values]
  good_text = wire_text_of(0xABCDEF)
  non_canonical_texts = [
    good_text.upper().replace("0X", "0x"), "0X" + good_text[2:], good_text[:-1], good_text + "0", good_text[2:], "0x" + "0" * 63, good_text + "\n", "\n" + good_text,
    " " + good_text, good_text + " ", wire_text_of(P), wire_text_of(P + 1), "0x" + "f" * 64, "0x" + "g" * 64, "", "0x", "-" + good_text, "+" + good_text,
    good_text.replace("0", "\u0660", 1), 5, None]
  cases += [({"op": "decode_field_wire", "text": text}, REFUSED) for text in non_canonical_texts]
  cases += [({"op": "encode_field_wire", "value": str(value)}, REFUSED) for value in (-1, P, P + 1, 2 ** 256)]
  accepted, refused = require_every_case_to_match_its_expectation("encoding_batch", cases, "field wire form")
  evidence["wire_form_cases"] = {"accepted": accepted, "refused": refused}
  print("      PASS")

  print_check_banner(6, check_count, "origins: canonical forms and refusals")
  origin_cases = [
    ("https://example.com", "https://example.com"), ("HTTPS://Example.COM", "https://example.com"), ("https://example.com:443", "https://example.com"),
    ("http://example.com:80", "http://example.com"), ("http://example.com:8080", "http://example.com:8080"), ("https://example.com:80", "https://example.com:80"),
    ("http://example.com:443", "http://example.com:443"), ("HTTPS://EXAMPLE.com:8443", "https://example.com:8443"), ("https://sub.example.co.uk", "https://sub.example.co.uk"),
    ("https://xn--bcher-kva.example", "https://xn--bcher-kva.example"), ("https://localhost", "https://localhost"), ("https://127.0.0.1:3000", "https://127.0.0.1:3000"),
    ("https://a-b.c-d.example", "https://a-b.c-d.example"), ("https://example.com:65535", "https://example.com:65535"), ("https://shop-a.example", "https://shop-a.example")]
  refused_origins = [
    "ftp://example.com", "https://example.com/", "https://example.com/path", "https://user@example.com", "https://user:pw@example.com", "https://example.com?x=1",
    "https://example.com#frag", "https://example.com:0", "https://example.com:08", "https://example.com:65536", "https://example.com:99999", "https://example.com.",
    "https://-a.example", "https://a-.example", "https://exa mple.com", "https://b\u00fccher.example", "https://ex\u0430mple.com", "https://example.com\n", " https://example.com",
    "https://", "example.com", "//example.com", "https://example..com", "https://" + "a" * 64 + ".example", "https://" + ".".join(["abcdefghij"] * 25) + ".com",
    "https://[::1]", "https://example.com:", "", "https://example.com:443:443", "javascript://example.com", "https:/example.com", "https://ex\ud800ample.com", 5, None]
  cases = [({"op": "canonicalize_origin", "text": text}, expected) for text, expected in origin_cases]
  cases += [({"op": "canonicalize_origin", "text": text}, REFUSED) for text in refused_origins]
  accepted, refused = require_every_case_to_match_its_expectation("encoding_batch", cases, "origins")
  evidence["origin_cases"] = {"accepted": accepted, "refused": refused}
  print("      PASS")

  print_check_banner(7, check_count, "scope strings and the period-text boundary")
  two_byte_character = "\u00e9"
  period_cases = [
    (("https://shop-a.example", "2026-12"), example_scope_string), (("https://Shop-A.example:443", "2026-12"), example_scope_string),
    (("https://shop-a.example", ""), "airs-ticket-v1|https://shop-a.example|"), (("https://shop-a.example", "x" * 64), "airs-ticket-v1|https://shop-a.example|" + "x" * 64),
    (("https://shop-a.example", "x" * 65), REFUSED), (("https://shop-a.example", two_byte_character * 32), "airs-ticket-v1|https://shop-a.example|" + two_byte_character * 32),
    (("https://shop-a.example", two_byte_character * 33), REFUSED), (("https://shop-a.example", "a|b"), REFUSED), (("https://shop-a.example", "a\nb"), REFUSED),
    (("https://shop-a.example", "a\tb"), REFUSED), (("https://shop-a.example", "a\x7fb"), REFUSED), (("https://shop-a.example", "a\x00b"), REFUSED),
    (("https://shop-a.example", "\ud800"), REFUSED), (("https://shop-a.example/", "2026-12"), REFUSED), (("ftp://shop-a.example", "2026-12"), REFUSED),
    (("https://shop-a.example", 2026), REFUSED), (("https://shop-a.example", None), REFUSED)]
  cases = [({"op": "scope_string", "origin": origin, "period": period}, expected) for (origin, period), expected in period_cases]
  cases += [({"op": "scope_field", "origin": "https://shop-a.example", "period": "2026-12"}, independent_string_to_field("scope", example_scope_string))]
  accepted, refused = require_every_case_to_match_its_expectation("encoding_batch", cases, "scope strings")
  evidence["scope_string_cases"] = {"accepted": accepted, "refused": refused}
  print("      PASS")

  print_check_banner(8, check_count, "challenges: zero refused; fresh challenges are non-zero, below 2^248 and distinct")
  cases = [({"op": "decode_challenge", "text": wire_text_of(0)}, REFUSED), ({"op": "decode_challenge", "text": wire_text_of(1)}, "1"),
           ({"op": "decode_challenge", "text": wire_text_of(2 ** 248 - 1)}, str(2 ** 248 - 1)), ({"op": "decode_challenge", "text": wire_text_of(P - 1)}, str(P - 1)),
           ({"op": "decode_challenge", "text": wire_text_of(P)}, REFUSED), ({"op": "decode_challenge", "text": wire_text_of(5).upper()}, REFUSED)]
  require_every_case_to_match_its_expectation("encoding_batch", cases, "challenge decoding")
  all_fresh = []
  for side_name, side_runner in (("python", parity.run_batch_on_the_python_library), ("javascript", parity.run_batch_on_the_javascript_library)):
    fresh = [int(text) for text in side_runner("fresh_challenges", {"count": 2000})]
    if len(fresh) != 2000 or any(value == 0 or value >= 2 ** 248 for value in fresh):
      raise AssertionError(f"{side_name} produced a zero or an out-of-range challenge")
    if len(set(fresh)) != 2000:
      raise AssertionError(f"{side_name} produced a repeated challenge among 2000")
    all_fresh.extend(fresh)
  if len(set(all_fresh)) != 4000:
    raise AssertionError("a challenge repeated across the two languages")
  print("      2000 fresh challenges per language: non-zero, < 2^248, 4000 distinct")
  print("      PASS")

  print_check_banner(9, check_count, "split_scope: exactly three parts")
  cases = [({"op": "split_scope", "text": "a|b|c"}, ["a", "b", "c"]), ({"op": "split_scope", "text": example_scope_string}, ["airs-ticket-v1", "https://shop-a.example", "2026-12"]),
           ({"op": "split_scope", "text": "a||"}, ["a", "", ""]), ({"op": "split_scope", "text": "a|b"}, REFUSED), ({"op": "split_scope", "text": "a|b|c|d"}, REFUSED),
           ({"op": "split_scope", "text": ""}, REFUSED)]
  require_every_case_to_match_its_expectation("encoding_batch", cases, "split_scope")
  print("      PASS")

  print_check_banner(10, check_count, "negative controls: the comparison itself raises on a wrong expectation")
  controls = {
    "an expected value that is wrong": [({"op": "string_to_field", "purpose": "scope", "text": "a"}, str(int(independent_string_to_field("scope", "a")) + 1))],
    "a case expected to be refused that is accepted": [({"op": "canonicalize_origin", "text": "https://example.com"}, REFUSED)],
    "a case expected to be accepted that is refused": [({"op": "canonicalize_origin", "text": "https://example.com/"}, "https://example.com")]}
  for control_name, control_cases in controls.items():
    try:
      require_every_case_to_match_its_expectation("encoding_batch", control_cases, f"control ({control_name})")
    except AssertionError as expected_failure:
      print(f"      {control_name}: raised as it must ({str(expected_failure)[:90]}...)")
    else:
      raise AssertionError(f"negative control failed: the comparison did not raise for {control_name}")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c1_1_frozen_definitions", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 FROZEN DEFINITIONS (C1.1) CHECKS PASS ===")


if __name__ == "__main__":
  main()
