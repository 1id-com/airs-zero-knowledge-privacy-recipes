"""Phase 1 gate C1.4 SIGNED ROOT RECORDS -- Ed25519-signed list roots (contract RC-03), created and verified by both languages.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.4): a publisher signs, for each version of a list, its name, version, entry count, issue time, tree depth, root and its own public key. The
signed octets are fixed-order `name=value` lines (spec/protocol_conventions.json "signed_root_record"; JSON canonicalization was NOT used because one
spelling per value is simpler to get identical in two languages: see DECISIONS). A verifier trusts a root only through the trust step, which returns an
unforgeable TrustedSignedListRoot.

Checks -- GATED vs REPORTED:
  1. Ed25519 known answers: GATED -- RFC 8032 section 7.1 test 1 and test 2: seed -> public key, in both languages.
  2. cross-language creation and verification: GATED -- 60 records from 20 seeded publisher keys: Python and JavaScript produce byte-identical records (Ed25519 is
     deterministic), each verifies in BOTH languages, the signed octets equal the text built HERE from the specification, and the signature verifies with the
     `cryptography` library called directly on that text.
  3. altering any signed field: GATED -- changing the list name, version, entry count, issue time, tree depth, root or publisher key of 20 records is refused by both.
  4. at least 200 seeded mutations: GATED -- 19 kinds (17 that must be refused, 2 accepted spellings); 0 disagreements between the languages; every mutation that changes a signed value or its spelling is
     refused; only the unchanged record and the integral-float spelling of an integer (JSON 3.0 for 3; the value signed is the same) are accepted.
  5. creation and key-trust refusals: GATED -- non-canonical records cannot be created or verified; an empty trusted-key set, an untrusted key and an upper-case
     spelling of a trusted key are refused by both.
  6. the trust step: GATED -- trust_one returns the same values in both; trust_many is fail-closed (one bad record among five refuses all); an empty list gives 0.
  7. unforgeable trusted roots: GATED -- a TrustedSignedListRoot cannot be constructed without the trust step, nor changed, in both languages.
  8. negative control: GATED -- the refusal helper of this gate raises when handed a valid record, and the comparison reports a flipped verdict.

Artifact: evidence/phase_c1_4_signed_root_records.json
Approximate runtime: 10 s.
"""
import copy
import json
import random
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402

RANDOM_SEED = 20261217
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
FORMAT_TEXT = "airs-zkpr-signed-root-v1"
FIELDS_IN_SIGNED_ORDER = ["list_name", "list_version", "entry_count", "issued_at", "tree_depth", "root", "publisher_public_key"]


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def run_both(operations):
  python_outcomes = parity.run_batch_on_the_python_library("signed_root_batch", {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("signed_root_batch", {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  return python_outcomes, javascript_outcomes


def expected_signed_text(record):
  """The signed octets as the specification describes them, built here independently of the library."""
  lines = [FORMAT_TEXT] + [f"{name}={record[name]}" for name in FIELDS_IN_SIGNED_ORDER]
  return ("\n".join(lines) + "\n").encode("utf-8")


def require_refused_by_both(description, operations):
  python_outcomes, javascript_outcomes = run_both(operations)
  for operation, python_outcome in zip(operations, python_outcomes):
    if python_outcome["ok"]:
      raise AssertionError(f"{description}: an operation that must be refused was ACCEPTED by both languages: {json.dumps(operation)[:300]}")


def main():
  random_generator = random.Random(RANDOM_SEED)
  check_count = 8
  evidence = {"random_seed": RANDOM_SEED}

  print_check_banner(1, check_count, "Ed25519 known answers (RFC 8032 section 7.1, tests 1 and 2)")
  rfc_8032_vectors = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")]
  python_outcomes, javascript_outcomes = run_both([{"op": "derive_public_key", "seed_hex": seed} for seed, _ in rfc_8032_vectors])
  for (seed, public_key), python_outcome, javascript_outcome in zip(rfc_8032_vectors, python_outcomes, javascript_outcomes):
    if not (python_outcome["ok"] and javascript_outcome["ok"] and python_outcome["value"] == public_key and javascript_outcome["value"] == public_key):
      raise AssertionError(f"seed {seed[:8]}...: expected public key {public_key}; python {python_outcome}, javascript {javascript_outcome}")
  print(f"      {len(rfc_8032_vectors)} vectors: both languages derive the RFC 8032 public keys")
  print("      PASS")

  print_check_banner(2, check_count, "60 records: byte-identical across languages, verify in both, signed text and signature checked independently")
  publisher_seeds = [bytes(random_generator.getrandbits(8) for _ in range(32)).hex() for _ in range(20)]
  public_keys = [outcome["value"] for outcome in run_both([{"op": "derive_public_key", "seed_hex": seed} for seed in publisher_seeds])[0]]
  record_inputs = []
  for record_number in range(60):
    publisher_index = record_number % 20
    tree_depth = random_generator.choice([1, 5, 10, 20, 32])
    record_inputs.append({
      "op": "create", "seed_hex": publisher_seeds[publisher_index], "list_name": random_generator.choice(["agents:sovereign", "marks.good@v1", "a", "x" * 200, "list/with/slashes", "0leading-digit"]),
      "list_version": random_generator.randrange(0, 2 ** 31), "entry_count": random_generator.randrange(0, min(1 << tree_depth, 5000) + 1),
      "issued_at": random_generator.randrange(1_600_000_000, 2_000_000_000), "tree_depth": tree_depth, "root": str(random_generator.randrange(P))})
  python_outcomes, javascript_outcomes = run_both(record_inputs)
  records = []
  for operation, python_outcome in zip(record_inputs, python_outcomes):
    if not python_outcome["ok"]:
      raise AssertionError(f"a valid record could not be created: {operation}: {python_outcome}")
    records.append(python_outcome["value"])
  verify_operations = [{"op": "verify", "record": record, "trusted_keys": public_keys} for record in records]
  verify_python, verify_javascript = run_both(verify_operations)
  if not all(outcome["ok"] for outcome in verify_python) or not all(outcome["ok"] for outcome in verify_javascript):
    raise AssertionError("a genuine record was refused by one of the languages")
  signed_text_python, signed_text_javascript = run_both([{"op": "signed_text", "record": record} for record in records])
  for record, python_outcome, javascript_outcome in zip(records, signed_text_python, signed_text_javascript):
    expected = expected_signed_text(record)
    if python_outcome["value"] != expected.hex() or javascript_outcome["value"] != expected.hex():
      raise AssertionError(f"signed octets differ from the text built from the specification for {record['list_name']}")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(record["publisher_public_key"])).verify(bytes.fromhex(record["signature"]), expected)
  print(f"      {len(records)} records created identically by both languages (compared as whole records), verified by both, signed text and signature checked directly with `cryptography`")
  evidence["records"] = {"count": len(records), "publishers": len(set(public_keys)), "tree_depths_used": sorted({operation['tree_depth'] for operation in record_inputs})}
  print("      PASS")

  print_check_banner(3, check_count, "altering any signed field is refused")
  altered_operations = []
  for record in records[:20]:
    for field_name in FIELDS_IN_SIGNED_ORDER:
      altered = copy.deepcopy(record)
      if field_name == "list_name":
        altered[field_name] = record[field_name] + "x" if len(record[field_name]) < 200 else record[field_name][:-1]
      elif field_name in ("list_version", "issued_at"):
        altered[field_name] = record[field_name] + 1
      elif field_name == "entry_count":
        altered[field_name] = record[field_name] + 1 if record[field_name] < (1 << record["tree_depth"]) else record[field_name] - 1
      elif field_name == "tree_depth":
        altered[field_name] = record["tree_depth"] + 1 if record["tree_depth"] < 32 else record["tree_depth"] - 1
      elif field_name == "root":
        altered[field_name] = "0x" + format((int(record["root"], 16) + 1) % P, "064x")
      else:
        altered[field_name] = public_keys[(public_keys.index(record["publisher_public_key"]) + 1) % len(public_keys)]
      altered_operations.append({"op": "verify", "record": altered, "trusted_keys": public_keys})
  require_refused_by_both("altered field", altered_operations)
  print(f"      {len(altered_operations)} single-field alterations of 20 records, all {len(FIELDS_IN_SIGNED_ORDER)} signed fields: refused by both")
  evidence["field_alterations_refused"] = len(altered_operations)
  print("      PASS")

  print_check_banner(4, check_count, "200+ seeded mutations of 19 kinds (17 refused, 2 accepted): 0 disagreements; only unchanged and integral-float spellings accepted")

  def mutate(record, kind):
    mutated = copy.deepcopy(record)
    trusted = list(public_keys)
    if kind == "unchanged":
      return mutated, trusted, True
    if kind == "integer_as_float_with_same_value":
      field_name = random_generator.choice(["list_version", "entry_count", "issued_at", "tree_depth"])
      mutated[field_name] = float(mutated[field_name])
      return mutated, trusted, True
    if kind == "change_list_name":
      mutated["list_name"] = mutated["list_name"][:-1] + ("a" if mutated["list_name"][-1] != "a" else "b")
    elif kind == "change_list_version":
      mutated["list_version"] += 1
    elif kind == "change_entry_count":
      mutated["entry_count"] = mutated["entry_count"] + 1 if mutated["entry_count"] < (1 << mutated["tree_depth"]) else mutated["entry_count"] - 1
    elif kind == "change_issued_at":
      mutated["issued_at"] += random_generator.randrange(1, 10 ** 6)
    elif kind == "change_tree_depth":
      mutated["tree_depth"] = mutated["tree_depth"] + 1 if mutated["tree_depth"] < 32 else mutated["tree_depth"] - 1
    elif kind == "change_root":
      mutated["root"] = "0x" + format((int(mutated["root"], 16) + random_generator.randrange(1, 1000)) % P, "064x")
    elif kind == "swap_in_another_trusted_publisher_key":
      mutated["publisher_public_key"] = random_generator.choice([key for key in public_keys if key != mutated["publisher_public_key"]])
    elif kind == "flip_one_signature_digit":
      position = random_generator.randrange(len(mutated["signature"]))
      mutated["signature"] = mutated["signature"][:position] + ("0" if mutated["signature"][position] != "0" else "1") + mutated["signature"][position + 1:]
    elif kind == "signature_uppercase":
      mutated["signature"] = mutated["signature"].upper()
    elif kind == "signature_truncated":
      mutated["signature"] = mutated["signature"][:-2]
    elif kind == "extra_field":
      mutated["unexpected"] = 1
    elif kind == "remove_field":
      del mutated[random_generator.choice([name for name in mutated if name != "format"] + ["format"])]
    elif kind == "format_changed":
      mutated["format"] = "airs-zkpr-signed-root-v2"
    elif kind == "integer_as_text":
      field_name = random_generator.choice(["list_version", "entry_count", "issued_at", "tree_depth"])
      mutated[field_name] = str(mutated[field_name])
    elif kind == "root_uppercase":
      mutated["root"] = "0x" + mutated["root"][2:].upper()
      if mutated["root"] == record["root"]:
        mutated["root"] = "0X" + record["root"][2:]
    elif kind == "root_without_prefix":
      mutated["root"] = mutated["root"][2:]
    elif kind == "key_not_trusted":
      trusted = [key for key in public_keys if key != mutated["publisher_public_key"]]
    else:
      raise AssertionError(f"unknown mutation kind {kind}")
    return mutated, trusted, False

  mutation_kinds = [
    "unchanged", "integer_as_float_with_same_value", "change_list_name", "change_list_version", "change_entry_count", "change_issued_at", "change_tree_depth", "change_root",
    "swap_in_another_trusted_publisher_key", "flip_one_signature_digit", "signature_uppercase", "signature_truncated", "extra_field", "remove_field", "format_changed",
    "integer_as_text", "root_uppercase", "root_without_prefix", "key_not_trusted"]
  # 19 kinds are listed: 17 that must be refused plus the 2 accepted spellings (unchanged, integral float). Each kind is used 12 times, so 228 mutations in all.
  mutation_operations, expected_acceptance, kinds_used = [], [], []
  for mutation_number in range(max(200, 12 * len(mutation_kinds))):
    kind = mutation_kinds[mutation_number % len(mutation_kinds)]
    record = random_generator.choice(records)
    mutated, trusted, accepted = mutate(record, kind)
    mutation_operations.append({"op": "verify", "record": mutated, "trusted_keys": trusted})
    expected_acceptance.append(accepted)
    kinds_used.append(kind)
  python_outcomes, javascript_outcomes = run_both(mutation_operations)
  wrong = [(kind, python_outcome["ok"], expected) for kind, python_outcome, expected in zip(kinds_used, python_outcomes, expected_acceptance) if python_outcome["ok"] != expected]
  if wrong:
    raise AssertionError(f"{len(wrong)} mutations had an unexpected verdict (kind, accepted, expected): {wrong[:5]}")
  accepted_count = sum(1 for outcome in python_outcomes if outcome["ok"])
  print(f"      {len(mutation_operations)} mutations of {len(mutation_kinds)} kinds; disagreements between the languages: 0; accepted: {accepted_count} (the unchanged and integral-float cases); refused: {len(mutation_operations) - accepted_count}")
  evidence["mutations"] = {"count": len(mutation_operations), "kinds": len(mutation_kinds), "accepted_as_equivalent": accepted_count, "disagreements": 0}
  print("      PASS")

  print_check_banner(5, check_count, "creation and key-trust refusals")
  good_seed = publisher_seeds[0]
  base = {"op": "create", "seed_hex": good_seed, "list_name": "agents:sovereign", "list_version": 1, "entry_count": 10, "issued_at": 1_781_000_000, "tree_depth": 20, "root": "5"}
  creation_refusals = [dict(base, list_name=name) for name in ("", " leading", "has space", "new\nline", ".dot-first", "-dash-first", "x" * 201, "caf\u00e9", "semi;colon", "tab\tname")]
  creation_refusals += [dict(base, list_version=-1), dict(base, list_version=2 ** 53), dict(base, entry_count=(1 << 20) + 1), dict(base, issued_at=-5), dict(base, tree_depth=0),
                        dict(base, tree_depth=33), dict(base, list_version="1"), dict(base, list_version=True), dict(base, list_version=None), dict(base, list_version=1.5),
                        dict(base, root=str(P)), dict(base, root="-1"), dict(base, seed_hex="00" * 31), dict(base, seed_hex="AB" * 32), dict(base, seed_hex="zz" * 32)]
  require_refused_by_both("creation refusals", creation_refusals)
  print(f"      {len(creation_refusals)} records that must not be created: refused by both")
  genuine = records[0]
  trust_refusals = [
    {"op": "verify", "record": genuine, "trusted_keys": []}, {"op": "verify", "record": genuine, "trusted_keys": [public_keys[5]]},
    {"op": "verify", "record": genuine, "trusted_keys": [genuine["publisher_public_key"].upper()]}, {"op": "verify", "record": genuine, "trusted_keys": [genuine["publisher_public_key"][:-2]]},
    {"op": "verify", "record": None, "trusted_keys": public_keys}, {"op": "verify", "record": [], "trusted_keys": public_keys}, {"op": "verify", "record": "text", "trusted_keys": public_keys},
    {"op": "verify", "record": {}, "trusted_keys": public_keys}]
  require_refused_by_both("trust refusals", trust_refusals)
  print(f"      {len(trust_refusals)} verifications that must be refused (no/untrusted/upper-case keys, non-object records): refused by both")
  evidence["creation_and_trust_refusals"] = len(creation_refusals) + len(trust_refusals)
  print("      PASS")

  print_check_banner(6, check_count, "the trust step")
  trust_one_python, trust_one_javascript = run_both([{"op": "trust_one", "record": record, "trusted_keys": public_keys} for record in records[:10]])
  for record, outcome in zip(records[:10], trust_one_python):
    value = outcome["value"]
    if not (value["list_name"] == record["list_name"] and value["list_version"] == record["list_version"] and value["entry_count"] == record["entry_count"]
            and value["issued_at"] == record["issued_at"] and value["tree_depth"] == record["tree_depth"] and value["root"] == str(int(record["root"], 16))
            and value["publisher_public_key_hexadecimal"] == record["publisher_public_key"]):
      raise AssertionError(f"the trusted root does not carry the record's values: {value} vs {record}")
  tampered_fourth = copy.deepcopy(records[3])
  tampered_fourth["entry_count"] = tampered_fourth["entry_count"] + 1 if tampered_fourth["entry_count"] < (1 << tampered_fourth["tree_depth"]) else tampered_fourth["entry_count"] - 1
  many_operations = [{"op": "trust_many", "records": records[:5], "trusted_keys": public_keys},
                     {"op": "trust_many", "records": records[:3] + [tampered_fourth] + records[4:5], "trusted_keys": public_keys},
                     {"op": "trust_many", "records": [], "trusted_keys": public_keys}]
  many_python, many_javascript = run_both(many_operations)
  if not (many_python[0]["ok"] and many_python[0]["value"] == 5 and not many_python[1]["ok"] and many_python[2]["ok"] and many_python[2]["value"] == 0):
    raise AssertionError(f"trust_many is not fail-closed or counts wrongly: {many_python}")
  print("      10 trusted roots carry the record's values in both languages; trust_many: 5 genuine -> 5; 4 genuine + 1 tampered -> refused as a whole; none -> 0")
  print("      PASS")

  print_check_banner(7, check_count, "trusted roots cannot be forged or changed")
  forge_python, forge_javascript = run_both([{"op": "forge_trusted_root_without_the_trust_step"}, {"op": "change_a_field_of_a_trusted_root", "record": records[0], "trusted_keys": public_keys}])
  for side_name, outcomes in (("python", forge_python), ("javascript", forge_javascript)):
    if not (outcomes[0]["ok"] and outcomes[0]["value"] == "every forgery attempt was refused"):
      raise AssertionError(f"{side_name}: a trusted root could be constructed without the trust step: {outcomes[0]}")
    if not (outcomes[1]["ok"] and outcomes[1]["value"]["outcomes"] == ["refused", "refused", "refused"] and outcomes[1]["value"]["root_after_the_attempts"] == str(int(records[0]["root"], 16))):
      raise AssertionError(f"{side_name}: a trusted root could be changed: {outcomes[1]}")
  print("      both languages: construction without the trust step refused for 3-4 wrong tokens; assignment, deletion and adding a field all refused; the root is unchanged")
  print("      PASS")

  print_check_banner(8, check_count, "negative controls")
  try:
    require_refused_by_both("control", [{"op": "verify", "record": genuine, "trusted_keys": public_keys}])
  except AssertionError:
    print("      the refusal helper raises when handed a genuine record")
  else:
    raise AssertionError("negative control failed: the refusal helper accepted a genuine record")
  flipped = copy.deepcopy(python_outcomes)
  flipped[3]["ok"] = not flipped[3]["ok"]
  if parity.compare_outcome_lists(python_outcomes, flipped)["disagreement_count"] != 1:
    raise AssertionError("negative control failed: a flipped verdict was not reported as exactly one disagreement")
  print("      a flipped verdict is reported as exactly 1 disagreement")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c1_4_signed_root_records", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 SIGNED ROOT RECORDS (C1.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
