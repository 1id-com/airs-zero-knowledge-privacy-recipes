"""Phase 2 gate C2.10 PARAMETER PROVENANCE (DECISIONS F9, RC-10) -- what is, and what is not, established about the files that the proofs depend on.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`); the prepared powers of tau files present in build/ptau/ (they are
downloaded and prepared on demand by tools/dev_toolchain.py; this gate itself never uses the network).

THE SETUP IS DEVELOPMENT ONLY. Phase 1 is the public Perpetual Powers of Tau (PSE, contribution 80 plus a beacon); phase 2 is ONE local contribution with throwaway entropy: NOT a ceremony.
This gate checks the facts around that, and it does NOT turn the setup into a trustworthy one (DECISIONS F9: a real phase-2 ceremony and an independent review are Phase 9).

The original wording of this gate in PHASE_GATES.md said "its BLAKE2b is compared with the published hash". FINDING (README of the PSE repository read on 2026-12-15): PSE publishes NO hash for
the prepared per-power files (its table lists degree, link, number of points and size only). That part of the obligation cannot be met for these files. What replaces it, and what it does not cover:
  - covered: the BLAKE2b-512 that this project recorded when it first downloaded the file is re-computed from the file on disk and must equal every record (check 2);
  - covered, weaker: the contribution chain recorded INSIDE the file is verified by `snarkjs powersoftau verify`, and its last contribution and its beacon equal the public ceremony record that is
    copied below by hand (check 3). A forger who could build a whole new chain could copy those published values: they show that the file CLAIMS to descend from contribution 80, not that it does;
  - NOT covered: an independent per-file hash. The first download is trusted on first use. (Phase 9 options: use files whose hash a third party publishes, for example the Hermez files whose BLAKE2b
    hashes are listed in the snarkjs README, or run a real ceremony on top of a file that was obtained twice from independent places.)

Checks -- GATED vs REPORTED:
  1. GATED -- `tools/verify_circuit_parameters.py` passes for EVERY parameter set (the two directories below, written here by hand): installed files equal their records, the circuit recompiled from
     the source tree has the recorded constraint file, the verification key is the one derived from the proving key, the downloaded powers of tau file has the recorded BLAKE2b-512, `snarkjs zkey
     verify` says ZKey Ok!, and the proving key has exactly ONE phase-2 contribution (the recorded development one). Exactly 16 OK lines, no FAIL, no SKIP.
  2. GATED -- one set of facts everywhere: both records name the same powers of tau file (power 13, URL, BLAKE2b-512, SHA-256 of the raw and of the prepared file) and these equal the files in build/ptau,
     the lock file DEPENDENCIES.lock.json, and what each PROVENANCE.md prints; each PROVENANCE.md and record says DEVELOPMENT ONLY, NOT A CEREMONY.
  3. GATED -- `snarkjs powersoftau verify` of the prepared powers of tau file that the keys were made from reports OK, the last contribution of the file is a beacon, exactly one contribution has the
     published response hash of ceremony contribution 80 and the beacon directly follows it, and that contribution (all three of its hashes) and the beacon (randao_reveal, 31 iterations, the challenge it
     was applied to) equal the public ceremony record (see above for what that does and does not show). The NUMBER of contributions in the file is REPORTED, not gated: the PSE README says the response
     file of ceremony contribution 80 was converted to snarkjs format and a beacon applied, so the file does not record the ceremony's 80 contributions, and no public record states what it does record
     (this gate first assumed 81; the real output showed otherwise, so the assumption was dropped rather than copied from the output). This takes about 30-60 minutes on a shared machine, so the verification
     is done ONCE per (file, snarkjs version) and its complete output is kept as a receipt in evidence/ (the verification is a function of exactly those inputs); every later run parses the kept
     output again and compares it with the public record afresh. Set AZPR_REVERIFY_POWERS_OF_TAU=1 to run the verification again. The run that made the receipt is named in the evidence.
  4. GATED -- the verification and the comparison have teeth: with a small powers of tau file made here (power 4, two contributions and a beacon): the output parses into exactly those three
     contributions (names, beacon hash and iterations); a copy with one damaged byte is not reported OK; the comparison with the public record reports every one of the differences when
     the small file is compared with the public record.
  5. REPORTED -- the items above that are not established (no per-file hash; first download trusted on first use; the anchors can be copied by a forger; phase 2 is development only) are
     printed with the evidence, so that no reader takes this gate for more than it is.
  6. GATED -- each parameters/<set>/PROVENANCE.md equals what tools/build_circuit_parameters.py renders from its record and the receipt of check 3 (a page cannot go stale: regenerate it with
     tools/regenerate_provenance_pages.py), and says (hand-written phrases): development only, PSE publishes no hash for the file, the first download is trusted on first use, the result of the
     chain verification, and that the comparison with the public record is provenance and not authentication.

Artifact: evidence/phase_c2_10_parameter_provenance.json (and the receipts file evidence/phase_c2_10_ptau_chain_verification_receipts.json)
Approximate runtime: 6-10 minutes when a receipt exists (the parameter tool recompiles both circuits and verifies both proving keys); 40-70 minutes for the first run.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_10"
RECEIPTS_EVIDENCE_STEM = "phase_c2_10_ptau_chain_verification_receipts"
ENVIRONMENT_VARIABLE_THAT_FORCES_A_NEW_CHAIN_VERIFICATION = "AZPR_REVERIFY_POWERS_OF_TAU"
SNARKJS_PACKAGE_DIRECTORY = PROJECT_ROOT / "node_modules" / "snarkjs"

PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS = ["r1-scoped-nickname-presentation", "r2-list-membership-property-proof"]
EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET = 8  # 3 installed file hashes, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, ZKey Ok!, exactly one contribution
POWER_OF_THE_POWERS_OF_TAU_FILE_THE_KEYS_WERE_MADE_FROM = 13
EXPECTED_SOURCE_URL_OF_THAT_FILE = "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_13.ptau"
# There is deliberately NO expected number of contributions: this gate first assumed 81 (80 and the beacon), the real file records fewer (the PSE README says the response file of ceremony
# contribution 80 was converted to snarkjs format and a beacon applied), and no public record states the number. It is REPORTED by check 3.

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# THE PUBLIC CEREMONY RECORD, COPIED BY HAND ON 2026-12-15 (never fetched by this gate). Words are the 32-bit groups that snarkjs prints, in the order it prints them.
# Contribution 80 (Carter Feldman): https://github.com/privacy-scaling-explorations/perpetualpowersoftau/blob/master/0080_carter_response/README.md
PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_CONTRIBUTION_80_WAS_MADE_FROM = (
  "d9ec6fad 4a7a7e33 58a0c4be d7171622 c9c60a91 a12a3814 4af908f4 2c147aec 7b459a95 f901a65b 00fe485c 66d28564 07721e79 6908eb48 8f1d1ddd d0afa2e8")
PUBLISHED_HASH_OF_THE_RESPONSE_OF_CONTRIBUTION_80 = (
  "28af03a3 e4000bff 5f7e6b73 1b4bf942 50421f07 8da87056 89f38072 02d06386 07279308 5a2a6d07 484c6af5 e64c1326 681d66ef 59fcfef0 183cfbd9 8d04edb1")
PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_FOLLOWS_CONTRIBUTION_80 = (
  "4bf672f3 ba1de1bb 6105e1ab 88359612 cdf09cb2 d154f371 937f85ec 0cf25e0a 10ec88ef a3019065 850a2e96 048bf9ef 5f68aa75 fcfe26fa a120c465 d3954174")
# The beacon (README of the repository, section "Beacon"): the randao_reveal value of slot 7,325,000 of the Ethereum beacon chain, 31 iterations.
PUBLISHED_BEACON_RANDAO_REVEAL_HEXADECIMAL = (
  "af941599f6d640b5b4b6116d3ded861b3362a964c390edc270aef45ba17b67148fb3d7ab901a68b1528c9bb3e16721cc000dda5d8466f4aa4a1c8ca9eb57d05e6c2d2e780d6a793df90a1ebd076bb3dd9b7d4075e3e68b36b86c1fb7c4feeded")
PUBLISHED_BEACON_ITERATIONS_EXPONENT = 31
# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

SEPARATOR_LINE_PATTERN = re.compile(r"-{20,}")  # snarkjs prints `[INFO]  snarkJS: -----...` (the prefix is on the same line)
TERMINAL_COLOUR_CODE_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
FOUR_WORD_LINE = r"[0-9a-f]{8}(?: [0-9a-f]{8}){3}"
SIXTEEN_WORD_HASH = rf"({FOUR_WORD_LINE}(?:\s+{FOUR_WORD_LINE}){{3}})"


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


class ContributionOfAPowersOfTauFile(NamedTuple):
  contribution_number: int
  name_of_the_contributor_as_recorded_in_the_file: str
  hash_of_the_challenge_that_the_contribution_was_made_from: str
  hash_of_the_response_of_the_contribution: str
  hash_of_the_challenge_that_follows_the_contribution: str
  beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon: Optional[str]
  beacon_iterations_exponent_or_none_when_it_is_not_a_beacon: Optional[int]


def collapse_whitespace_between_hash_words(text: str) -> str:
  return " ".join(text.split())


def parse_the_contributions_of_a_powers_of_tau_verification_output(verification_output_text: str) -> List[ContributionOfAPowersOfTauFile]:
  """Reads the blocks that `snarkjs powersoftau verify` prints after its checks, one per contribution, highest number first (see printContribution in snarkjs/src/powersoftau_verify.js):
  `Contribution #N: <name>`, `Next Challenge:` and a hash, `Response Hash:` and a hash (the hash of the response file of that contribution), a second line `Response Hash:` that snarkjs labels
  wrongly and that really is the hash of the challenge the contribution was made from, and for a beacon `Beacon generator:` and `Beacon iterations Exp:`. Returns the contributions in the order of their numbers."""
  text = TERMINAL_COLOUR_CODE_PATTERN.sub("", verification_output_text)
  contributions: List[ContributionOfAPowersOfTauFile] = []
  for block in SEPARATOR_LINE_PATTERN.split(text):
    header = re.search(r"Contribution #(\d+):[ \t]*(.*)", block)
    if header is None:
      continue
    next_challenge = re.search(rf"Next Challenge:\s*{SIXTEEN_WORD_HASH}", block)
    response_hashes = re.findall(rf"Response Hash:\s*{SIXTEEN_WORD_HASH}", block)
    require_that(next_challenge is not None and len(response_hashes) == 2, f"the block of contribution #{header.group(1)} does not have the shape that snarkjs prints", block[:600])
    beacon_hash = re.search(r"Beacon generator:[ \t]*([0-9a-fA-F]+)", block)
    beacon_exponent = re.search(r"Beacon iterations Exp:[ \t]*(\d+)", block)
    require_that((beacon_hash is None) == (beacon_exponent is None), f"contribution #{header.group(1)}: a beacon must print both its generator and its iterations", block[:600])
    contributions.append(ContributionOfAPowersOfTauFile(
      int(header.group(1)), header.group(2).strip(), collapse_whitespace_between_hash_words(response_hashes[1]), collapse_whitespace_between_hash_words(response_hashes[0]),
      collapse_whitespace_between_hash_words(next_challenge.group(1)), None if beacon_hash is None else beacon_hash.group(1).lower(), None if beacon_exponent is None else int(beacon_exponent.group(1))))
  contributions.sort(key=lambda item: item.contribution_number)
  require_that([item.contribution_number for item in contributions] == list(range(1, len(contributions) + 1)), "the contribution numbers must be 1, 2, 3, ... without a gap",
               str([item.contribution_number for item in contributions]))
  return contributions


def compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(contributions: List[ContributionOfAPowersOfTauFile]) -> List[str]:
  """Returns the list of differences (empty when the file holds the published contribution 80 of the ceremony directly followed by the published beacon). Written to be called on ANY parsed
  file, which is how check 4 tests it.
  POSITION INDEPENDENT ON PURPOSE: the PSE README says that the response file of ceremony contribution 80 was CONVERTED to snarkjs format and a beacon applied, so the number under which the
  file records that contribution is not 80 and is not published; the contribution is found by the published hash of its RESPONSE (it must exist exactly once), and the beacon must be the last
  contribution of the file and follow it directly. The number of contributions in the file is REPORTED by check 3, not gated: no public record states it."""
  differences: List[str] = []
  matching_contributions = [item for item in contributions if item.hash_of_the_response_of_the_contribution == PUBLISHED_HASH_OF_THE_RESPONSE_OF_CONTRIBUTION_80]
  contribution_of_the_ceremony_80 = matching_contributions[0] if len(matching_contributions) == 1 else None
  if contribution_of_the_ceremony_80 is None:
    differences.append(f"{len(matching_contributions)} contributions of the file have the published response hash of ceremony contribution 80 (exactly 1 is expected)")
  else:
    for description, found, published in (
        ("the hash of the challenge that ceremony contribution 80 was made from", contribution_of_the_ceremony_80.hash_of_the_challenge_that_the_contribution_was_made_from,
         PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_CONTRIBUTION_80_WAS_MADE_FROM),
        ("the hash of the challenge that follows ceremony contribution 80", contribution_of_the_ceremony_80.hash_of_the_challenge_that_follows_the_contribution,
         PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_FOLLOWS_CONTRIBUTION_80)):
      if found != published:
        differences.append(f"{description} differs from the public record: file {found!r}, published {published!r}")
    if contribution_of_the_ceremony_80.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is not None:
      differences.append("the contribution that has the published response hash of ceremony contribution 80 is a beacon, the public record says it is a person's contribution")
  last_contribution = contributions[-1] if contributions else None
  if last_contribution is None:
    differences.append("the file records no contribution at all")
    return differences
  if last_contribution.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is None:
    differences.append("the last contribution of the file is not a beacon")
  else:
    if last_contribution.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon != PUBLISHED_BEACON_RANDAO_REVEAL_HEXADECIMAL:
      differences.append(f"the beacon hash differs from the published randao_reveal: file {last_contribution.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon!r}")
    if last_contribution.beacon_iterations_exponent_or_none_when_it_is_not_a_beacon != PUBLISHED_BEACON_ITERATIONS_EXPONENT:
      differences.append(f"the beacon iterations exponent differs from the published {PUBLISHED_BEACON_ITERATIONS_EXPONENT}: file {last_contribution.beacon_iterations_exponent_or_none_when_it_is_not_a_beacon!r}")
  if last_contribution.hash_of_the_challenge_that_the_contribution_was_made_from != PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_FOLLOWS_CONTRIBUTION_80:
    differences.append("the last contribution (the beacon) was not applied to the published challenge that follows ceremony contribution 80")
  if contribution_of_the_ceremony_80 is not None and last_contribution.contribution_number != contribution_of_the_ceremony_80.contribution_number + 1:
    differences.append(f"the beacon (contribution #{last_contribution.contribution_number}) does not directly follow the contribution of ceremony contribution 80 (#{contribution_of_the_ceremony_80.contribution_number})")
  return differences


def a_chain_verification_reported_success(exit_code_of_the_guard: int, exit_code_of_the_command: Optional[int], output_text: str) -> bool:
  return exit_code_of_the_guard == 0 and exit_code_of_the_command == 0 and "Powers of Tau Ok!" in TERMINAL_COLOUR_CODE_PATTERN.sub("", output_text)


def read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script() -> Tuple[str, str]:
  version = json.loads((SNARKJS_PACKAGE_DIRECTORY / "package.json").read_text())["version"]
  return version, toolchain.sha256_hex_of_file(toolchain.SNARKJS_COMMAND_LINE_SCRIPT)


def load_the_receipts() -> Dict[str, Any]:
  path = toolchain.EVIDENCE_DIRECTORY / f"{RECEIPTS_EVIDENCE_STEM}.json"
  if path.is_file():
    return json.loads(path.read_text())
  return {"receipts_by_key": {}}


def compute_the_receipt_key_of_a_prepared_file(prepared_ptau_path: Path) -> Dict[str, str]:
  """The receipt is keyed by everything that the verification is a function of: the bytes of the file and the snarkjs code (version and hash of its command line script)."""
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  file_hash = toolchain.sha256_hex_of_file(prepared_ptau_path)
  return {"key": f"{file_hash}|snarkjs {snarkjs_version}|{snarkjs_script_hash}", "file_sha256": file_hash, "snarkjs_version": snarkjs_version, "snarkjs_command_line_script_sha256": snarkjs_script_hash}


def store_the_receipt_of_a_chain_verification_that_reported_success(prepared_ptau_path: Path, exit_code_of_the_guard: int, exit_code_of_the_command: Optional[int], output_text: str,
                                                                    seconds_the_verification_took: float, how_the_verification_was_run: str) -> Dict[str, Any]:
  """The ONE place where a receipt is written, and only for a verification that reported success. `how_the_verification_was_run` says which program ran it (this gate, or the guarded
  scratch run that was started earlier with the same command, the same file and the same snarkjs, so that the hour is not spent twice); the full output is kept verbatim."""
  require_that(a_chain_verification_reported_success(exit_code_of_the_guard, exit_code_of_the_command, output_text),
               "snarkjs powersoftau verify did not report success for the prepared powers of tau file", f"guard {exit_code_of_the_guard}, command {exit_code_of_the_command}, tail {output_text[-800:]!r}")
  key_parts = compute_the_receipt_key_of_a_prepared_file(prepared_ptau_path)
  receipt = {"file_name": prepared_ptau_path.name, "file_sha256": key_parts["file_sha256"], "snarkjs_version": key_parts["snarkjs_version"],
             "snarkjs_command_line_script_sha256": key_parts["snarkjs_command_line_script_sha256"], "seconds_the_verification_took": round(seconds_the_verification_took, 1),
             "verified_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "how_the_verification_was_run": how_the_verification_was_run, "verification_output_text": output_text}
  receipts = load_the_receipts()
  receipts["receipts_by_key"][key_parts["key"]] = receipt
  toolchain.write_evidence_json(RECEIPTS_EVIDENCE_STEM, receipts)
  return receipt


def verify_the_powers_of_tau_chain_or_reuse_the_receipt(prepared_ptau_path: Path) -> Dict[str, Any]:
  """Returns {"output_text", "seconds_the_verification_took", "verified_at_utc", "receipt_was_reused", "receipt_key"}. A receipt is reused only when its key (file bytes, snarkjs version and
  command line script hash) equals the current one and AZPR_REVERIFY_POWERS_OF_TAU is not 1; otherwise the verification is run here (up to four hours of wall clock)."""
  key = compute_the_receipt_key_of_a_prepared_file(prepared_ptau_path)["key"]
  receipts = load_the_receipts()
  forced = os.environ.get(ENVIRONMENT_VARIABLE_THAT_FORCES_A_NEW_CHAIN_VERIFICATION) == "1"
  if key in receipts["receipts_by_key"] and not forced:
    receipt = receipts["receipts_by_key"][key]
    return {"output_text": receipt["verification_output_text"], "seconds_the_verification_took": receipt["seconds_the_verification_took"], "verified_at_utc": receipt["verified_at_utc"],
            "receipt_was_reused": True, "receipt_key": key, "how_the_verification_was_run": receipt.get("how_the_verification_was_run", "this gate")}
  started = time.monotonic()
  result = toolchain.run_snarkjs_under_guardrails(["powersoftau", "verify", str(prepared_ptau_path)], "gate_c2_10_powersoftau_verify", wall_clock_timeout_seconds=14400.0)
  seconds = time.monotonic() - started
  output_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  receipt = store_the_receipt_of_a_chain_verification_that_reported_success(prepared_ptau_path, result.exit_code_of_the_guard, result.exit_code_of_the_command, output_text, seconds, "this gate (check 3)")
  return {"output_text": output_text, "seconds_the_verification_took": receipt["seconds_the_verification_took"], "verified_at_utc": receipt["verified_at_utc"], "receipt_was_reused": False, "receipt_key": key,
          "how_the_verification_was_run": receipt["how_the_verification_was_run"]}


def record_the_facts_that_were_checked_against_the_public_record_in_the_receipt(receipt_key: str, facts: Dict[str, Any]) -> None:
  """Adds the parsed facts to the receipt (the PROVENANCE pages quote them; see tools/build_circuit_parameters.py). Only called after the comparison with the public record found no difference."""
  receipts = load_the_receipts()
  if receipts["receipts_by_key"][receipt_key].get("facts_checked_against_the_public_record") == facts:
    return  # nothing new: do not rewrite the file on every run
  receipts["receipts_by_key"][receipt_key]["facts_checked_against_the_public_record"] = facts
  toolchain.write_evidence_json(RECEIPTS_EVIDENCE_STEM, receipts)


# ------------------------------------------------------------------------------------------------------------------ check 1
def check_1_the_parameter_verification_tool_passes_for_every_parameter_set(evidence: Dict[str, Any]) -> None:
  installed_directories = sorted(path.name for path in (PROJECT_ROOT / "parameters").iterdir() if path.is_dir())
  require_that(installed_directories == PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS,
               "the parameter sets under parameters/ must be exactly the ones this gate covers (a new set needs a place in this gate)", str(installed_directories))
  started = time.monotonic()
  completed = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / "tools" / "verify_circuit_parameters.py")], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=7200)
  output_lines = completed.stdout.splitlines()
  ok_lines = [line for line in output_lines if line.startswith("OK  ")]
  bad_lines = [line for line in output_lines if line.startswith("FAIL") or line.startswith("SKIP")]
  require_that(completed.returncode == 0 and not bad_lines, "tools/verify_circuit_parameters.py did not pass", f"exit {completed.returncode}; lines {bad_lines}; stderr tail {completed.stderr[-500:]!r}")
  require_that(len(ok_lines) == EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET * len(PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS),
               "the number of OK lines is not the expected one (a check that does not run is not a check that passes)", f"{len(ok_lines)} lines: {ok_lines}")
  require_that(output_lines[-1] == f"CHECKED {len(PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS)} parameter sets; failures: 0", "the tool's last line is not the expected summary", output_lines[-1])
  for directory_name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS:
    require_that(sum(1 for line in ok_lines if f" {directory_name}: " in line) == EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET, f"{directory_name} must have exactly {EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET} OK lines")
  evidence["check_1"] = {"ok_lines": ok_lines, "seconds": round(time.monotonic() - started, 1)}
  print(f"      tools/verify_circuit_parameters.py: {len(ok_lines)} OK lines (8 per parameter set), no FAIL, no SKIP ({time.monotonic() - started:.0f} s)")
  print("      per set: installed file hashes x3, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one phase-2 contribution")


# ------------------------------------------------------------------------------------------------------------------ check 2
def check_2_one_set_of_facts_everywhere(evidence: Dict[str, Any]) -> Dict[str, Any]:
  records = {name: json.loads((PROJECT_ROOT / "parameters" / name / "parameter_files_record.json").read_text()) for name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  first_name = PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS[0]
  ptau_facts = records[first_name]["powers_of_tau"]
  for name, record in records.items():
    require_that(record["powers_of_tau"] == ptau_facts, f"{name}: its powers_of_tau facts differ from those of {first_name}")
    require_that(record["setup_kind"].startswith("DEVELOPMENT ONLY, NOT A CEREMONY"), f"{name}: the record's setup_kind must start with DEVELOPMENT ONLY, NOT A CEREMONY", record["setup_kind"])
  require_that(int(ptau_facts["power"]) == POWER_OF_THE_POWERS_OF_TAU_FILE_THE_KEYS_WERE_MADE_FROM and ptau_facts["source_url"] == EXPECTED_SOURCE_URL_OF_THAT_FILE,
               "the powers of tau file is not the expected one", json.dumps(ptau_facts))
  raw_path = PROJECT_ROOT / "build" / "ptau" / f"ppot_0080_{POWER_OF_THE_POWERS_OF_TAU_FILE_THE_KEYS_WERE_MADE_FROM:02d}.ptau"
  prepared_path = PROJECT_ROOT / "build" / "ptau" / f"ppot_0080_{POWER_OF_THE_POWERS_OF_TAU_FILE_THE_KEYS_WERE_MADE_FROM:02d}_prepared_for_phase2.ptau"
  require_that(raw_path.is_file() and prepared_path.is_file(), "the raw and the prepared powers of tau files must be present in build/ptau", f"{raw_path} {prepared_path}")
  on_disk = {"raw_blake2b_512": toolchain.blake2b_512_hex_of_file(raw_path), "raw_sha256": toolchain.sha256_hex_of_file(raw_path), "prepared_sha256": toolchain.sha256_hex_of_file(prepared_path)}
  for member_name, hash_on_disk in on_disk.items():
    require_that(ptau_facts[member_name] == hash_on_disk, f"the recorded {member_name} differs from the file on disk", f"recorded {ptau_facts[member_name]}, on disk {hash_on_disk}")
  lock = json.loads((PROJECT_ROOT / "DEPENDENCIES.lock.json").read_text())["powers_of_tau_downloaded_files"][raw_path.name]
  require_that(lock["blake2b_512"] == on_disk["raw_blake2b_512"] and lock["sha256"] == on_disk["raw_sha256"] and lock["bytes"] == raw_path.stat().st_size,
               "DEPENDENCIES.lock.json does not describe the raw powers of tau file on disk", json.dumps(lock))
  for name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS:
    provenance_text = (PROJECT_ROOT / "parameters" / name / "PROVENANCE.md").read_text()
    for what, required_text in (("the warning", "DEVELOPMENT ONLY, NOT A CEREMONY"), ("the source URL", EXPECTED_SOURCE_URL_OF_THAT_FILE), ("the BLAKE2b-512 of the download", ptau_facts["raw_blake2b_512"]),
                                ("the SHA-256 of the prepared file", ptau_facts["prepared_sha256"]), ("the SHA-256 of the constraint file", records[name]["r1cs_sha256"])):
      require_that(required_text in provenance_text, f"{name}/PROVENANCE.md does not contain {what}", required_text)
  evidence["check_2"] = {"powers_of_tau": ptau_facts, "recorded_hashes_equal_the_files_on_disk": True, "lock_file_equal": True, "provenance_pages_checked": PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  print(f"      both records name the same file (power {ptau_facts['power']}, {ptau_facts['source_url'].rsplit('/', 1)[-1]}); its BLAKE2b-512 {ptau_facts['raw_blake2b_512'][:16]}..., raw SHA-256 and prepared SHA-256 equal the")
  print("      files on disk, the lock file DEPENDENCIES.lock.json and both PROVENANCE.md pages; every record and page says DEVELOPMENT ONLY, NOT A CEREMONY")
  return {"prepared_path": prepared_path}


# ------------------------------------------------------------------------------------------------------------------ check 3
def check_3_the_powers_of_tau_chain_verifies_and_matches_the_public_record(evidence: Dict[str, Any], prepared_path: Path) -> None:
  verification = verify_the_powers_of_tau_chain_or_reuse_the_receipt(prepared_path)
  output_text = verification["output_text"]
  require_that(a_chain_verification_reported_success(0, 0, output_text), "the kept output of the verification does not report success")
  contributions = parse_the_contributions_of_a_powers_of_tau_verification_output(output_text)
  require_that(len(contributions) >= 2, "the file must record at least the contribution of ceremony contribution 80 and the beacon", str(len(contributions)))
  require_that(all(item.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is None for item in contributions[:-1]) and contributions[-1].beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is not None,
               "exactly the last contribution must be a beacon")
  differences = compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(contributions)
  require_that(not differences, "the file differs from the public ceremony record", json.dumps(differences, indent=1))
  contribution_of_the_ceremony_80 = contributions[-2]  # proven by the comparison above: it is the one with the published response hash, and the beacon directly follows it
  record_the_facts_that_were_checked_against_the_public_record_in_the_receipt(verification["receipt_key"], {
    "contributions_recorded_in_the_file": len(contributions), "number_under_which_the_file_records_ceremony_contribution_80": contribution_of_the_ceremony_80.contribution_number,
    "name_under_which_the_file_records_it": contribution_of_the_ceremony_80.name_of_the_contributor_as_recorded_in_the_file,
    "name_of_the_beacon_as_recorded_in_the_file": contributions[-1].name_of_the_contributor_as_recorded_in_the_file,
    "beacon_iterations_exponent": contributions[-1].beacon_iterations_exponent_or_none_when_it_is_not_a_beacon,
    "public_record_used": "README.md and 0080_carter_response/README.md of github.com/privacy-scaling-explorations/perpetualpowersoftau, copied into gate_c2_10 by hand on 2026-12-15",
    "differences_from_the_public_record": differences})
  evidence["check_3"] = {"how_the_verification_that_made_the_receipt_was_run": verification["how_the_verification_was_run"], "file": prepared_path.name, "contributions_recorded_in_the_file_REPORTED": len(contributions), "the_last_one_is_a_beacon": True,
                         "number_under_which_the_file_records_ceremony_contribution_80": contribution_of_the_ceremony_80.contribution_number,
                         "name_under_which_the_file_records_it": contribution_of_the_ceremony_80.name_of_the_contributor_as_recorded_in_the_file,
                         "name_of_the_beacon_as_recorded_in_the_file": contributions[-1].name_of_the_contributor_as_recorded_in_the_file, "differences_from_the_public_record": differences,
                         "receipt_was_reused": verification["receipt_was_reused"], "verification_seconds_of_the_run_that_made_the_receipt": verification["seconds_the_verification_took"],
                         "receipt_made_at_utc": verification["verified_at_utc"], "receipt_key": verification["receipt_key"]}
  state = (f"REUSED the receipt made at {verification['verified_at_utc']} (that run took {verification['seconds_the_verification_took']:.0f} s)" if verification["receipt_was_reused"]
           else f"verified now in {verification['seconds_the_verification_took']:.0f} s")
  print(f"      snarkjs powersoftau verify of {prepared_path.name}: Powers of Tau Ok! -- {state}")
  print(f"      the file records {len(contributions)} contributions (REPORTED, not gated: the PSE README says it converted the response file of ceremony contribution 80); the last is a beacon; the contribution")
  print(f"      recorded as #{contribution_of_the_ceremony_80.contribution_number} (challenge, response and next challenge hashes) is the published ceremony contribution 80, and the beacon (randao_reveal of slot 7,325,000, 31 iterations) follows it")
  print("      directly: all equal the public ceremony record copied into this gate")
  print("      REPORTED: this is weaker than a published hash of the file -- see this gate's header: a forger could copy those published values; the first download is trusted on first use")


# ------------------------------------------------------------------------------------------------------------------ check 4
def run_snarkjs_for_the_synthetic_file(arguments: List[str], label: str) -> str:
  result = toolchain.run_snarkjs_under_guardrails(arguments, label, wall_clock_timeout_seconds=600.0)
  require_that(result.exit_code_of_the_guard == 0, f"snarkjs {' '.join(arguments[:2])} (making the small powers of tau file) failed", result.read_captured_standard_error_text()[-600:])
  return result.read_captured_standard_output_text()


def check_the_comparison_with_constructed_contribution_lists() -> Dict[str, List[str]]:
  """The comparison function on lists that are built here: exactly the published values give no difference; every single change of one published value is reported (and nothing else is)."""
  # The list is built with a number of people (61) that is NOT the number of the real file's contributions, so that nothing here can pass because of a remembered count: the comparison is by
  # content (the published hashes) and by order (the beacon is last and follows directly), never by a number.
  filler = "00000000 " * 15 + "00000000"
  wrong_hash = "ffffffff " * 15 + "ffffffff"
  number_of_people_before_the_contribution_of_ceremony_80 = 61

  def build_the_published_list(extra_contributions_between_ceremony_80_and_the_beacon: int = 0) -> List[ContributionOfAPowersOfTauFile]:
    people = [ContributionOfAPowersOfTauFile(number, f"person {number}", filler, filler, filler, None, None) for number in range(1, number_of_people_before_the_contribution_of_ceremony_80 + 1)]
    number_of_ceremony_80 = number_of_people_before_the_contribution_of_ceremony_80 + 1
    contribution_80 = ContributionOfAPowersOfTauFile(number_of_ceremony_80, "ceremony contribution 80", PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_CONTRIBUTION_80_WAS_MADE_FROM,
                                                      PUBLISHED_HASH_OF_THE_RESPONSE_OF_CONTRIBUTION_80, PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_FOLLOWS_CONTRIBUTION_80, None, None)
    in_between = [ContributionOfAPowersOfTauFile(number_of_ceremony_80 + 1 + offset, f"intruder {offset}", filler, filler, filler, None, None) for offset in range(extra_contributions_between_ceremony_80_and_the_beacon)]
    beacon = ContributionOfAPowersOfTauFile(number_of_ceremony_80 + 1 + extra_contributions_between_ceremony_80_and_the_beacon, "beacon", PUBLISHED_HASH_OF_THE_CHALLENGE_THAT_FOLLOWS_CONTRIBUTION_80, filler, filler,
                                            PUBLISHED_BEACON_RANDAO_REVEAL_HEXADECIMAL, PUBLISHED_BEACON_ITERATIONS_EXPONENT)
    return people + [contribution_80] + in_between + [beacon]
  published = build_the_published_list()
  index_of_ceremony_80 = number_of_people_before_the_contribution_of_ceremony_80  # position in the list (0-based) of the contribution of ceremony contribution 80
  index_of_the_beacon = index_of_ceremony_80 + 1
  require_that(compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(published) == [], "a list that holds exactly the published values must give no difference (positive control)")
  cases = {
    "the contribution of ceremony 80 is missing": (published[:index_of_ceremony_80] + [published[index_of_the_beacon]._replace(contribution_number=index_of_ceremony_80 + 1)],
                                                    "contributions of the file have the published response hash"),
    "two contributions have the published response hash": (published[:index_of_the_beacon] + [published[index_of_ceremony_80]._replace(contribution_number=index_of_the_beacon + 1),
                                                                                              published[index_of_the_beacon]._replace(contribution_number=index_of_the_beacon + 2)],
                                                            "contributions of the file have the published response hash"),
    "challenge of the contribution of ceremony 80 changed": (published[:index_of_ceremony_80] + [published[index_of_ceremony_80]._replace(hash_of_the_challenge_that_the_contribution_was_made_from=wrong_hash),
                                                                                                  published[index_of_the_beacon]],
                                                              "the hash of the challenge that ceremony contribution 80 was made from differs"),
    "response of the contribution of ceremony 80 changed": (published[:index_of_ceremony_80] + [published[index_of_ceremony_80]._replace(hash_of_the_response_of_the_contribution=wrong_hash),
                                                                                                 published[index_of_the_beacon]],
                                                             "contributions of the file have the published response hash"),
    "next challenge of the contribution of ceremony 80 changed": (published[:index_of_ceremony_80] + [published[index_of_ceremony_80]._replace(hash_of_the_challenge_that_follows_the_contribution=wrong_hash),
                                                                                                       published[index_of_the_beacon]],
                                                                   "the hash of the challenge that follows ceremony contribution 80 differs"),
    "the contribution of ceremony 80 is a beacon": (published[:index_of_ceremony_80] + [published[index_of_ceremony_80]._replace(beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon="ab",
                                                                                                                                 beacon_iterations_exponent_or_none_when_it_is_not_a_beacon=1),
                                                                                         published[index_of_the_beacon]],
                                                     "is a beacon, the public record says it is a person's contribution"),
    "beacon hash changed": (published[:index_of_the_beacon] + [published[index_of_the_beacon]._replace(
                              beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon="ab" + PUBLISHED_BEACON_RANDAO_REVEAL_HEXADECIMAL[2:])], "the beacon hash differs"),
    "beacon iterations changed": (published[:index_of_the_beacon] + [published[index_of_the_beacon]._replace(beacon_iterations_exponent_or_none_when_it_is_not_a_beacon=30)],
                                  "the beacon iterations exponent differs"),
    "beacon applied to another challenge": (published[:index_of_the_beacon] + [published[index_of_the_beacon]._replace(hash_of_the_challenge_that_the_contribution_was_made_from=wrong_hash)],
                                            "was not applied to the published challenge"),
    "last contribution is not a beacon": (published[:index_of_the_beacon] + [published[index_of_the_beacon]._replace(beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon=None,
                                                                                                                      beacon_iterations_exponent_or_none_when_it_is_not_a_beacon=None)],
                                          "the last contribution of the file is not a beacon"),
    "the beacon is missing (the contribution of ceremony 80 is last)": (published[:index_of_the_beacon], "the last contribution of the file is not a beacon"),
    "another contribution stands between ceremony 80 and the beacon": (build_the_published_list(extra_contributions_between_ceremony_80_and_the_beacon=1), "does not directly follow"),
  }
  reported: Dict[str, List[str]] = {}
  for description, (changed_list, expected_fragment) in cases.items():
    differences = compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(changed_list)
    reported[description] = differences
    require_that(len(differences) >= 1 and any(expected_fragment in difference for difference in differences), f"the comparison must report `{expected_fragment}` for: {description}", json.dumps(differences, indent=1))
    if description != "the beacon is missing (the contribution of ceremony 80 is last)":  # that case breaks two published facts at once (no beacon, and the last one was made from the wrong challenge)
      require_that(len(differences) == 1, f"a change of exactly one published value must give exactly one difference: {description}", json.dumps(differences, indent=1))
  return reported


def check_4_the_verification_and_the_comparison_have_teeth(evidence: Dict[str, Any]) -> None:
  if SCRATCH_DIRECTORY.exists():
    shutil.rmtree(SCRATCH_DIRECTORY)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  first, second, with_beacon = (SCRATCH_DIRECTORY / name for name in ("small_0001.ptau", "small_0002.ptau", "small_0003_beacon.ptau"))
  run_snarkjs_for_the_synthetic_file(["powersoftau", "new", "bn128", "4", str(SCRATCH_DIRECTORY / "small_0000.ptau")], "c2_10_synthetic_new")
  run_snarkjs_for_the_synthetic_file(["powersoftau", "contribute", str(SCRATCH_DIRECTORY / "small_0000.ptau"), str(first), "--name=synthetic first contributor", "-e=throwaway entropy one"],
                                     "c2_10_synthetic_contribute_1")
  run_snarkjs_for_the_synthetic_file(["powersoftau", "contribute", str(first), str(second), "--name=synthetic second contributor", "-e=throwaway entropy two"], "c2_10_synthetic_contribute_2")
  beacon_hexadecimal = "0123456789abcdef" * 4
  run_snarkjs_for_the_synthetic_file(["powersoftau", "beacon", str(second), str(with_beacon), beacon_hexadecimal, "10", "--name=synthetic beacon"], "c2_10_synthetic_beacon")
  result = toolchain.run_snarkjs_under_guardrails(["powersoftau", "verify", str(with_beacon)], "c2_10_synthetic_verify", wall_clock_timeout_seconds=600.0)
  output_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  require_that(a_chain_verification_reported_success(result.exit_code_of_the_guard, result.exit_code_of_the_command, output_text), "the small powers of tau file must verify", output_text[-600:])
  contributions = parse_the_contributions_of_a_powers_of_tau_verification_output(output_text)
  require_that([item.contribution_number for item in contributions] == [1, 2, 3], "the parser must find exactly the three contributions of the small file", str(contributions))
  require_that([item.name_of_the_contributor_as_recorded_in_the_file for item in contributions] == ["synthetic first contributor", "synthetic second contributor", "synthetic beacon"],
               "the parser must read the names that were given", str([item.name_of_the_contributor_as_recorded_in_the_file for item in contributions]))
  require_that(contributions[2].beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon == beacon_hexadecimal and contributions[2].beacon_iterations_exponent_or_none_when_it_is_not_a_beacon == 10 and
               contributions[0].beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is None and contributions[1].beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is None,
               "the parser must read the beacon hash and iterations that were given, and no beacon where there is none", str(contributions))
  require_that(contributions[1].hash_of_the_challenge_that_follows_the_contribution == contributions[2].hash_of_the_challenge_that_the_contribution_was_made_from,
               "the challenge that follows contribution 2 must be the one that contribution 3 was made from (the chain of hashes must link up in the parsed data)")
  require_that(contributions[0].hash_of_the_challenge_that_follows_the_contribution == contributions[1].hash_of_the_challenge_that_the_contribution_was_made_from,
               "the challenge that follows contribution 1 must be the one that contribution 2 was made from")
  differences = compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(contributions)
  for fragment in ("0 contributions of the file have the published response hash", "the beacon hash differs from the published randao_reveal", "the beacon iterations exponent differs from the published 31",
                   "was not applied to the published challenge"):
    require_that(any(fragment in difference for difference in differences), f"comparing the small file with the public record must report: {fragment}", json.dumps(differences, indent=1))
  differences_found_in_constructed_lists = check_the_comparison_with_constructed_contribution_lists()
  # a damaged copy: one byte flipped in the middle of the file must not verify
  damaged_path = SCRATCH_DIRECTORY / "small_0003_beacon_one_byte_damaged.ptau"
  data = bytearray(with_beacon.read_bytes())
  data[len(data) // 2] ^= 0x01
  damaged_path.write_bytes(bytes(data))
  damaged = toolchain.run_snarkjs_under_guardrails(["powersoftau", "verify", str(damaged_path)], "c2_10_synthetic_verify_damaged", wall_clock_timeout_seconds=600.0)
  damaged_text = damaged.read_captured_standard_output_text() + damaged.read_captured_standard_error_text()
  require_that(not a_chain_verification_reported_success(damaged.exit_code_of_the_guard, damaged.exit_code_of_the_command, damaged_text), "a powers of tau file with one damaged byte was reported OK", damaged_text[-600:])
  evidence["check_4"] = {"small_file_contributions": [item._asdict() for item in contributions], "differences_when_the_small_file_is_compared_with_the_public_record": differences,
                         "differences_reported_for_constructed_lists_with_one_published_value_changed": differences_found_in_constructed_lists,
                         "damaged_copy_guard_exit_code": damaged.exit_code_of_the_guard, "damaged_copy_command_exit_code": damaged.exit_code_of_the_command}
  print("      small file made here (power 4: two contributions and a beacon): verify reports OK; the parser reads 3 contributions, their names, the beacon hash and iterations (10), and a chain of hashes that links up;")
  print("      compared with the public record the small file is reported as different (no contribution has the published response hash of ceremony contribution 80; its beacon has another hash,")
  print("      another number of iterations and another challenge);")
  print(f"      constructed lists (61 people, ceremony contribution 80, the beacon): exactly the published values give no difference, and each of {len(differences_found_in_constructed_lists)} single changes (the contribution")
  print("      of ceremony 80 missing or twice, each of its three hashes, a beacon where there is none, the beacon hash, its iterations, its challenge, another contribution in between) is reported;")
  print("      a copy of the small file with one byte damaged is NOT reported OK")
  shutil.rmtree(SCRATCH_DIRECTORY)


# ------------------------------------------------------------------------------------------------------------------ check 5
def check_5_what_is_not_established_is_written_down(evidence: Dict[str, Any]) -> None:
  not_established = [
    "No third party publishes a hash for the prepared per-power files of the PSE Perpetual Powers of Tau (README read 2026-12-15): the BLAKE2b-512 pinned here was recorded at this project's first download (trusted on first use).",
    "The comparison with contribution 80 and the beacon of the public record shows that the file claims to descend from them; whoever could build a whole new chain could copy those published values.",
    "Phase 2 is ONE local contribution with throwaway entropy that nobody recorded: not a ceremony; anyone who knew that entropy could forge proofs. Release 0.1.0 must not protect anything with these keys.",
    "Nothing here proves that the circuits are sound (gates C2.1, C2.2, C2.8 and the planned independent review in Phase 9 address that) -- only where the parameter files came from and that they belong together."]
  evidence["check_5_not_established"] = not_established
  for item in not_established:
    print(f"      REPORTED: {item}")


# ------------------------------------------------------------------------------------------------------------------ check 6
def check_6_the_provenance_pages_tell_the_reader_what_was_and_was_not_verified(evidence: Dict[str, Any]) -> None:
  """Runs AFTER check 3 on purpose: the page quotes the receipt, and check 3 is what creates the receipt's facts on a first run."""
  sys.path.insert(0, str(PROJECT_ROOT / "tools"))
  import build_circuit_parameters  # noqa: E402 -- the one place that renders the pages
  stale_pages: List[str] = []
  for name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS:
    record = json.loads((PROJECT_ROOT / "parameters" / name / "parameter_files_record.json").read_text())
    page_text = (PROJECT_ROOT / "parameters" / name / "PROVENANCE.md").read_text()
    if page_text != build_circuit_parameters.render_provenance_text(record):
      stale_pages.append(name)
    # hand-written: what a reader must be able to find on every page, whatever the renderer does
    for what, required_text in (("the warning", "DEVELOPMENT ONLY, NOT A CEREMONY"), ("that no hash is published for the file", "publishes NO hash for this file"),
                                ("that the first download is trusted on first use", "trusted on first use"), ("the chain verification result", "`Powers of Tau Ok!`"),
                                ("what the comparison with the public record does not show", "provenance, not authentication")):
      require_that(required_text in page_text, f"{name}/PROVENANCE.md does not contain {what}", required_text)
  require_that(not stale_pages, "a PROVENANCE.md page differs from what tools/build_circuit_parameters.py renders from its record and the receipt (run `.venv312/bin/python tools/regenerate_provenance_pages.py`)", str(stale_pages))
  evidence["check_6"] = {"pages_equal_what_the_renderer_makes_from_the_record_and_the_receipt": PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  print(f"      both PROVENANCE.md pages equal what the renderer makes from their records and the receipt, and say: development only, no published hash for the file (first download trusted on first use),")
  print("      the result of the chain verification, and that the comparison with the public record is provenance and not authentication")


def main():
  check_count = 6
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_10_parameter_provenance_of_the_proving_keys_and_their_powers_of_tau"}
  print_check_banner(1, check_count, "the parameter verification tool passes for every parameter set")
  started = time.monotonic()
  check_1_the_parameter_verification_tool_passes_for_every_parameter_set(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(2, check_count, "one set of facts in the records, the lock file, the PROVENANCE pages and the files on disk")
  started = time.monotonic()
  shared = check_2_one_set_of_facts_everywhere(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(3, check_count, "the powers of tau chain verifies and its last contribution and beacon equal the public ceremony record")
  started = time.monotonic()
  check_3_the_powers_of_tau_chain_verifies_and_matches_the_public_record(evidence, shared["prepared_path"])
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(4, check_count, "the verification and the comparison have teeth (a small file made here, a damaged copy)")
  started = time.monotonic()
  check_4_the_verification_and_the_comparison_have_teeth(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(5, check_count, "what is not established is written down")
  check_5_what_is_not_established_is_written_down(evidence)
  print("      PASS")
  print_check_banner(6, check_count, "the PROVENANCE pages tell the reader what was and was not verified (and are not stale)")
  started = time.monotonic()
  check_6_the_provenance_pages_tell_the_reader_what_was_and_was_not_verified(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  artifact_path = toolchain.write_evidence_json("phase_c2_10_parameter_provenance", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 PARAMETER PROVENANCE (C2.10) CHECKS PASS ===")


if __name__ == "__main__":
  main()
