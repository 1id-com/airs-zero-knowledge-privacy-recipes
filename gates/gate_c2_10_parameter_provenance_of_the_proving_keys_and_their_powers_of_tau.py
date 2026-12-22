"""Phase 2 gate C2.10 PARAMETER PROVENANCE (DECISIONS F9, F71 and F75, RC-10) -- what is, and what is not, established about the files that the proofs depend on, for EVERY parameter set under parameters/.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`); the powers of tau files present in build/ptau/ (the raw and the prepared files of the
public PSE ceremony and the Hermez final file are downloaded and prepared on demand by tools/dev_toolchain.py; this gate itself never uses the network).

THE SETUP IS DEVELOPMENT ONLY. Phase 1 is a public powers of tau ceremony (the Perpetual Powers of Tau of PSE, contribution 80 plus a beacon, or the Hermez ceremony); phase 2 is ONE local contribution
with throwaway entropy: NOT a ceremony. This gate checks the facts around that, and it does NOT turn the setup into a trustworthy one (DECISIONS F9: a real phase-2 ceremony and an independent review are Phase 9).

THE EIGHT PARAMETER SETS AND THE POWERS OF TAU FILE THAT EACH WAS MADE FROM (written here by hand; checked against the directories of parameters/ and against every record):
  r1-scoped-nickname-presentation, r2-list-membership-property-proof, r4-speed-limit-numbered-tickets: PSE power 13;  r5-sealed-identifier-for-disclosure-agent: PSE power 14;
  r8-invisible-reputation-16-marks: PSE power 15;  r8-invisible-reputation-64-marks: PSE power 17;  r1-level-b-rsa-2048-hardware-key: PSE power 18;
  r1-level-b-p256-hardware-key: the Hermez final file of power 21, used as downloaded (it is already prepared for phase 2, and its BLAKE2b-512 is published in the README of snarkjs).

The original wording of this gate in PHASE_GATES.md said "its BLAKE2b is compared with the published hash". FINDING (README of the PSE repository read on 2026-12-15): PSE publishes NO hash for
the prepared per-power files (its table lists degree, link, number of points and size only). That part of the obligation cannot be met for the PSE files. What replaces it, and what it does not cover:
  - covered: the BLAKE2b-512 that this project recorded when it first downloaded each PSE file is re-computed from the file on disk and must equal every record (check 2);
  - covered, weaker: the contribution chain recorded INSIDE each raw PSE file is verified by `snarkjs powersoftau verify`, and its last contribution and its beacon equal the public ceremony record that is
    copied below by hand (check 3). A forger who could build a whole new chain could copy those published values: they show that the file CLAIMS to descend from contribution 80, not that it does;
  - covered (check 4): the PREPARED file that a proving key was made from is what `snarkjs powersoftau prepare phase2` makes of that verified raw file (the preparation is deterministic: it was run again
    and its output has the SHA-256 of the prepared file), so the chain that was verified is the chain of the file that the key was made from. `snarkjs powersoftau verify` refuses a prepared file as it
    is (its header says power 13 where the ceremony says 28), which is why the chain is verified on the raw file and the prepared file is tied to it this way;
  - covered, stronger (check 4): the Hermez final file of power 21 is used as downloaded, and its BLAKE2b-512 equals the value that the README of snarkjs lists for it (a hash published by a third party,
    copied below by hand and compared with the line that the installed README holds);
  - NOT covered: an independent per-file hash for the PSE files (their first download is trusted on first use), and any verification of the chain inside the Hermez file (a very long job; not done).

Checks -- GATED vs REPORTED:
  1. GATED -- `tools/verify_circuit_parameters.py` passes for EVERY parameter set (the eight directories above, written here by hand; the tool runs with a scratch folder of this gate's own, so that it
     cannot disturb another gate that runs the tool at the same time): installed files equal their records, the circuit recompiled from the source tree has the recorded constraint file, the verification
     key is the one derived from the proving key, the downloaded powers of tau file has the recorded BLAKE2b-512, and (for the seven sets whose routine run does it) `snarkjs zkey verify` says ZKey Ok!
     and the proving key has exactly ONE phase-2 contribution (the recorded development one): 8 OK lines for each of those seven sets. The Level B P-256 set has 6 OK lines and ONE SKIP line (its routine
     run does not run `zkey verify`: 34 minutes and 9 GB): the SKIP line is allowed for that set only and is never counted as a pass; check 5 takes its place. No FAIL, no other SKIP.
  2. GATED -- one set of facts everywhere, for each powers of tau file in use (PSE 13, 14, 15, 17, 18 and Hermez 21): the sets that use a file have one and the same record of it (power, source URL,
     BLAKE2b-512, SHA-256 of the raw and of the prepared file), the URL is the expected one, these equal the files in build/ptau and the lock file DEPENDENCIES.lock.json, and each PROVENANCE.md prints
     them; each PROVENANCE.md and record says DEVELOPMENT ONLY, NOT A CEREMONY. A Hermez record has its raw file equal to its prepared file.
  3. GATED -- `snarkjs powersoftau verify` of each RAW PSE file (power 13, 14, 15, 17, 18) reports OK, the last contribution of the file is a beacon, exactly one contribution has the published response
     hash of ceremony contribution 80 and the beacon directly follows it, and that contribution (all three of its hashes) and the beacon (randao_reveal, 31 iterations, the challenge it was applied to) equal
     the public ceremony record (see above for what that does and does not show). The NUMBER of contributions in a file is REPORTED, not gated: the PSE README says the response file of ceremony
     contribution 80 was converted to snarkjs format and a beacon applied, so the file does not record the ceremony's 80 contributions, and no public record states what it does record (this gate first
     assumed 81; the real output showed otherwise, so the assumption was dropped rather than copied from the output). One verification takes about 2 to 2.5 hours (the beacon alone is 2^31 SHA-256 steps
     on one thread), so it is done ONCE per (file, snarkjs version, snarkjs command line script) and its complete output is kept as a receipt in evidence/ (the verification is a function of exactly those
     inputs); every later run parses the kept output again and compares it with the public record afresh. When a receipt is missing the gate runs the verifications that are missing, at the same time
     (a few hours in all). Set AZPR_REVERIFY_POWERS_OF_TAU=1 to run the verifications again. The run that made each receipt is named in the evidence.
  4. GATED -- (a) for each PSE power: the receipt of a run of `snarkjs powersoftau prepare phase2` on the verified raw file says that its output has the SHA-256 of the prepared file that the keys
     were made from, which is also the SHA-256 recorded and the SHA-256 of the file on disk; (b) the BLAKE2b-512 of the Hermez file is the one that the README of snarkjs lists for it (copied here by
     hand on 2026-12-19, and compared with the line of the installed README), and it is the recorded one and the one of the file on disk. The receipts of (a) are kept like those of check 3.
  5. GATED -- the Level B P-256 set (the one whose routine run skips `zkey verify`): a receipt of `snarkjs zkey verify` of its constraint file, its powers of tau file and its proving key says ZKey Ok!
     and lists exactly one phase-2 contribution, the recorded development one; the three files of the receipt are the recorded ones (the receipt is made like those of check 3; about 35 minutes).
  6. GATED -- the verification and the comparisons have teeth: with a small powers of tau file made here (power 4, two contributions and a beacon): the output parses into exactly those three
     contributions (names, beacon hash and iterations); a copy with one damaged byte is not reported OK; the comparison with the public record reports every one of the differences when the small file
     is compared with the public record; `prepare phase2` of the small file twice gives one and the same file, and of a damaged copy it gives another file or none; and the comparison of a
     receipt of check 4 or check 5 with its expectations reports every planted change (the file, the snarkjs code, the output, the contribution, the Hermez hash, the README line).
  7. REPORTED -- the items above that are not established (no per-file hash for the PSE files; first download trusted on first use; the anchors can be copied by a forger; the Hermez chain is not
     verified; phase 2 is development only) are printed with the evidence, so that no reader takes this gate for more than it is.
  8. GATED -- each parameters/<set>/PROVENANCE.md (all eight) equals what tools/build_circuit_parameters.py renders from its record and the receipts of checks 3 and 4 (a page cannot go stale:
     regenerate it with tools/regenerate_provenance_pages.py), and says (hand-written phrases): development only and, for a PSE set, that PSE publishes no hash for the file, that the first download is
     trusted on first use, the result of the chain verification, that the prepared file is what `prepare phase2` makes of the verified file, and that the comparison with the public record is provenance
     and not authentication; for the Hermez set, that the snarkjs README lists the hash, and that the chain of the file was not verified.

Artifact: evidence/phase_c2_10_parameter_provenance.json (and the receipts file evidence/phase_c2_10_ptau_chain_verification_receipts.json)
Approximate runtime: about 14 minutes when all receipts exist (measured 2026-12-19 on the shared machine: 856 s in all, of which 791 s are check 1, where the parameter tool recompiles the eight circuits and verifies seven proving keys). The receipts that this tree holds took 11 hours of snarkjs time to make (five chain verifications of 7,117 to 8,850 s, five `prepare phase2` runs of 90 to 3,393 s, one `zkey verify` of 1,824 s, one after the other); they were IMPORTED from runs of the same commands (each receipt says so), so the path in which THIS gate makes a receipt from a real file was exercised on the small file of check 6 only. In a tree without evidence/ (a clone) the gate makes all eleven itself, at the same time where it can: several hours, never measured as a whole.
"""
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_10"
RECEIPTS_EVIDENCE_STEM = "phase_c2_10_ptau_chain_verification_receipts"
ENVIRONMENT_VARIABLE_THAT_FORCES_A_NEW_CHAIN_VERIFICATION = "AZPR_REVERIFY_POWERS_OF_TAU"
SNARKJS_PACKAGE_DIRECTORY = PROJECT_ROOT / "node_modules" / "snarkjs"

KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE = "pse_perpetual_powers_of_tau_file_prepared_for_phase_2_here"
KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED = "hermez_final_powers_of_tau_file_used_as_downloaded"
# The eight parameter sets that this gate covers, each with the kind and the power of the powers of tau file that it was made from. WRITTEN BY HAND: a new set under parameters/ needs a place here.
POWERS_OF_TAU_FILE_OF_EACH_PARAMETER_SET: Dict[str, Tuple[str, int]] = {
  "r1-scoped-nickname-presentation": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 13),
  "r2-list-membership-property-proof": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 13),
  "r4-speed-limit-numbered-tickets": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 13),
  "r5-sealed-identifier-for-disclosure-agent": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 14),
  "r8-invisible-reputation-16-marks": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 15),
  "r8-invisible-reputation-64-marks": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 17),
  "r1-level-b-rsa-2048-hardware-key": (KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE, 18),
  "r1-level-b-p256-hardware-key": (KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED, 21),
}
PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS = sorted(POWERS_OF_TAU_FILE_OF_EACH_PARAMETER_SET)
NAMES_OF_THE_PARAMETER_SETS_WHOSE_ROUTINE_VERIFICATION_SKIPS_ZKEY_VERIFY = ["r1-level-b-p256-hardware-key"]  # written by hand: the records say it too (`routine_verification_runs_zkey_verify` false), check 1 compares
EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET = 8  # 3 installed file hashes, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, ZKey Ok!, exactly one contribution
EXPECTED_NUMBER_OF_OK_LINES_FOR_A_SET_WHOSE_ROUTINE_RUN_SKIPS_ZKEY_VERIFY = 6  # the same without ZKey Ok! and without the contribution count (one SKIP line names them)
# A scratch folder of this gate's own for the recompiled circuits of the parameter tool (the tool's default folder is shared with gates C4.0, C5.0 and C6.3 and their mutation runs).
ENVIRONMENT_VARIABLE_THAT_NAMES_THE_SCRATCH_DIRECTORY_OF_THE_PARAMETER_TOOL = "AZPR_PARAMETER_TOOL_SCRATCH_DIRECTORY_NAME"
NAME_OF_THE_SCRATCH_DIRECTORY_THAT_THIS_GATE_GIVES_THE_PARAMETER_TOOL = "circuits_for_parameter_verification_of_gate_c2_10"
# The source addresses, written by hand (not read from the toolchain, so that a change of the toolchain cannot move the expectation with it).
EXPECTED_SOURCE_URL_TEMPLATE_OF_A_PSE_FILE = "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_{power:02d}.ptau"
EXPECTED_SOURCE_URL_TEMPLATE_OF_A_HERMEZ_FINAL_FILE = "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_{power:02d}.ptau"
# There is deliberately NO expected number of contributions: this gate first assumed 81 (80 and the beacon), the real files record fewer (the PSE README says the response file of ceremony
# contribution 80 was converted to snarkjs format and a beacon applied), and no public record states the number. It is REPORTED by check 3.

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# THE BLAKE2b-512 THAT THE README OF SNARKJS LISTS FOR THE HERMEZ FINAL FILE OF POWER 21, COPIED BY HAND ON 2026-12-19 from node_modules/snarkjs/README.md (snarkjs 0.8.0; section "7. Prepare phase 2",
# the table that follows "Prepared (phase2) Ptau files for bn128 with 54 contributions and a beacon can be found here"; the row of `powersOfTau28_hez_final_21.ptau`, column "hash"). It is a hash that a
# third party publishes (the iden3 project), unlike the hashes of the PSE files, which this project recorded itself. This gate also reads the line of the installed README (check 4).
PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21 = (
  "9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678")
NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21 = "powersOfTau28_hez_final_21.ptau"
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


NAME_OF_THE_ONE_LOCAL_PHASE_2_CONTRIBUTION_THAT_EVERY_PROVING_KEY_CARRIES = "DEV ONLY single local contribution"  # written by hand; tools/dev_toolchain.py writes the same text into every key
SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES = "receipts_by_key"  # the name that tools/build_circuit_parameters.py reads (it quotes these receipts in the PROVENANCE pages)
SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS = "prepare_phase2_reproduction_receipts_by_key"
SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS = "zkey_verification_receipts_by_key"
NAMES_OF_THE_SECTIONS_OF_THE_RECEIPTS_FILE = (SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES, SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS,
                                              SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS)
SCRATCH_DIRECTORY_OF_THE_PREPARE_PHASE_2_REPRODUCTIONS = PROJECT_ROOT / "build" / "scratch_c2_10_prepare_phase2_reproductions"
# Several long jobs run at the same time and each one adds a receipt to the one receipts file: reading, adding and writing happen under this lock (a lost receipt would cost hours).
LOCK_THAT_SERIALISES_THE_READING_AND_WRITING_OF_THE_RECEIPTS_FILE = threading.Lock()


def load_the_receipts() -> Dict[str, Any]:
  path = toolchain.EVIDENCE_DIRECTORY / f"{RECEIPTS_EVIDENCE_STEM}.json"
  receipts = json.loads(path.read_text()) if path.is_file() else {}
  for name_of_a_section in NAMES_OF_THE_SECTIONS_OF_THE_RECEIPTS_FILE:
    receipts.setdefault(name_of_a_section, {})
  return receipts


def add_one_receipt_to_the_receipts_file(name_of_the_section: str, receipt_key: str, receipt: Dict[str, Any]) -> None:
  with LOCK_THAT_SERIALISES_THE_READING_AND_WRITING_OF_THE_RECEIPTS_FILE:
    receipts = load_the_receipts()
    receipts[name_of_the_section][receipt_key] = receipt
    toolchain.write_evidence_json(RECEIPTS_EVIDENCE_STEM, receipts)


def a_new_verification_was_demanded_by_the_environment() -> bool:
  return os.environ.get(ENVIRONMENT_VARIABLE_THAT_FORCES_A_NEW_CHAIN_VERIFICATION) == "1"


def say_the_time_now_in_utc() -> str:
  return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ------------------------------------------------------------------------------------------------------------------ receipts of kind 1: the chain verification of a RAW powers of tau file
def compute_the_receipt_key_of_a_raw_powers_of_tau_file_for_the_chain_verification(raw_ptau_path: Path) -> Dict[str, str]:
  """The receipt is keyed by everything that the verification is a function of: the bytes of the file and the snarkjs code (version and hash of its command line script)."""
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  file_hash = toolchain.sha256_hex_of_file(raw_ptau_path)
  return {"key": f"{file_hash}|snarkjs {snarkjs_version}|{snarkjs_script_hash}", "file_sha256": file_hash, "snarkjs_version": snarkjs_version, "snarkjs_command_line_script_sha256": snarkjs_script_hash}


def store_the_receipt_of_a_chain_verification_that_reported_success(raw_ptau_path: Path, exit_code_of_the_guard: int, exit_code_of_the_command: Optional[int], output_text: str,
                                                                    seconds_the_verification_took: float, how_the_verification_was_run: str) -> Dict[str, Any]:
  """The ONE place where a receipt of a chain verification is written, and only for a verification that reported success. `how_the_verification_was_run` says which program ran it (this gate, or
  the guarded scratch run that was started earlier with the same command, the same file and the same snarkjs, so that the hours are not spent twice); the full output is kept verbatim."""
  require_that(a_chain_verification_reported_success(exit_code_of_the_guard, exit_code_of_the_command, output_text),
               "snarkjs powersoftau verify did not report success for the raw powers of tau file", f"guard {exit_code_of_the_guard}, command {exit_code_of_the_command}, tail {output_text[-800:]!r}")
  key_parts = compute_the_receipt_key_of_a_raw_powers_of_tau_file_for_the_chain_verification(raw_ptau_path)
  receipt = {"file_name": raw_ptau_path.name, "file_sha256": key_parts["file_sha256"], "what_the_file_is": "the RAW file of the public powers of tau ceremony, as downloaded (not the prepared file)",
             "snarkjs_version": key_parts["snarkjs_version"], "snarkjs_command_line_script_sha256": key_parts["snarkjs_command_line_script_sha256"],
             "seconds_the_verification_took": round(seconds_the_verification_took, 1), "verified_at_utc": say_the_time_now_in_utc(), "how_the_verification_was_run": how_the_verification_was_run,
             "verification_output_text": output_text}
  add_one_receipt_to_the_receipts_file(SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES, key_parts["key"], receipt)
  return receipt


def verify_the_powers_of_tau_chain_or_reuse_the_receipt(raw_ptau_path: Path, run_again_even_if_a_receipt_exists: bool = False) -> Dict[str, Any]:
  """Returns {"output_text", "seconds_the_verification_took", "verified_at_utc", "receipt_was_reused", "receipt_key", "how_the_verification_was_run"}. A receipt is reused only when its key (file bytes,
  snarkjs version and command line script hash) equals the current one and the caller did not ask to run again (`make_every_missing_receipt_at_the_same_time` asks when AZPR_REVERIFY_POWERS_OF_TAU
  is 1, once, and the checks that follow reuse what it made); otherwise the verification is run here (up to six hours of wall clock)."""
  key = compute_the_receipt_key_of_a_raw_powers_of_tau_file_for_the_chain_verification(raw_ptau_path)["key"]
  receipts = load_the_receipts()
  if key in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES] and not run_again_even_if_a_receipt_exists:
    receipt = receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES][key]
    return {"output_text": receipt["verification_output_text"], "seconds_the_verification_took": receipt["seconds_the_verification_took"], "verified_at_utc": receipt["verified_at_utc"],
            "receipt_was_reused": True, "receipt_key": key, "how_the_verification_was_run": receipt.get("how_the_verification_was_run", "this gate")}
  started = time.monotonic()
  result = toolchain.run_snarkjs_under_guardrails(["powersoftau", "verify", str(raw_ptau_path)], f"gate_c2_10_powersoftau_verify_{raw_ptau_path.stem}", wall_clock_timeout_seconds=21600.0,
                                                  maximum_resident_memory_megabytes=8000)
  seconds = time.monotonic() - started
  output_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  receipt = store_the_receipt_of_a_chain_verification_that_reported_success(raw_ptau_path, result.exit_code_of_the_guard, result.exit_code_of_the_command, output_text, seconds, "this gate (check 3)")
  return {"output_text": output_text, "seconds_the_verification_took": receipt["seconds_the_verification_took"], "verified_at_utc": receipt["verified_at_utc"], "receipt_was_reused": False, "receipt_key": key,
          "how_the_verification_was_run": receipt["how_the_verification_was_run"]}


def record_the_facts_that_were_checked_against_the_public_record_in_the_receipt(receipt_key: str, facts: Dict[str, Any]) -> None:
  """Adds the parsed facts to the receipt (the PROVENANCE pages quote them; see tools/build_circuit_parameters.py). Only called after the comparison with the public record found no difference."""
  with LOCK_THAT_SERIALISES_THE_READING_AND_WRITING_OF_THE_RECEIPTS_FILE:
    receipts = load_the_receipts()
    receipt = receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES][receipt_key]
    if receipt.get("facts_checked_against_the_public_record") == facts:
      return  # nothing new: do not rewrite the file on every run
    receipt["facts_checked_against_the_public_record"] = facts
    toolchain.write_evidence_json(RECEIPTS_EVIDENCE_STEM, receipts)


# ------------------------------------------------------------------------------------------------------------------ receipts of kind 2: `prepare phase2` run again on a verified raw file
def compute_the_receipt_key_of_a_prepare_phase_2_reproduction(raw_ptau_path: Path) -> Dict[str, str]:
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  raw_file_hash = toolchain.sha256_hex_of_file(raw_ptau_path)
  return {"key": f"{raw_file_hash}|prepare phase2|snarkjs {snarkjs_version}|{snarkjs_script_hash}", "raw_file_sha256": raw_file_hash, "snarkjs_version": snarkjs_version,
          "snarkjs_command_line_script_sha256": snarkjs_script_hash}


def store_the_receipt_of_a_prepare_phase_2_reproduction_that_ran_to_the_end(raw_ptau_path: Path, reproduced_prepared_ptau_path: Path, exit_code_of_the_guard: int, exit_code_of_the_command: Optional[int],
                                                                            output_text: str, seconds_the_reproduction_took: float, how_the_reproduction_was_run: str) -> Dict[str, Any]:
  """The ONE place where a receipt of a reproduction is written, and only for a run that ended with exit status 0 and made a file. The receipt says which SHA-256 the output had; whether that is the
  SHA-256 of the prepared file that the keys were made from is judged by check 4 (and by `list_the_differences_of_a_prepare_phase_2_reproduction_receipt`), every time, not here."""
  require_that(exit_code_of_the_guard == 0 and exit_code_of_the_command == 0 and reproduced_prepared_ptau_path.is_file(),
               "snarkjs powersoftau prepare phase2 did not end with exit status 0 and an output file", f"guard {exit_code_of_the_guard}, command {exit_code_of_the_command}, tail {output_text[-600:]!r}")
  key_parts = compute_the_receipt_key_of_a_prepare_phase_2_reproduction(raw_ptau_path)
  receipt = {"raw_file_name": raw_ptau_path.name, "raw_file_sha256": key_parts["raw_file_sha256"], "reproduced_prepared_file_sha256": toolchain.sha256_hex_of_file(reproduced_prepared_ptau_path),
             "reproduced_prepared_file_bytes": reproduced_prepared_ptau_path.stat().st_size, "snarkjs_version": key_parts["snarkjs_version"],
             "snarkjs_command_line_script_sha256": key_parts["snarkjs_command_line_script_sha256"], "seconds_the_reproduction_took": round(seconds_the_reproduction_took, 1),
             "made_at_utc": say_the_time_now_in_utc(), "how_the_reproduction_was_run": how_the_reproduction_was_run, "snarkjs_output_text": output_text}
  add_one_receipt_to_the_receipts_file(SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS, key_parts["key"], receipt)
  return receipt


def reproduce_the_prepared_file_or_reuse_the_receipt(raw_ptau_path: Path, run_again_even_if_a_receipt_exists: bool = False) -> Dict[str, Any]:
  """Returns {"receipt", "receipt_was_reused"}. The reproduction is a function of the bytes of the raw file and of the snarkjs code, so the receipt is reused under the same conditions as those of
  the chain verification; otherwise `snarkjs powersoftau prepare phase2` is run here, on the raw file, into a scratch file that is removed afterwards."""
  key = compute_the_receipt_key_of_a_prepare_phase_2_reproduction(raw_ptau_path)["key"]
  receipts = load_the_receipts()
  if key in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS] and not run_again_even_if_a_receipt_exists:
    return {"receipt": receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS][key], "receipt_was_reused": True}
  SCRATCH_DIRECTORY_OF_THE_PREPARE_PHASE_2_REPRODUCTIONS.mkdir(parents=True, exist_ok=True)
  output_path = SCRATCH_DIRECTORY_OF_THE_PREPARE_PHASE_2_REPRODUCTIONS / f"{raw_ptau_path.stem}_prepared_again.ptau"
  if output_path.exists():
    output_path.unlink()
  started = time.monotonic()
  result = toolchain.run_snarkjs_under_guardrails(["powersoftau", "prepare", "phase2", str(raw_ptau_path), str(output_path)], f"gate_c2_10_prepare_phase2_again_{raw_ptau_path.stem}",
                                                  wall_clock_timeout_seconds=21600.0)
  seconds = time.monotonic() - started
  output_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  try:
    receipt = store_the_receipt_of_a_prepare_phase_2_reproduction_that_ran_to_the_end(raw_ptau_path, output_path, result.exit_code_of_the_guard, result.exit_code_of_the_command, output_text, seconds,
                                                                                      "this gate (check 4)")
  finally:
    if output_path.exists():
      output_path.unlink()
  return {"receipt": receipt, "receipt_was_reused": False}


def list_the_differences_of_a_prepare_phase_2_reproduction_receipt(receipt: Dict[str, Any], expected_sha256_of_the_raw_file: str, sha256_of_the_prepared_file_in_the_records: str,
                                                                     sha256_of_the_prepared_file_on_disk: str, expected_snarkjs_version: str, expected_snarkjs_script_sha256: str) -> List[str]:
  """Written to be called on ANY receipt, which is how check 6 tests it with planted changes. An empty list means: the receipt is of the expected raw file and snarkjs code, and the file that
  `prepare phase2` made has the SHA-256 that the records name and that the prepared file on disk has."""
  differences: List[str] = []
  if receipt.get("raw_file_sha256") != expected_sha256_of_the_raw_file:
    differences.append(f"the receipt is of another raw file (SHA-256 {receipt.get('raw_file_sha256')!r}) than the expected one")
  if receipt.get("snarkjs_version") != expected_snarkjs_version:
    differences.append(f"the receipt was made with another snarkjs version ({receipt.get('snarkjs_version')!r}) than the installed one ({expected_snarkjs_version!r})")
  if receipt.get("snarkjs_command_line_script_sha256") != expected_snarkjs_script_sha256:
    differences.append("the receipt was made with another snarkjs command line script than the installed one")
  if receipt.get("reproduced_prepared_file_sha256") != sha256_of_the_prepared_file_in_the_records:
    differences.append(f"the file that prepare phase2 made has another SHA-256 ({receipt.get('reproduced_prepared_file_sha256')!r}) than the prepared file of the records ({sha256_of_the_prepared_file_in_the_records!r})")
  if receipt.get("reproduced_prepared_file_sha256") != sha256_of_the_prepared_file_on_disk:
    differences.append(f"the file that prepare phase2 made has another SHA-256 ({receipt.get('reproduced_prepared_file_sha256')!r}) than the prepared file on disk ({sha256_of_the_prepared_file_on_disk!r})")
  return differences


# ------------------------------------------------------------------------------------------------------------------ receipts of kind 3: `zkey verify` of a proving key (the set whose routine run skips it)
def a_zkey_verification_reported_success(exit_code_of_the_guard: int, exit_code_of_the_command: Optional[int], output_text: str) -> bool:
  return exit_code_of_the_guard == 0 and exit_code_of_the_command == 0 and "ZKey Ok!" in TERMINAL_COLOUR_CODE_PATTERN.sub("", output_text)


def read_the_phase_2_contributions_that_a_zkey_verification_lists(output_text: str) -> List[Tuple[str, str]]:
  """`snarkjs zkey verify` prints one line `contribution #N <name>:` for each phase-2 contribution recorded in the proving key (the same expression as tools/verify_circuit_parameters.py uses)."""
  return re.findall(r"contribution #(\d+) ([^\n]*):", TERMINAL_COLOUR_CODE_PATTERN.sub("", output_text))


def compute_the_receipt_key_of_a_zkey_verification(r1cs_path: Path, prepared_ptau_path: Path, zkey_path: Path) -> Dict[str, str]:
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  hashes = {"constraint_file_sha256": toolchain.sha256_hex_of_file(r1cs_path), "powers_of_tau_file_sha256": toolchain.sha256_hex_of_file(prepared_ptau_path), "proving_key_sha256": toolchain.sha256_hex_of_file(zkey_path)}
  return {"key": f"{hashes['constraint_file_sha256']}|{hashes['powers_of_tau_file_sha256']}|{hashes['proving_key_sha256']}|zkey verify|snarkjs {snarkjs_version}|{snarkjs_script_hash}", **hashes,
          "snarkjs_version": snarkjs_version, "snarkjs_command_line_script_sha256": snarkjs_script_hash}


def store_the_receipt_of_a_zkey_verification_that_reported_success(parameter_set_directory_name: str, r1cs_path: Path, prepared_ptau_path: Path, zkey_path: Path, exit_code_of_the_guard: int,
                                                                   exit_code_of_the_command: Optional[int], output_text: str, seconds_the_verification_took: float, how_the_verification_was_run: str) -> Dict[str, Any]:
  require_that(a_zkey_verification_reported_success(exit_code_of_the_guard, exit_code_of_the_command, output_text), "snarkjs zkey verify did not report ZKey Ok!",
               f"guard {exit_code_of_the_guard}, command {exit_code_of_the_command}, tail {output_text[-800:]!r}")
  key_parts = compute_the_receipt_key_of_a_zkey_verification(r1cs_path, prepared_ptau_path, zkey_path)
  receipt = {"parameter_set_directory_name": parameter_set_directory_name, "constraint_file_sha256": key_parts["constraint_file_sha256"], "powers_of_tau_file_sha256": key_parts["powers_of_tau_file_sha256"],
             "proving_key_sha256": key_parts["proving_key_sha256"], "snarkjs_version": key_parts["snarkjs_version"], "snarkjs_command_line_script_sha256": key_parts["snarkjs_command_line_script_sha256"],
             "seconds_the_verification_took": round(seconds_the_verification_took, 1), "verified_at_utc": say_the_time_now_in_utc(), "how_the_verification_was_run": how_the_verification_was_run,
             "verification_output_text": output_text}
  add_one_receipt_to_the_receipts_file(SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS, key_parts["key"], receipt)
  return receipt


def verify_the_proving_key_or_reuse_the_receipt(parameter_set_directory_name: str, circuit_name: str, r1cs_path: Path, prepared_ptau_path: Path, zkey_path: Path,
                                               run_again_even_if_a_receipt_exists: bool = False) -> Dict[str, Any]:
  """Returns {"receipt", "receipt_was_reused"}; runs `snarkjs zkey verify` here, with the limits that the build list gives the circuit, when no receipt has the current key."""
  key = compute_the_receipt_key_of_a_zkey_verification(r1cs_path, prepared_ptau_path, zkey_path)["key"]
  receipts = load_the_receipts()
  if key in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS] and not run_again_even_if_a_receipt_exists:
    return {"receipt": receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS][key], "receipt_was_reused": True}
  import verify_circuit_parameters as the_parameter_tool  # noqa: E402  (its limits of the heavy stages are the ones of the build list; it is the tool that this gate runs in check 1)
  started = time.monotonic()
  result = toolchain.run_snarkjs_under_guardrails(["zkey", "verify", str(r1cs_path), str(prepared_ptau_path), str(zkey_path)], f"gate_c2_10_zkey_verify_{parameter_set_directory_name}",
                                                  **the_parameter_tool.read_the_heavy_stage_limits_of_a_circuit_from_the_build_list(circuit_name))  # type: ignore[arg-type]
  seconds = time.monotonic() - started
  output_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  receipt = store_the_receipt_of_a_zkey_verification_that_reported_success(parameter_set_directory_name, r1cs_path, prepared_ptau_path, zkey_path, result.exit_code_of_the_guard,
                                                                           result.exit_code_of_the_command, output_text, seconds, "this gate (check 5)")
  return {"receipt": receipt, "receipt_was_reused": False}


def list_the_differences_of_a_zkey_verification_receipt(receipt: Dict[str, Any], expected_sha256_of_the_constraint_file: str, expected_sha256_of_the_powers_of_tau_file: str,
                                                        expected_sha256_of_the_proving_key: str, expected_snarkjs_version: str, expected_snarkjs_script_sha256: str) -> List[str]:
  """Written to be called on ANY receipt, which is how check 6 tests it with planted changes. The output text is read again here: what the receipt says about itself is not trusted."""
  differences: List[str] = []
  for description, found, expected in (("constraint file", receipt.get("constraint_file_sha256"), expected_sha256_of_the_constraint_file),
                                       ("powers of tau file", receipt.get("powers_of_tau_file_sha256"), expected_sha256_of_the_powers_of_tau_file),
                                       ("proving key", receipt.get("proving_key_sha256"), expected_sha256_of_the_proving_key)):
    if found != expected:
      differences.append(f"the receipt is of another {description} (SHA-256 {found!r}) than the expected one ({expected!r})")
  if receipt.get("snarkjs_version") != expected_snarkjs_version:
    differences.append(f"the receipt was made with another snarkjs version ({receipt.get('snarkjs_version')!r}) than the installed one ({expected_snarkjs_version!r})")
  if receipt.get("snarkjs_command_line_script_sha256") != expected_snarkjs_script_sha256:
    differences.append("the receipt was made with another snarkjs command line script than the installed one")
  output_text = str(receipt.get("verification_output_text", ""))
  if "ZKey Ok!" not in TERMINAL_COLOUR_CODE_PATTERN.sub("", output_text):
    differences.append("the kept output of the verification does not say ZKey Ok!")
  contributions = read_the_phase_2_contributions_that_a_zkey_verification_lists(output_text)
  if contributions != [("1", NAME_OF_THE_ONE_LOCAL_PHASE_2_CONTRIBUTION_THAT_EVERY_PROVING_KEY_CARRIES)]:
    differences.append(f"the proving key must have exactly one phase-2 contribution, the development one; the kept output lists {contributions}")
  return differences


# ------------------------------------------------------------------------------------------------------------------ the hash that a third party publishes for the Hermez file
def read_the_blake2b_512_that_the_snarkjs_readme_lists_for_a_file(readme_text: str, file_name: str) -> Optional[str]:
  """The same expression as tools/dev_toolchain.py ensure_hermez_final_powers_of_tau uses: the row `| [<file name>](<link>) | <128 hexadecimal digits> |`. None when the README has no such row."""
  match = re.search(re.escape(file_name) + r"\]\([^)]*\)\s*\|\s*([0-9a-f]{128})\s*\|", readme_text)
  return None if match is None else match.group(1)


def list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(blake2b_512_of_the_file: str, hash_copied_by_hand_into_this_gate: str, readme_text: str, file_name: str) -> List[str]:
  """Written to be called on ANY values, which is how check 6 tests it with planted changes. Three things must agree: the BLAKE2b-512 of the file, the value that this gate holds (copied by hand), and
  the row of the README of snarkjs that is installed here (the README is the third party's publication; the copy in this gate is what makes a changed README visible)."""
  differences: List[str] = []
  listed_by_the_readme = read_the_blake2b_512_that_the_snarkjs_readme_lists_for_a_file(readme_text, file_name)
  if listed_by_the_readme is None:
    differences.append(f"the README of snarkjs has no row with a BLAKE2b-512 for {file_name}")
  elif listed_by_the_readme != hash_copied_by_hand_into_this_gate:
    differences.append(f"the README of snarkjs lists another BLAKE2b-512 for {file_name} ({listed_by_the_readme[:16]}...) than the one copied into this gate ({hash_copied_by_hand_into_this_gate[:16]}...)")
  if blake2b_512_of_the_file != hash_copied_by_hand_into_this_gate:
    differences.append(f"the BLAKE2b-512 of the file ({blake2b_512_of_the_file[:16]}...) differs from the published one ({hash_copied_by_hand_into_this_gate[:16]}...)")
  return differences


# ------------------------------------------------------------------------------------------------------------------ the long jobs, at the same time
def run_these_long_jobs_at_the_same_time_and_stop_if_any_of_them_failed(long_jobs_by_description: Dict[str, Callable[[], Any]]) -> None:
  """Each job makes one receipt (and `snarkjs` runs under the guard, which has its own limits). They run at the same time because most of the time of each is one single thread (the beacon of a
  chain verification is 2^31 SHA-256 steps); a failure of one never discards the receipts that the others made (each wrote its own already). Nothing is run when no job is missing."""
  if not long_jobs_by_description:
    return
  failures: Dict[str, str] = {}
  with concurrent.futures.ThreadPoolExecutor(max_workers=len(long_jobs_by_description)) as executor:
    futures = {executor.submit(function): description for description, function in long_jobs_by_description.items()}
    for future in concurrent.futures.as_completed(futures):
      try:
        future.result()
      except BaseException as exception:  # noqa: BLE001 -- every failure of every job is reported together
        failures[futures[future]] = f"{type(exception).__name__}: {str(exception)[:1500]}"
  require_that(not failures, "a long job of this gate failed (the receipts of the other jobs are kept)", json.dumps(failures, indent=1))


def read_the_records_of_all_the_parameter_sets() -> Dict[str, Dict[str, Any]]:
  return {name: json.loads((PROJECT_ROOT / "parameters" / name / "parameter_files_record.json").read_text()) for name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}


def find_the_three_files_of_the_zkey_verification_of_a_parameter_set(parameter_set_directory_name: str, record: Dict[str, Any], files_in_use: Dict[Tuple[str, int], Dict[str, Any]]) -> Tuple[Path, Path, Path]:
  """(constraint file, prepared powers of tau file, proving key). The constraint file is the one that check 1 made, in the scratch folder of this gate, by recompiling the circuit from the source tree."""
  kind, power = POWERS_OF_TAU_FILE_OF_EACH_PARAMETER_SET[parameter_set_directory_name]
  r1cs_path = PROJECT_ROOT / "build" / NAME_OF_THE_SCRATCH_DIRECTORY_THAT_THIS_GATE_GIVES_THE_PARAMETER_TOOL / str(record["circuit_name"]) / f"{Path(str(record['main_source'])).stem}.r1cs"
  return r1cs_path, files_in_use[(kind, power)]["prepared_path"], PROJECT_ROOT / "parameters" / parameter_set_directory_name / f"{record['circuit_name']}.zkey"


# ------------------------------------------------------------------------------------------------------------------ check 1
def check_1_the_parameter_verification_tool_passes_for_every_parameter_set(evidence: Dict[str, Any]) -> None:
  installed_directories = sorted(path.name for path in (PROJECT_ROOT / "parameters").iterdir() if path.is_dir())
  require_that(installed_directories == PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS,
               "the parameter sets under parameters/ must be exactly the ones this gate covers (a new set needs a place in this gate)", str(installed_directories))
  records = read_the_records_of_all_the_parameter_sets()
  names_of_the_sets_that_skip = sorted(name for name, record in records.items() if record.get("routine_verification_runs_zkey_verify") is False)
  require_that(names_of_the_sets_that_skip == sorted(NAMES_OF_THE_PARAMETER_SETS_WHOSE_ROUTINE_VERIFICATION_SKIPS_ZKEY_VERIFY),
               "the sets whose record says that the routine run skips zkey verify are not the ones that this gate expects", str(names_of_the_sets_that_skip))
  started = time.monotonic()
  environment = dict(os.environ)
  environment[ENVIRONMENT_VARIABLE_THAT_NAMES_THE_SCRATCH_DIRECTORY_OF_THE_PARAMETER_TOOL] = NAME_OF_THE_SCRATCH_DIRECTORY_THAT_THIS_GATE_GIVES_THE_PARAMETER_TOOL
  completed = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / "tools" / "verify_circuit_parameters.py")], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=21600, env=environment)
  output_lines = completed.stdout.splitlines()
  ok_lines = [line for line in output_lines if line.startswith("OK  ")]
  failure_lines = [line for line in output_lines if line.startswith("FAIL")]
  skip_lines = [line for line in output_lines if line.startswith("SKIP")]
  require_that(completed.returncode == 0 and not failure_lines, "tools/verify_circuit_parameters.py did not pass", f"exit {completed.returncode}; lines {failure_lines}; stderr tail {completed.stderr[-500:]!r}")
  require_that(len(skip_lines) == len(names_of_the_sets_that_skip) and all(sum(1 for line in skip_lines if line.startswith(f"SKIP {name}: ")) == 1 for name in names_of_the_sets_that_skip),
               "a SKIP line is allowed for the sets whose routine run skips zkey verify only, and exactly one for each of them (a skipped check is never a pass)", str(skip_lines))
  expected_number_of_ok_lines_of_each_set = {name: (EXPECTED_NUMBER_OF_OK_LINES_FOR_A_SET_WHOSE_ROUTINE_RUN_SKIPS_ZKEY_VERIFY if name in names_of_the_sets_that_skip else EXPECTED_NUMBER_OF_OK_LINES_PER_PARAMETER_SET)
                                             for name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  require_that(len(ok_lines) == sum(expected_number_of_ok_lines_of_each_set.values()), "the number of OK lines is not the expected one (a check that does not run is not a check that passes)",
               f"{len(ok_lines)} lines: {ok_lines}")
  require_that(output_lines[-1] == f"CHECKED {len(PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS)} parameter sets; failures: 0", "the tool's last line is not the expected summary", output_lines[-1])
  for directory_name, expected_number in expected_number_of_ok_lines_of_each_set.items():
    require_that(sum(1 for line in ok_lines if f" {directory_name}: " in line) == expected_number, f"{directory_name} must have exactly {expected_number} OK lines")
  evidence["check_1"] = {"ok_lines": ok_lines, "skip_lines_that_are_allowed_and_never_counted_as_passes": skip_lines, "expected_number_of_ok_lines_of_each_set": expected_number_of_ok_lines_of_each_set,
                         "seconds": round(time.monotonic() - started, 1)}
  print(f"      tools/verify_circuit_parameters.py: {len(ok_lines)} OK lines for {len(PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS)} parameter sets, no FAIL, {len(skip_lines)} SKIP line(s) ({time.monotonic() - started:.0f} s)")
  print("      per set (8 for each of the 7 sets that run `zkey verify`): installed file hashes x3, recompiled constraint file, derived verification key, powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one phase-2 contribution")
  print(f"      the SKIP line is that of {names_of_the_sets_that_skip} (6 OK lines): its `zkey verify` is covered by check 5")


# ------------------------------------------------------------------------------------------------------------------ check 2
def check_2_one_set_of_facts_everywhere(evidence: Dict[str, Any]) -> Dict[Tuple[str, int], Dict[str, Any]]:
  records = read_the_records_of_all_the_parameter_sets()
  lock_entries = json.loads((PROJECT_ROOT / "DEPENDENCIES.lock.json").read_text())["powers_of_tau_downloaded_files"]
  files_in_use: Dict[Tuple[str, int], Dict[str, Any]] = {}
  for set_name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS:
    kind, power = POWERS_OF_TAU_FILE_OF_EACH_PARAMETER_SET[set_name]
    record = records[set_name]
    facts = record["powers_of_tau"]
    require_that(record["setup_kind"].startswith("DEVELOPMENT ONLY, NOT A CEREMONY"), f"{set_name}: the record's setup_kind must start with DEVELOPMENT ONLY, NOT A CEREMONY", record["setup_kind"])
    require_that(int(facts["power"]) == power, f"{set_name}: the power of its powers of tau file is not the expected {power}", json.dumps(facts))
    expected_url = (EXPECTED_SOURCE_URL_TEMPLATE_OF_A_HERMEZ_FINAL_FILE if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED else EXPECTED_SOURCE_URL_TEMPLATE_OF_A_PSE_FILE).format(power=power)
    require_that(facts["source_url"] == expected_url, f"{set_name}: the source URL of its powers of tau file is not the expected one", f"{facts['source_url']} != {expected_url}")
    the_record_says_hermez = str(record.get("powers_of_tau_kind", "")).startswith("hermez_final")
    require_that(the_record_says_hermez == (kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED), f"{set_name}: the record's powers_of_tau_kind does not match the kind that this gate expects", str(record.get("powers_of_tau_kind")))
    if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED:
      require_that(facts["raw_sha256"] == facts["prepared_sha256"], f"{set_name}: a Hermez final file is used as downloaded, so its raw and its prepared SHA-256 must be one and the same", json.dumps(facts))
    if (kind, power) in files_in_use:
      first_set_name = files_in_use[(kind, power)]["sets"][0]
      require_that(facts == files_in_use[(kind, power)]["facts"], f"{set_name}: its powers_of_tau facts differ from those of {first_set_name}, which uses the same file")
      files_in_use[(kind, power)]["sets"].append(set_name)
    else:
      files_in_use[(kind, power)] = {"kind": kind, "power": power, "facts": facts, "sets": [set_name]}
  for (kind, power), entry in sorted(files_in_use.items()):
    if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED:
      raw_path = PROJECT_ROOT / "build" / "ptau" / f"powersOfTau28_hez_final_{power:02d}.ptau"
      prepared_path = raw_path
    else:
      raw_path = PROJECT_ROOT / "build" / "ptau" / f"ppot_0080_{power:02d}.ptau"
      prepared_path = PROJECT_ROOT / "build" / "ptau" / f"ppot_0080_{power:02d}_prepared_for_phase2.ptau"
    require_that(raw_path.is_file() and prepared_path.is_file(), "the raw and the prepared powers of tau files must be present in build/ptau", f"{raw_path} {prepared_path}")
    raw_sha256 = toolchain.sha256_hex_of_file(raw_path)
    on_disk = {"raw_blake2b_512": toolchain.blake2b_512_hex_of_file(raw_path), "raw_sha256": raw_sha256, "prepared_sha256": raw_sha256 if prepared_path == raw_path else toolchain.sha256_hex_of_file(prepared_path)}
    for member_name, hash_on_disk in on_disk.items():
      require_that(entry["facts"][member_name] == hash_on_disk, f"the recorded {member_name} of the file of power {power} differs from the file on disk", f"recorded {entry['facts'][member_name]}, on disk {hash_on_disk}")
    lock = lock_entries[raw_path.name]
    require_that(lock["blake2b_512"] == on_disk["raw_blake2b_512"] and lock["sha256"] == on_disk["raw_sha256"] and lock["bytes"] == raw_path.stat().st_size,
                 "DEPENDENCIES.lock.json does not describe the raw powers of tau file on disk", json.dumps(lock))
    for set_name in entry["sets"]:
      provenance_text = (PROJECT_ROOT / "parameters" / set_name / "PROVENANCE.md").read_text()
      for what, required_text in (("the warning", "DEVELOPMENT ONLY, NOT A CEREMONY"), ("the source URL", entry["facts"]["source_url"]), ("the BLAKE2b-512 of the download", entry["facts"]["raw_blake2b_512"]),
                                  ("the SHA-256 of the prepared file", entry["facts"]["prepared_sha256"]), ("the SHA-256 of the constraint file", records[set_name]["r1cs_sha256"])):
        require_that(required_text in provenance_text, f"{set_name}/PROVENANCE.md does not contain {what}", required_text)
    entry.update({"raw_path": raw_path, "prepared_path": prepared_path, "on_disk": on_disk})
  evidence["check_2"] = {"files_in_use": [{"kind": kind, "power": power, "source_url": entry["facts"]["source_url"], "raw_blake2b_512": entry["facts"]["raw_blake2b_512"], "raw_sha256": entry["facts"]["raw_sha256"],
                                          "prepared_sha256": entry["facts"]["prepared_sha256"], "sets_that_use_it": entry["sets"]} for (kind, power), entry in sorted(files_in_use.items())],
                         "recorded_hashes_equal_the_files_on_disk": True, "lock_file_equal": True, "provenance_pages_checked": PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  for (kind, power), entry in sorted(files_in_use.items()):
    print(f"      {'Hermez final' if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED else 'PSE'} power {power}: {entry['raw_path'].name}, BLAKE2b-512 {entry['facts']['raw_blake2b_512'][:16]}..., used by {len(entry['sets'])} set(s) "
          f"({', '.join(entry['sets'])})")
  print(f"      for each of the {len(files_in_use)} files: one record in every set that uses it, the expected source address, and BLAKE2b-512, raw SHA-256 and prepared SHA-256 equal the files on disk, the lock file")
  print("      DEPENDENCIES.lock.json and the PROVENANCE.md of every set that uses it; every record and page says DEVELOPMENT ONLY, NOT A CEREMONY")
  return files_in_use


def make_every_missing_receipt_at_the_same_time(files_in_use: Dict[Tuple[str, int], Dict[str, Any]]) -> None:
  """Checks 3, 4 and 5 read the receipts. The ones that do not exist yet (or all of them, when AZPR_REVERIFY_POWERS_OF_TAU=1) are made here, ALL AT THE SAME TIME: for a first run this is the
  difference between a few hours and a day. When every receipt exists nothing is run."""
  run_again = a_new_verification_was_demanded_by_the_environment()
  receipts = load_the_receipts()
  long_jobs: Dict[str, Callable[[], Any]] = {}
  for (kind, power), entry in sorted(files_in_use.items()):
    if kind != KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE:
      continue
    raw_path = entry["raw_path"]
    if run_again or compute_the_receipt_key_of_a_raw_powers_of_tau_file_for_the_chain_verification(raw_path)["key"] not in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_CHAIN_VERIFICATIONS_OF_RAW_FILES]:
      long_jobs[f"the chain verification of the raw file of power {power}"] = (
        lambda path=raw_path: verify_the_powers_of_tau_chain_or_reuse_the_receipt(path, run_again_even_if_a_receipt_exists=run_again))
    if run_again or compute_the_receipt_key_of_a_prepare_phase_2_reproduction(raw_path)["key"] not in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_PREPARE_PHASE_2_REPRODUCTIONS]:
      long_jobs[f"prepare phase2 again on the raw file of power {power}"] = (
        lambda path=raw_path: reproduce_the_prepared_file_or_reuse_the_receipt(path, run_again_even_if_a_receipt_exists=run_again))
  records = read_the_records_of_all_the_parameter_sets()
  for set_name in NAMES_OF_THE_PARAMETER_SETS_WHOSE_ROUTINE_VERIFICATION_SKIPS_ZKEY_VERIFY:
    r1cs_path, prepared_ptau_path, zkey_path = find_the_three_files_of_the_zkey_verification_of_a_parameter_set(set_name, records[set_name], files_in_use)
    require_that(r1cs_path.is_file(), "the constraint file that check 1 recompiles is not in the scratch folder of this gate", str(r1cs_path))
    if run_again or compute_the_receipt_key_of_a_zkey_verification(r1cs_path, prepared_ptau_path, zkey_path)["key"] not in receipts[SECTION_OF_THE_RECEIPTS_FILE_WITH_THE_ZKEY_VERIFICATIONS]:
      long_jobs[f"zkey verify of {set_name}"] = (
        lambda name=set_name, record=records[set_name], r1cs=r1cs_path, ptau=prepared_ptau_path, zkey=zkey_path: verify_the_proving_key_or_reuse_the_receipt(
          name, str(record["circuit_name"]), r1cs, ptau, zkey, run_again_even_if_a_receipt_exists=run_again))
  if long_jobs:
    print(f"      {len(long_jobs)} receipt(s) are missing and are made now, at the same time (hours): {', '.join(sorted(long_jobs))}")
  run_these_long_jobs_at_the_same_time_and_stop_if_any_of_them_failed(long_jobs)


# ------------------------------------------------------------------------------------------------------------------ check 3
def check_3_the_powers_of_tau_chain_of_every_raw_pse_file_verifies_and_matches_the_public_record(evidence: Dict[str, Any], files_in_use: Dict[Tuple[str, int], Dict[str, Any]]) -> None:
  results_by_power: Dict[str, Any] = {}
  for (kind, power), entry in sorted(files_in_use.items()):
    if kind != KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE:
      continue
    raw_path = entry["raw_path"]
    verification = verify_the_powers_of_tau_chain_or_reuse_the_receipt(raw_path)
    output_text = verification["output_text"]
    require_that(a_chain_verification_reported_success(0, 0, output_text), f"power {power}: the kept output of the verification does not report success")
    contributions = parse_the_contributions_of_a_powers_of_tau_verification_output(output_text)
    require_that(len(contributions) >= 2, f"power {power}: the file must record at least the contribution of ceremony contribution 80 and the beacon", str(len(contributions)))
    require_that(all(item.beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is None for item in contributions[:-1]) and contributions[-1].beacon_hash_hexadecimal_or_none_when_it_is_not_a_beacon is not None,
                 f"power {power}: exactly the last contribution must be a beacon")
    differences = compare_the_ceremony_contribution_80_and_the_beacon_with_the_public_ceremony_record(contributions)
    require_that(not differences, f"power {power}: the file differs from the public ceremony record", json.dumps(differences, indent=1))
    contribution_of_the_ceremony_80 = contributions[-2]  # proven by the comparison above: it is the one with the published response hash, and the beacon directly follows it
    record_the_facts_that_were_checked_against_the_public_record_in_the_receipt(verification["receipt_key"], {
      "contributions_recorded_in_the_file": len(contributions), "number_under_which_the_file_records_ceremony_contribution_80": contribution_of_the_ceremony_80.contribution_number,
      "name_under_which_the_file_records_it": contribution_of_the_ceremony_80.name_of_the_contributor_as_recorded_in_the_file,
      "name_of_the_beacon_as_recorded_in_the_file": contributions[-1].name_of_the_contributor_as_recorded_in_the_file,
      "beacon_iterations_exponent": contributions[-1].beacon_iterations_exponent_or_none_when_it_is_not_a_beacon,
      "public_record_used": "README.md and 0080_carter_response/README.md of github.com/privacy-scaling-explorations/perpetualpowersoftau, copied into gate_c2_10 by hand on 2026-12-15",
      "differences_from_the_public_record": differences})
    results_by_power[str(power)] = {
      "how_the_verification_that_made_the_receipt_was_run": verification["how_the_verification_was_run"], "file": raw_path.name, "contributions_recorded_in_the_file_REPORTED": len(contributions),
      "the_last_one_is_a_beacon": True, "number_under_which_the_file_records_ceremony_contribution_80": contribution_of_the_ceremony_80.contribution_number,
      "name_under_which_the_file_records_it": contribution_of_the_ceremony_80.name_of_the_contributor_as_recorded_in_the_file,
      "name_of_the_beacon_as_recorded_in_the_file": contributions[-1].name_of_the_contributor_as_recorded_in_the_file, "differences_from_the_public_record": differences,
      "receipt_was_reused": verification["receipt_was_reused"], "verification_seconds_of_the_run_that_made_the_receipt": verification["seconds_the_verification_took"],
      "receipt_made_at_utc": verification["verified_at_utc"], "receipt_key": verification["receipt_key"]}
    state = (f"REUSED the receipt made at {verification['verified_at_utc']} (that run took {verification['seconds_the_verification_took']:.0f} s)" if verification["receipt_was_reused"]
             else f"verified now in {verification['seconds_the_verification_took']:.0f} s")
    print(f"      power {power}: snarkjs powersoftau verify of the RAW file {raw_path.name}: Powers of Tau Ok! -- {state}")
    print(f"        the file records {len(contributions)} contributions (REPORTED, not gated); the last is a beacon; the contribution recorded as #{contribution_of_the_ceremony_80.contribution_number} (challenge, response and next challenge")
    print("        hashes) is the published ceremony contribution 80, and the beacon (randao_reveal of slot 7,325,000, 31 iterations) follows it directly")
  evidence["check_3"] = {"raw_files_verified": results_by_power,
                         "how_the_public_record_was_used": "the values copied into this gate by hand on 2026-12-15 from the README of the PSE repository and of its contribution 80; never fetched by this gate"}
  print("      all equal the public ceremony record copied into this gate")
  print("      REPORTED: this is weaker than a published hash of each file -- see this gate's header: a forger could copy those published values; the first download of each file is trusted on first use")


# ------------------------------------------------------------------------------------------------------------------ check 4
def check_4_the_prepared_files_are_what_prepare_phase_2_makes_of_the_verified_files_and_the_hermez_hash_is_the_published_one(evidence: Dict[str, Any], files_in_use: Dict[Tuple[str, int], Dict[str, Any]]) -> None:
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  reproductions_by_power: Dict[str, Any] = {}
  for (kind, power), entry in sorted(files_in_use.items()):
    if kind != KIND_OF_A_PSE_PERPETUAL_POWERS_OF_TAU_FILE_THAT_IS_PREPARED_FOR_PHASE_2_HERE:
      continue
    reproduction = reproduce_the_prepared_file_or_reuse_the_receipt(entry["raw_path"])
    receipt = reproduction["receipt"]
    differences = list_the_differences_of_a_prepare_phase_2_reproduction_receipt(receipt, entry["on_disk"]["raw_sha256"], entry["facts"]["prepared_sha256"], entry["on_disk"]["prepared_sha256"],
                                                                                   snarkjs_version, snarkjs_script_hash)
    require_that(not differences, f"power {power}: the receipt of `prepare phase2` run again does not agree with the records and the files", json.dumps(differences, indent=1))
    reproductions_by_power[str(power)] = {"raw_file_sha256": receipt["raw_file_sha256"], "reproduced_prepared_file_sha256": receipt["reproduced_prepared_file_sha256"],
                                          "equals_the_prepared_file_of_the_records_and_the_one_on_disk": True, "how_the_reproduction_was_run": receipt["how_the_reproduction_was_run"],
                                          "seconds_the_reproduction_took": receipt["seconds_the_reproduction_took"], "receipt_was_reused": reproduction["receipt_was_reused"], "receipt_made_at_utc": receipt["made_at_utc"]}
    print(f"      power {power}: `snarkjs powersoftau prepare phase2` run again on the verified raw file made a file with SHA-256 {receipt['reproduced_prepared_file_sha256'][:16]}..., which is the prepared file of the records "
          f"and the file on disk ({'receipt REUSED' if reproduction['receipt_was_reused'] else 'run now'}; {receipt['seconds_the_reproduction_took']:.0f} s)")
  entries_of_hermez = [entry for (kind, _power), entry in files_in_use.items() if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED]
  require_that(len(entries_of_hermez) == 1 and entries_of_hermez[0]["power"] == 21 and entries_of_hermez[0]["raw_path"].name == NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21,
               "exactly one Hermez final file (power 21) is expected to be in use", str([entry["raw_path"].name for entry in entries_of_hermez]))
  hermez = entries_of_hermez[0]
  readme_text = (SNARKJS_PACKAGE_DIRECTORY / "README.md").read_text(encoding="utf-8")
  hermez_differences = list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(hermez["on_disk"]["raw_blake2b_512"], PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21,
                                                                                                           readme_text, NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21)
  require_that(not hermez_differences, "the Hermez file is not the one that the README of snarkjs lists", json.dumps(hermez_differences, indent=1))
  require_that(hermez["facts"]["raw_blake2b_512"] == PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21, "the recorded BLAKE2b-512 of the Hermez file is not the published one", hermez["facts"]["raw_blake2b_512"])
  evidence["check_4"] = {"prepare_phase2_run_again_by_power": reproductions_by_power,
                         "hermez_final_file_of_power_21": {"file": NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21, "blake2b_512_of_the_file_on_disk": hermez["on_disk"]["raw_blake2b_512"],
                                                           "blake2b_512_copied_into_this_gate_by_hand_from_the_snarkjs_readme": PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21,
                                                           "the_row_of_the_installed_readme_equals_it": True, "the_record_equals_it": True, "snarkjs_version_of_the_readme": snarkjs_version}}
  print(f"      Hermez final power 21: the BLAKE2b-512 of the file ({hermez['on_disk']['raw_blake2b_512'][:16]}...) equals the value that the README of snarkjs {snarkjs_version} lists for {NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21}")
  print("      (copied into this gate by hand on 2026-12-19 and equal to the row of the installed README), and equals the record: a hash that a third party publishes")
  print("      REPORTED: the contribution chain inside the Hermez file is NOT verified by this gate (a very long job), and no comparison with the public record of its ceremony is made")


# ------------------------------------------------------------------------------------------------------------------ check 5
def check_5_the_zkey_verification_of_the_set_whose_routine_run_skips_it(evidence: Dict[str, Any], files_in_use: Dict[Tuple[str, int], Dict[str, Any]]) -> None:
  snarkjs_version, snarkjs_script_hash = read_the_installed_snarkjs_version_and_the_hash_of_its_command_line_script()
  records = read_the_records_of_all_the_parameter_sets()
  results_by_set: Dict[str, Any] = {}
  for set_name in NAMES_OF_THE_PARAMETER_SETS_WHOSE_ROUTINE_VERIFICATION_SKIPS_ZKEY_VERIFY:
    record = records[set_name]
    r1cs_path, prepared_ptau_path, zkey_path = find_the_three_files_of_the_zkey_verification_of_a_parameter_set(set_name, record, files_in_use)
    require_that(r1cs_path.is_file() and prepared_ptau_path.is_file() and zkey_path.is_file(), "the three files of the zkey verification must be present", f"{r1cs_path} {prepared_ptau_path} {zkey_path}")
    expected_hashes = {"constraint file": record["r1cs_sha256"], "powers of tau file": record["powers_of_tau"]["prepared_sha256"], "proving key": record["installed_files_sha256"][f"{record['circuit_name']}.zkey"]}
    for description, path in (("constraint file", r1cs_path), ("powers of tau file", prepared_ptau_path), ("proving key", zkey_path)):
      require_that(toolchain.sha256_hex_of_file(path) == expected_hashes[description], f"{set_name}: the {description} on disk is not the recorded one", str(path))
    verification = verify_the_proving_key_or_reuse_the_receipt(set_name, str(record["circuit_name"]), r1cs_path, prepared_ptau_path, zkey_path)
    receipt = verification["receipt"]
    differences = list_the_differences_of_a_zkey_verification_receipt(receipt, expected_hashes["constraint file"], expected_hashes["powers of tau file"], expected_hashes["proving key"], snarkjs_version, snarkjs_script_hash)
    require_that(not differences, f"{set_name}: the receipt of `zkey verify` does not agree with the records", json.dumps(differences, indent=1))
    results_by_set[set_name] = {"constraint_file_sha256": receipt["constraint_file_sha256"], "powers_of_tau_file_sha256": receipt["powers_of_tau_file_sha256"], "proving_key_sha256": receipt["proving_key_sha256"],
                                "contributions_listed_by_the_verification": read_the_phase_2_contributions_that_a_zkey_verification_lists(receipt["verification_output_text"]),
                                "how_the_verification_was_run": receipt["how_the_verification_was_run"], "seconds_the_verification_took": receipt["seconds_the_verification_took"],
                                "receipt_was_reused": verification["receipt_was_reused"], "receipt_made_at_utc": receipt["verified_at_utc"]}
    print(f"      {set_name}: `snarkjs zkey verify` of the recorded constraint file, powers of tau file and proving key reported ZKey Ok! and lists exactly one phase-2 contribution, "
          f"{NAME_OF_THE_ONE_LOCAL_PHASE_2_CONTRIBUTION_THAT_EVERY_PROVING_KEY_CARRIES!r} ({'receipt REUSED' if verification['receipt_was_reused'] else 'run now'}; that run took {receipt['seconds_the_verification_took']:.0f} s)")
  evidence["check_5"] = {"zkey_verifications_by_set": results_by_set}


# ------------------------------------------------------------------------------------------------------------------ check 6 (the teeth of the new comparisons; the teeth of the chain verification are in the function below it)
def check_the_prepare_phase_2_reproduction_and_the_new_comparisons_have_teeth(small_powers_of_tau_file_with_a_beacon: Path, damaged_copy_of_that_file: Path) -> Dict[str, Any]:
  """(1) `prepare phase2` is deterministic on the small file (two runs, one file) and a damaged copy gives another file or none; (2) the comparison functions of checks 4 and 5 report each planted
  change and nothing else (they are pure functions of their arguments, so the planted values are built here)."""
  hashes_of_the_prepared_files: Dict[str, str] = {}
  for label, source_path in (("first run on the clean file", small_powers_of_tau_file_with_a_beacon), ("second run on the clean file", small_powers_of_tau_file_with_a_beacon),
                             ("run on the damaged copy", damaged_copy_of_that_file)):
    output_path = SCRATCH_DIRECTORY / f"small_prepared_{label.replace(' ', '_')}.ptau"
    result = toolchain.run_snarkjs_under_guardrails(["powersoftau", "prepare", "phase2", str(source_path), str(output_path)], "c2_10_synthetic_prepare_phase2", wall_clock_timeout_seconds=600.0)
    made_a_file = result.exit_code_of_the_guard == 0 and result.exit_code_of_the_command == 0 and output_path.is_file()
    if label != "run on the damaged copy":
      require_that(made_a_file, f"prepare phase2 of the small file must make a file ({label})", result.read_captured_standard_error_text()[-600:])
    hashes_of_the_prepared_files[label] = toolchain.sha256_hex_of_file(output_path) if made_a_file else "(no file)"
  require_that(hashes_of_the_prepared_files["first run on the clean file"] == hashes_of_the_prepared_files["second run on the clean file"],
               "prepare phase2 must give one and the same file from one and the same input (the reproduction of check 4 rests on that)", json.dumps(hashes_of_the_prepared_files))
  require_that(hashes_of_the_prepared_files["run on the damaged copy"] != hashes_of_the_prepared_files["first run on the clean file"],
               "prepare phase2 of the damaged copy gave the same file as that of the clean file (the reproduction would not notice a damaged raw file)", json.dumps(hashes_of_the_prepared_files))
  expected = {"raw": "1" * 64, "prepared_in_the_records": "2" * 64, "prepared_on_disk": "2" * 64, "version": "0.8.0", "script": "3" * 64}
  good_reproduction_receipt = {"raw_file_sha256": expected["raw"], "reproduced_prepared_file_sha256": expected["prepared_in_the_records"], "snarkjs_version": expected["version"], "snarkjs_command_line_script_sha256": expected["script"]}

  def differences_of_a_reproduction(changes_of_the_receipt: Dict[str, str], sha256_of_the_prepared_file_on_disk: str = expected["prepared_on_disk"]) -> List[str]:
    return list_the_differences_of_a_prepare_phase_2_reproduction_receipt({**good_reproduction_receipt, **changes_of_the_receipt}, expected["raw"], expected["prepared_in_the_records"], sha256_of_the_prepared_file_on_disk,
                                                                          expected["version"], expected["script"])
  require_that(differences_of_a_reproduction({}) == [], "a reproduction receipt that is exactly as expected must give no difference (positive control)")
  reproduction_cases = {
    "the receipt is of another raw file": (differences_of_a_reproduction({"raw_file_sha256": "9" * 64}), 1, "another raw file"),
    "another snarkjs version": (differences_of_a_reproduction({"snarkjs_version": "0.7.9"}), 1, "another snarkjs version"),
    "another snarkjs command line script": (differences_of_a_reproduction({"snarkjs_command_line_script_sha256": "9" * 64}), 1, "another snarkjs command line script"),
    "prepare phase2 made another file than the records and the disk name": (differences_of_a_reproduction({"reproduced_prepared_file_sha256": "8" * 64}), 2, "another SHA-256"),
    "the prepared file on disk is another file than the reproduced one": (differences_of_a_reproduction({}, "7" * 64), 1, "prepared file on disk"),
  }
  good_output_text_of_a_zkey_verification = ("[INFO]  snarkJS: Circuit Hash: \n[INFO]  snarkJS: contribution #1 " + NAME_OF_THE_ONE_LOCAL_PHASE_2_CONTRIBUTION_THAT_EVERY_PROVING_KEY_CARRIES + ":\n"
                                              "[INFO]  snarkJS: ZKey Ok!\n")
  good_zkey_receipt = {"constraint_file_sha256": "4" * 64, "powers_of_tau_file_sha256": "5" * 64, "proving_key_sha256": "6" * 64, "snarkjs_version": expected["version"],
                       "snarkjs_command_line_script_sha256": expected["script"], "verification_output_text": good_output_text_of_a_zkey_verification}

  def differences_of_a_zkey_verification(changes_of_the_receipt: Dict[str, str]) -> List[str]:
    return list_the_differences_of_a_zkey_verification_receipt({**good_zkey_receipt, **changes_of_the_receipt}, "4" * 64, "5" * 64, "6" * 64, expected["version"], expected["script"])
  require_that(differences_of_a_zkey_verification({}) == [], "a zkey verification receipt that is exactly as expected must give no difference (positive control)")
  zkey_cases = {
    "the receipt is of another constraint file": (differences_of_a_zkey_verification({"constraint_file_sha256": "9" * 64}), 1, "another constraint file"),
    "the receipt is of another powers of tau file": (differences_of_a_zkey_verification({"powers_of_tau_file_sha256": "9" * 64}), 1, "another powers of tau file"),
    "the receipt is of another proving key": (differences_of_a_zkey_verification({"proving_key_sha256": "9" * 64}), 1, "another proving key"),
    "another snarkjs version (zkey)": (differences_of_a_zkey_verification({"snarkjs_version": "0.7.9"}), 1, "another snarkjs version"),
    "the output does not say ZKey Ok!": (differences_of_a_zkey_verification({"verification_output_text": good_output_text_of_a_zkey_verification.replace("ZKey Ok!", "ZKey NOT Ok")}), 1, "does not say ZKey Ok!"),
    "a second phase-2 contribution is listed": (differences_of_a_zkey_verification({"verification_output_text": good_output_text_of_a_zkey_verification + "[INFO]  snarkJS: contribution #2 somebody else:\n"}), 1, "exactly one phase-2 contribution"),
    "the one contribution has another name": (differences_of_a_zkey_verification({"verification_output_text": good_output_text_of_a_zkey_verification.replace("DEV ONLY single", "another")}), 1, "exactly one phase-2 contribution"),
    "no contribution is listed": (differences_of_a_zkey_verification({"verification_output_text": "[INFO]  snarkJS: ZKey Ok!\n"}), 1, "exactly one phase-2 contribution"),
  }
  published = PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21
  name = NAME_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21
  readme_row = f"|   21   |     2M        | [{name}](https://example.invalid/{name})  | {published} |\n"
  changed = ("0" if published[0] != "0" else "1") + published[1:]
  require_that(list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(published, published, readme_row, name) == [], "the published hash, the copy in this gate and the README row agree: no difference (positive control)")
  hermez_cases = {
    "the README lists another hash than the copy in this gate": (list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(published, published, readme_row.replace(published, changed), name), 1,
                                                                 "lists another BLAKE2b-512"),
    "the README has no row for the file": (list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(published, published, readme_row.replace(name, "another_file.ptau"), name), 1, "has no row"),
    "the file has another BLAKE2b-512 than the published one": (list_the_differences_between_a_blake2b_512_and_the_hash_that_a_third_party_publishes(changed, published, readme_row, name), 1, "differs from the published one"),
  }
  reported: Dict[str, List[str]] = {}
  for group_name, cases in (("the reproduction receipt of check 4", reproduction_cases), ("the zkey verification receipt of check 5", zkey_cases), ("the hash of the Hermez file in check 4", hermez_cases)):
    for description, (differences, expected_number_of_differences, expected_fragment) in cases.items():
      require_that(len(differences) == expected_number_of_differences and all(expected_fragment in difference for difference in differences),
                   f"{group_name}: the planted change `{description}` must give exactly {expected_number_of_differences} difference(s) that say `{expected_fragment}`", json.dumps(differences, indent=1))
      reported[f"{group_name}: {description}"] = differences
  return {"prepare_phase2_sha256_of_the_small_file_by_run": hashes_of_the_prepared_files, "differences_reported_for_each_planted_change": reported}


# ------------------------------------------------------------------------------------------------------------------ check 6 (the teeth of the chain verification and of the comparison with the public record)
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


def check_6_the_verification_and_the_comparisons_have_teeth(evidence: Dict[str, Any]) -> None:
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
  evidence_of_the_teeth_of_checks_4_and_5 = check_the_prepare_phase_2_reproduction_and_the_new_comparisons_have_teeth(with_beacon, damaged_path)
  evidence["check_6"] = {"small_file_contributions": [item._asdict() for item in contributions], "differences_when_the_small_file_is_compared_with_the_public_record": differences,
                         "differences_reported_for_constructed_lists_with_one_published_value_changed": differences_found_in_constructed_lists,
                         "damaged_copy_guard_exit_code": damaged.exit_code_of_the_guard, "damaged_copy_command_exit_code": damaged.exit_code_of_the_command,
                         "prepare_phase2_and_the_comparisons_of_checks_4_and_5": evidence_of_the_teeth_of_checks_4_and_5}
  print("      small file made here (power 4: two contributions and a beacon): verify reports OK; the parser reads 3 contributions, their names, the beacon hash and iterations (10), and a chain of hashes that links up;")
  print("      compared with the public record the small file is reported as different (no contribution has the published response hash of ceremony contribution 80; its beacon has another hash,")
  print("      another number of iterations and another challenge);")
  print(f"      constructed lists (61 people, ceremony contribution 80, the beacon): exactly the published values give no difference, and each of {len(differences_found_in_constructed_lists)} single changes (the contribution")
  print("      of ceremony 80 missing or twice, each of its three hashes, a beacon where there is none, the beacon hash, its iterations, its challenge, another contribution in between) is reported;")
  print("      a copy of the small file with one byte damaged is NOT reported OK")
  print("      `prepare phase2` of the small file twice gives one and the same file, and of the damaged copy another file or none; the comparisons of check 4 (the reproduction receipt and the Hermez hash) and of")
  print("      check 5 (the zkey verification receipt) report each planted change (file, snarkjs code, output, contribution, hash, README row) and are silent on the good values")
  shutil.rmtree(SCRATCH_DIRECTORY)


# ------------------------------------------------------------------------------------------------------------------ check 7
def check_7_what_is_not_established_is_written_down(evidence: Dict[str, Any]) -> None:
  not_established = [
    "No third party publishes a hash for the prepared per-power files of the PSE Perpetual Powers of Tau (README read 2026-12-15): the BLAKE2b-512 pinned here for each PSE file was recorded at this project's first download (trusted on first use).",
    "The comparison with contribution 80 and the beacon of the public record shows that each PSE file claims to descend from them; whoever could build a whole new chain could copy those published values.",
    "The chain inside the Hermez final file of power 21 is NOT verified by this gate, and it is not compared with the public record of its ceremony: only its BLAKE2b-512 equals the value that the README of snarkjs lists for it (a hash that a third party publishes, copied here by hand).",
    "The receipts of checks 3, 4 and 5 are the kept results of runs of snarkjs on exactly the files, the snarkjs code and the arguments that their keys name; this gate re-reads and re-judges them on every run and runs snarkjs again only when a key changes. A receipt shows that a run happened on this project's machine; it is not an independent confirmation.",
    "Phase 2 is ONE local contribution with throwaway entropy that nobody recorded: not a ceremony; anyone who knew that entropy could forge proofs. Release 0.1.0 must not protect anything with these keys.",
    "Nothing here proves that the circuits are sound (gates C2.1, C2.2, C2.8 and the planned independent review in Phase 9 address that) -- only where the parameter files came from and that they belong together."]
  evidence["check_7_not_established"] = not_established
  for item in not_established:
    print(f"      REPORTED: {item}")


# ------------------------------------------------------------------------------------------------------------------ check 8
PHRASES_THAT_THE_PAGE_OF_A_PSE_SET_MUST_CONTAIN = (
  ("the warning", "DEVELOPMENT ONLY, NOT A CEREMONY"), ("that no hash is published for the file", "publishes NO hash for this file"), ("that the first download is trusted on first use", "trusted on first use"),
  ("the chain verification result", "`Powers of Tau Ok!`"), ("that the prepared file is what prepare phase2 makes of the verified raw file", "is exactly what `snarkjs powersoftau prepare phase2` makes of the raw file"),
  ("what the comparison with the public record does not show", "provenance, not authentication"))
PHRASES_THAT_THE_PAGE_OF_A_HERMEZ_SET_MUST_CONTAIN = (
  ("the warning", "DEVELOPMENT ONLY, NOT A CEREMONY"), ("that the README of snarkjs lists the hash of the file", "The snarkjs README lists the BLAKE2b-512 of this file"),
  ("that the chain of the file was not verified", "NOT done in this checkout: `snarkjs powersoftau verify` of this file"), ("the published hash", PUBLISHED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21))


def check_8_the_provenance_pages_tell_the_reader_what_was_and_was_not_verified(evidence: Dict[str, Any]) -> None:
  """Runs AFTER checks 3 and 4 on purpose: the pages quote the receipts, and those checks are what create the receipts' facts on a first run."""
  sys.path.insert(0, str(PROJECT_ROOT / "tools"))
  import build_circuit_parameters  # noqa: E402 -- the one place that renders the pages
  stale_pages: List[str] = []
  for set_name in PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS:
    record = json.loads((PROJECT_ROOT / "parameters" / set_name / "parameter_files_record.json").read_text())
    page_text = (PROJECT_ROOT / "parameters" / set_name / "PROVENANCE.md").read_text()
    if page_text != build_circuit_parameters.render_provenance_text(record):
      stale_pages.append(set_name)
    # hand-written: what a reader must be able to find on every page, whatever the renderer does
    kind, _power = POWERS_OF_TAU_FILE_OF_EACH_PARAMETER_SET[set_name]
    phrases = PHRASES_THAT_THE_PAGE_OF_A_HERMEZ_SET_MUST_CONTAIN if kind == KIND_OF_A_HERMEZ_FINAL_POWERS_OF_TAU_FILE_USED_AS_DOWNLOADED else PHRASES_THAT_THE_PAGE_OF_A_PSE_SET_MUST_CONTAIN
    for what, required_text in phrases:
      require_that(required_text in page_text, f"{set_name}/PROVENANCE.md does not contain {what}", required_text)
  require_that(not stale_pages, "a PROVENANCE.md page differs from what tools/build_circuit_parameters.py renders from its record and the receipts (run `.venv312/bin/python tools/regenerate_provenance_pages.py`)", str(stale_pages))
  evidence["check_8"] = {"pages_equal_what_the_renderer_makes_from_the_record_and_the_receipts": PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS}
  print(f"      all {len(PARAMETER_SET_DIRECTORY_NAMES_THAT_THIS_GATE_COVERS)} PROVENANCE.md pages equal what the renderer makes from their records and the receipts, and say: development only; for a PSE set: no published hash for the file")
  print("      (first download trusted on first use), the result of the chain verification, that the prepared file is what `prepare phase2` makes of the verified raw file, and that the comparison with the public")
  print("      record is provenance and not authentication; for the Hermez set: that the snarkjs README lists the hash, and that the chain of the file was not verified")


def main():
  check_count = 8
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_10_parameter_provenance_of_the_proving_keys_and_their_powers_of_tau"}
  print_check_banner(1, check_count, "the parameter verification tool passes for every parameter set (eight sets)")
  started = time.monotonic()
  check_1_the_parameter_verification_tool_passes_for_every_parameter_set(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(2, check_count, "one set of facts in the records, the lock file, the PROVENANCE pages and the files on disk, for each powers of tau file in use")
  started = time.monotonic()
  files_in_use = check_2_one_set_of_facts_everywhere(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(3, check_count, "the powers of tau chain of every raw PSE file verifies and its last contribution and beacon equal the public ceremony record")
  started = time.monotonic()
  make_every_missing_receipt_at_the_same_time(files_in_use)
  check_3_the_powers_of_tau_chain_of_every_raw_pse_file_verifies_and_matches_the_public_record(evidence, files_in_use)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(4, check_count, "every prepared PSE file is what `prepare phase2` makes of its verified raw file; the Hermez file has the hash that the snarkjs README lists")
  started = time.monotonic()
  check_4_the_prepared_files_are_what_prepare_phase_2_makes_of_the_verified_files_and_the_hermez_hash_is_the_published_one(evidence, files_in_use)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(5, check_count, "`zkey verify` of the Level B P-256 set (its routine run skips it): the receipt says ZKey Ok! and one development contribution")
  started = time.monotonic()
  check_5_the_zkey_verification_of_the_set_whose_routine_run_skips_it(evidence, files_in_use)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(6, check_count, "the verification and the comparisons have teeth (a small file made here, a damaged copy, planted changes)")
  started = time.monotonic()
  check_6_the_verification_and_the_comparisons_have_teeth(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  print_check_banner(7, check_count, "what is not established is written down")
  check_7_what_is_not_established_is_written_down(evidence)
  print("      PASS")
  print_check_banner(8, check_count, "the PROVENANCE pages tell the reader what was and was not verified (and are not stale)")
  started = time.monotonic()
  check_8_the_provenance_pages_tell_the_reader_what_was_and_was_not_verified(evidence)
  print(f"      PASS ({time.monotonic() - started:.0f} s)")
  artifact_path = toolchain.write_evidence_json("phase_c2_10_parameter_provenance", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 PARAMETER PROVENANCE (C2.10) CHECKS PASS ===")


if __name__ == "__main__":
  main()
