"""Helpers shared by the Phase 7 gates (C7.x, the worked compositions R9 to R15): they build the test worlds the compositions need and call the REAL public functions of the Python and the JavaScript
libraries (the second through small Node programs); they never re-implement any part of the component under test (methodology rule: never bypass the component in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal  # noqa: E402
from phase2_test_world_builder import (TEST_WORLD_CACHE_DIRECTORY, TestWorld, derive_test_publisher_signing_seed_hexadecimal, derive_test_secret_from_seed_text_and_index,  # noqa: E402
                                       test_world_from_json_object, test_world_to_json_object)

PHASE_7_WORLD_CLOCK_UNIX_SECONDS = 1_800_000_000  # the clock of the publishers and the verifiers of the Phase 7 worlds (a fixed time, so that every run is the same)


def oracle_composition_challenge_wire_text(composition_name: str, fresh_challenge_wire_text: str, message_octets: bytes) -> str:
  """The challenge that covers the message of a composition, written HERE from its documented definition (DECISIONS F57; the module text of the library's function says the same) and not taken from
  the library: the first 31 octets of SHA-256("airs-zkpr-v1/composition-challenge/" || name (ASCII) || 0x00 || the fresh challenge (32 octets, big-endian) || SHA-256(message)), read big-endian, written
  as "0x" and 64 lowercase hexadecimal digits."""
  assert fresh_challenge_wire_text.startswith("0x") and len(fresh_challenge_wire_text) == 66
  fresh_challenge_integer = int(fresh_challenge_wire_text[2:], 16)
  digest = hashlib.sha256(b"airs-zkpr-v1/composition-challenge/" + composition_name.encode("ascii") + b"\x00" + fresh_challenge_integer.to_bytes(32, "big") + hashlib.sha256(message_octets).digest()).digest()
  return "0x" + format(int.from_bytes(digest[:31], "big"), "064x")


def derive_the_test_secrets_of_a_group_of_people(seed_text: str, number_of_people: int) -> List[int]:
  """The secrets of `number_of_people` test people named by a seed text (TEST DATA: anyone can recompute them). The same seed text and index always give the same secret, so two lists can
  hold the same person by taking the same index from the same seed text."""
  return [derive_test_secret_from_seed_text_and_index(seed_text, index) for index in range(number_of_people)]


def load_or_build_a_world_from_given_secrets(world_name: str, secrets_by_position: Sequence[int], list_name: str, list_version: int, issued_at: int, publisher_seed_text: str,
                                             tree_depth: int = 20) -> TestWorld:
  """Like phase2_test_world_builder.load_or_build_test_world, but the members are the GIVEN secrets (so one person can be on two lists, as the roles of R12 need). The cache file name
  contains a digest of the secrets and of the publisher seed text, so a world is reused only when it is exactly the requested one."""
  TEST_WORLD_CACHE_DIRECTORY.mkdir(parents=True, exist_ok=True)
  digest_of_the_request = hashlib.sha256(json.dumps([list(secrets_by_position), list_name, list_version, issued_at, publisher_seed_text, tree_depth]).encode("utf-8")).hexdigest()[:20]
  cache_path = TEST_WORLD_CACHE_DIRECTORY / f"phase7__{world_name}__members_{len(secrets_by_position)}__request_{digest_of_the_request}.json"
  if cache_path.is_file():
    return test_world_from_json_object(json.loads(cache_path.read_text(encoding="utf-8")))
  entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret)) for secret in secrets_by_position]
  published_list = PublishedList(list_name, list_version, entries)
  tree = published_list.build_merkle_tree(tree_depth)
  signing_seed = derive_test_publisher_signing_seed_hexadecimal(publisher_seed_text)
  record = create_signed_root_record(signing_seed, list_name, list_version, published_list.number_of_live_entries, issued_at, tree_depth, tree.root)
  world = TestWorld(world_name, list_name, list_version, tree_depth, issued_at, tuple(secrets_by_position), render_published_list_text(published_list), record, signing_seed,
                    derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed))
  temporary_path = cache_path.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(test_world_to_json_object(world), indent=1), encoding="utf-8")
  temporary_path.replace(cache_path)
  return world


def make_the_world_of_the_approvers_with_two_roles(number_of_people_of_each_role: int = 100, number_of_people_who_hold_both_roles: int = 10) -> Tuple[TestWorld, TestWorld]:
  """The finance list and the security list of R12 (draft Section 5.12). The first `number_of_people_who_hold_both_roles` secrets of the security list are the LAST ones of the finance list
  (so those people are on both lists and their nickname for one action is the same on both). Everybody else is on one list only."""
  finance_secrets = derive_the_test_secrets_of_a_group_of_people("phase7-r12-finance", number_of_people_of_each_role)
  security_only_secrets = derive_the_test_secrets_of_a_group_of_people("phase7-r12-security", number_of_people_of_each_role - number_of_people_who_hold_both_roles)
  security_secrets = finance_secrets[number_of_people_of_each_role - number_of_people_who_hold_both_roles:] + security_only_secrets
  finance_world = load_or_build_a_world_from_given_secrets("r12_finance", finance_secrets, "r12-finance-approvers", 1, PHASE_7_WORLD_CLOCK_UNIX_SECONDS - 3600, "phase7-r12-publisher")
  security_world = load_or_build_a_world_from_given_secrets("r12_security", security_secrets, "r12-security-approvers", 1, PHASE_7_WORLD_CLOCK_UNIX_SECONDS - 3600, "phase7-r12-publisher")
  return finance_world, security_world
