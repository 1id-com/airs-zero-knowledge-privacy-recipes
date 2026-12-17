"""Helpers shared by the Phase 7 gates (C7.x, the worked compositions R9 to R15): they build the test worlds the compositions need and call the REAL public functions of the Python and the JavaScript
libraries (the second through small Node programs); they never re-implement any part of the component under test (methodology rule: never bypass the component in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import hashlib
import json
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence, Tuple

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


# ------------------------------------------------------------------------------------------------------------------------------------------ a call that is held inside the critical section of a module

def make_a_text_that_waits_when_a_set_or_a_dictionary_first_asks_for_its_hash(text: str) -> Tuple[str, threading.Event, threading.Event]:
  """Returns (the text, the event that says that something asked for the hash, the event that lets the asker go).

  The text is a `str` (a subclass of it): it is equal to `text`, has the hash of `text`, passes `isinstance(value, str)` and is in every other way the text. The FIRST time that its hash is asked for (a
  test `text in some_set`, a dictionary lookup) it sets the first event and waits until the gate sets the second event (for 120 seconds at most); every later request is answered at once. A module that
  holds a lock while it looks the text up in its own registry is therefore held INSIDE the lock for as long as the gate wishes, which makes a race deterministic (a probabilistic row with several
  threads missed a mint without its lock once, ENVIRONMENT T49 (ae)). It uses only what a caller may hand over: nothing of the module is replaced or read."""
  something_asked_for_the_hash = threading.Event()
  let_the_asker_go = threading.Event()
  requests_for_the_hash_so_far: List[bool] = []

  class TextThatWaitsWhenItsHashIsFirstAskedFor(str):
    def __hash__(self) -> int:
      if not requests_for_the_hash_so_far:
        requests_for_the_hash_so_far.append(True)
        something_asked_for_the_hash.set()
        let_the_asker_go.wait(timeout=120)
      return str.__hash__(self)

  return TextThatWaitsWhenItsHashIsFirstAskedFor(text), something_asked_for_the_hash, let_the_asker_go


def run_two_calls_so_that_the_second_call_starts_while_the_first_call_is_held_inside_its_critical_section(
    first_call: Callable[[], Any], second_call: Callable[[], Any], the_first_call_is_inside: threading.Event, let_the_first_call_go: threading.Event,
    seconds_to_give_the_second_call_while_the_first_is_held: float = 3.0) -> Tuple[Any, Any, bool]:
  """Starts `first_call` in a thread and waits until it is inside (`the_first_call_is_inside`, set by the text of make_a_text_that_waits_when_a_set_or_a_dictionary_first_asks_for_its_hash), starts
  `second_call` in another thread and gives it `seconds_to_give_the_second_call_while_the_first_is_held` seconds, then lets the first call go and waits for both.

  Returns (the result of the first call, the result of the second call, True when the second call was STILL RUNNING at the end of those seconds). That last value is what a lock does to a second caller:
  it waits. A module without the lock lets the second call finish while the first is held. An exception of a call is returned in the place of its result (the gate reads it); a call that does not
  end within 180 seconds after the release is an AssertionError."""
  results: List[Any] = [None, None]

  def run_one_call(position: int, call: Callable[[], Any]) -> None:
    try:
      results[position] = call()
    except BaseException as problem_in_the_call:  # noqa: BLE001  (returned to the gate, which says it)
      results[position] = problem_in_the_call

  first_thread = threading.Thread(target=run_one_call, args=(0, first_call), daemon=True)
  second_thread = threading.Thread(target=run_one_call, args=(1, second_call), daemon=True)
  try:
    first_thread.start()
    if not the_first_call_is_inside.wait(timeout=120):
      raise AssertionError("the first call did not reach the point at which it is held (nothing asked for the hash of the text within 120 seconds)")
    second_thread.start()
    second_thread.join(timeout=seconds_to_give_the_second_call_while_the_first_is_held)
    the_second_call_was_still_running = second_thread.is_alive()
  finally:
    let_the_first_call_go.set()
  first_thread.join(timeout=180)
  second_thread.join(timeout=180)
  if first_thread.is_alive() or second_thread.is_alive():
    raise AssertionError("a call did not end within 180 seconds after the first call was let go")
  return results[0], results[1], the_second_call_was_still_running


# ------------------------------------------------------------------------------------------------------------------------------------------ a stress row: many calls at once

def run_calls_in_threads_that_start_together_while_the_interpreter_switches_threads_every_microsecond(
    calls: Sequence[Callable[[], Any]], seconds_to_wait_for_the_threads_to_end: float = 300.0) -> Tuple[List[Any], List[BaseException]]:
  """A STRESS ROW helper (ENVIRONMENT T49 (al)) for a "Thread-safe" claim whose critical section has no hook that a caller can hold it at (the module takes plain data and nothing of the caller runs
  while it holds the lock). Every call runs in a thread of its own; the threads wait at a barrier and start together; the interpreter is asked to switch threads every microsecond (sys.setswitchinterval)
  and is put back afterwards, so that two calls that are inside a critical section without its lock interleave. IT IS PROBABILISTIC IN PRINCIPLE: a module that has its lock never fails it, a module without
  the lock fails it when two calls interleave, and the gate that uses it says how often that was seen (measured when the row was written).

  Returns (the results of the calls in the order of the calls, the exceptions that calls raised: a call that raised has None as its result). A thread that does not end within the given seconds is an
  AssertionError."""
  barrier_at_which_the_threads_start_together = threading.Barrier(len(calls))
  results: List[Any] = [None] * len(calls)
  problems_raised_by_calls: List[BaseException] = []

  def run_one_call(position: int) -> None:
    try:
      barrier_at_which_the_threads_start_together.wait(timeout=60)
      results[position] = calls[position]()
    except BaseException as problem_in_the_call:  # noqa: BLE001  (returned to the gate, which says it)
      problems_raised_by_calls.append(problem_in_the_call)

  threads = [threading.Thread(target=run_one_call, args=(position,), daemon=True) for position in range(len(calls))]
  switch_interval_before_the_row = sys.getswitchinterval()
  sys.setswitchinterval(1e-6)
  try:
    for one_thread in threads:
      one_thread.start()
    for one_thread in threads:
      one_thread.join(timeout=seconds_to_wait_for_the_threads_to_end)
  finally:
    sys.setswitchinterval(switch_interval_before_the_row)
  if any(one_thread.is_alive() for one_thread in threads):
    raise AssertionError(f"a thread of the stress row did not end within {seconds_to_wait_for_the_threads_to_end} seconds")
  return results, problems_raised_by_calls
