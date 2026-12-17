"""Tests the LIVE reference service (a sandbox) from outside, the way a developer's program meets it: over HTTPS, with the library's own clients, pinned to the service's public keys.

What it proves about a deployment that the local gate C4.6 cannot: that DNS, TLS, the site's nginx, the system service and the Python and `cryptography` versions of the server really give the service
that the gate tested. It reads; it adds one test agent to the agent list; it registers (once) a test shop's key and posts one mark that it withdraws again. It never prints a secret (the agent's
secret and the shop's private key are made here, used and not shown; the shop's key is kept in an owner-only file below build/ so that the same test shop is used on the next run).

Steps, each printed with PASS:
  1. the landing page (a static file of the site) and the health path (an answer of the service through nginx, with the Strict-Transport-Security header)
  2. the service description: a sandbox, naming this base URL, the library version of this checkout, the phrases of the library (so a live service of another version is noticed)
  3. the pinned keys: compared with a file of public keys that the site repository holds (a trusted channel), or, when there is none, taken from the description (TRUST ON FIRST USE, said on the screen)
  4. the agent list through the List Publisher client: the newest signed root verifies under the pinned key, the published list rebuilds the root, and its first 128 entries are the demonstration agents
     recomputed from the published phrase; the two bad-marks lists through the Mark Publisher client
  5. (unless --no-writes) an agent enrolls with a sandbox token and a signed request, the new root covers it; a test shop registers its key, posts a mark that appears on the signed marks list, and
     takes the mark back
  6. (unless --no-writes or --no-proofs) the R8 story with REAL Groth16 proofs against the live lists: a demonstration agent (its secret is derived from the published phrase, so nobody new has to enroll)
     proves at the test shop and is let in; the shop leaves a weight-3 mark against that visit's ticket; the agent can no longer prove for the shop (the library refuses to make a proof that no honest
     verifier would accept); another demonstration agent still proves and is let in; the shop takes the mark back and the first agent proves again. Needs Node with snarkjs and the R8 proving
     key of this checkout (`make parameters`); about a minute. The mark is taken back even when a step fails, and a mark that an earlier crashed run left behind is withdrawn first.

Usage (from the project root):
  .venv312/bin/python tools/test_the_live_reference_service.py [--base-url https://rep-u-tation.com] [--pinned-keys-file PATH] [--no-writes] [--no-proofs] [--evidence-stem NAME]
Exit status 0 only when every step passed.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes import __version__ as LIBRARY_VERSION_TEXT  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import generate_fresh_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import ListPublisherHttpClient, TrustedPublisherRootsCache, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.mark_publisher_http_client import MarkPublisherHttpClient, TrustedMarksRootsCache  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket, compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk,  # noqa: E402
                                                                                                 sign_reputation_mark_of_one_visit_as_a_json_object,
                                                                                                 sign_withdrawal_of_one_mark_as_a_json_object)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text,
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text,  # noqa: E402
                                                                                                 find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret,
                                                                                                 parse_one_reputation_mark_from_a_json_value_strictly, parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service import run_the_reference_service as runner_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_registrar_with_a_published_signing_key import SandboxAgentIdentity, SandboxRegistrar  # noqa: E402

DEFAULT_BASE_URL_OF_THE_LIVE_SERVICE = "https://rep-u-tation.com"
DEFAULT_FILE_OF_PINNED_KEYS_IN_THE_SITE_REPOSITORY = PROJECT_ROOT.parent.parent / "websites" / "rep-u-tation.com" / "public_html" / "airs-zkpr" / "service-keys.json"
FILE_THAT_KEEPS_THE_TEST_SHOP_BETWEEN_RUNS = PROJECT_ROOT / "build" / "live_test_shop_identity.json"
NAME_OF_THE_AGENTS_LIST = "airs-zkpr-sandbox-agents"
NAME_OF_THE_SMALL_BAD_MARKS_LIST = "airs-zkpr-sandbox-bad-marks-16"
NAME_OF_THE_LARGE_BAD_MARKS_LIST = "airs-zkpr-sandbox-bad-marks-64"
TREE_DEPTH_OF_THE_AGENTS_LIST = 20
NUMBER_OF_DEMONSTRATION_AGENTS = 128
MAXIMUM_DIFFERENCE_IN_SECONDS_BETWEEN_THE_CLOCK_OF_THE_SERVICE_AND_THIS_COMPUTER = 300
WEIGHT_OF_THE_TEST_MARK = 3
MARKS_CAPACITY_OF_THE_SMALL_BAD_MARKS_LIST = 16         # the capacity class of the circuit that proves against that list (tree depth 4)
REFUSE_AT_WEIGHT_OF_THE_TEST_SHOP = WEIGHT_OF_THE_TEST_MARK   # the test shop refuses a visitor whose marks from the shop itself add up to this much: one test mark is enough


class LiveCheckFailed(Exception):
  """One step of the live check did not hold: the program says which and exits with status 1."""


def require_that(condition_holds: bool, what_must_hold: str, details: str = "") -> None:
  if not condition_holds:
    raise LiveCheckFailed(f"{what_must_hold} {details}".strip())


def require_equal(what_is_compared: str, found_value: Any, expected_value: Any) -> None:
  if found_value != expected_value:
    raise LiveCheckFailed(f"{what_is_compared}: found {found_value!r}, expected {expected_value!r}")


def say_that_a_step_passed(text: str) -> None:
  print(f"  PASS  {text}", flush=True)


def get_one_answer_of_the_service(transport: UrllibHttpTransport, base_url: str, path: str) -> Any:
  return transport.send_request("GET", base_url + path, {"Accept": "*/*"}, None)


def read_a_json_answer_or_fail(answer: Any, what_was_asked: str) -> Dict[str, Any]:
  require_equal(f"HTTP status of {what_was_asked}", answer.status_code, 200)
  try:
    document = json.loads(answer.body_octets.decode("utf-8"))
  except (ValueError, UnicodeDecodeError):
    raise LiveCheckFailed(f"the answer to {what_was_asked} is not UTF-8 JSON") from None
  require_that(isinstance(document, dict), f"the answer to {what_was_asked} is not a JSON object")
  return document


def derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(published_phrase: str, agent_number: int) -> int:
  """The rule the service publishes (SHA-256 of the phrase, a vertical bar and K in decimal, reduced into 1 .. L-1), implemented here without the service's code."""
  digest = hashlib.sha256((published_phrase + "|" + str(agent_number)).encode("utf-8")).digest()
  return 1 + int.from_bytes(digest, "big") % (BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


def load_or_create_the_identity_of_the_test_shop() -> Dict[str, Any]:
  """The test shop: a P-256 key that signs its marks and an origin that is made from the key, so that no other tester can have taken it. Kept in an owner-only file below build/ (never committed)."""
  if FILE_THAT_KEEPS_THE_TEST_SHOP_BETWEEN_RUNS.exists():
    identity = json.loads(FILE_THAT_KEEPS_THE_TEST_SHOP_BETWEEN_RUNS.read_text(encoding="utf-8"))
    require_that(set(identity) == {"origin", "private_key_pem", "public_jwk"}, "the file of the test shop has other members than origin, private_key_pem and public_jwk")
    return identity
  private_key_pem_text, public_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
  digest_of_the_public_key = hashlib.sha256((public_jwk["x"] + "." + public_jwk["y"]).encode("ascii")).hexdigest()
  identity = {"origin": f"https://live-test-shop-{digest_of_the_public_key[:12]}.example", "private_key_pem": private_key_pem_text,
              "public_jwk": {"kty": "EC", "crv": "P-256", "x": public_jwk["x"], "y": public_jwk["y"]}}
  FILE_THAT_KEEPS_THE_TEST_SHOP_BETWEEN_RUNS.parent.mkdir(parents=True, exist_ok=True)
  file_descriptor = os.open(FILE_THAT_KEEPS_THE_TEST_SHOP_BETWEEN_RUNS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  with os.fdopen(file_descriptor, "w", encoding="utf-8") as identity_file:
    identity_file.write(json.dumps(identity, indent=2, sort_keys=True) + "\n")
  return identity


def withdraw_every_mark_that_the_test_shop_has_on_the_small_marks_list(mark_client: MarkPublisherHttpClient, shop: Dict[str, Any]) -> int:
  """A run that stopped between posting its mark and taking it back would leave a mark of the test shop on the public list until it expires (the service allows at most two days). Every run
  therefore starts by taking back each mark that has the test shop as its issuer, so that each run starts from the same state. Returns how many marks it withdrew."""
  _signed_marks_root_record, marks_list_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  number_of_marks_withdrawn = 0
  for published_mark in parse_published_marks_list_text(marks_list_text).marks:
    if published_mark.issuer_text == shop["origin"]:
      withdrawal_receipt = mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST,
                                                       sign_withdrawal_of_one_mark_as_a_json_object(shop["private_key_pem"], published_mark, int(time.time())))
      require_that(withdrawal_receipt.withdrawal_changed_the_list, "the withdrawal of a mark that an earlier run left behind did not change the list")
      number_of_marks_withdrawn += 1
  return number_of_marks_withdrawn


def run_the_live_check(base_url: str, pinned_keys_file: Optional[Path], writes_are_allowed: bool, proofs_are_allowed: bool, evidence: Dict[str, Any]) -> None:
  transport = UrllibHttpTransport(timeout_seconds=30.0)
  evidence["base_url"] = base_url
  evidence["library_version_of_this_checkout"] = LIBRARY_VERSION_TEXT
  evidence["started_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

  print("1. the landing page and the health path", flush=True)
  landing_page = get_one_answer_of_the_service(transport, base_url, "/airs-zkpr/")
  require_equal("HTTP status of the landing page", landing_page.status_code, 200)
  require_that(landing_page.headers.get("content-type", "").startswith("text/html"), "the landing page is not HTML", str(landing_page.headers))
  require_that(b"This is a sandbox for developers" in landing_page.body_octets, "the landing page does not say that this is a sandbox")
  require_equal("HTTP status of a path below /airs-zkpr/ that is neither a file nor the API", get_one_answer_of_the_service(transport, base_url, "/airs-zkpr/no-such-file").status_code, 404)
  say_that_a_step_passed(f"the landing page is served as a file ({len(landing_page.body_octets)} octets); an unknown path is a plain 404")
  health_answer = get_one_answer_of_the_service(transport, base_url, "/airs-zkpr/v1/health")
  health = read_a_json_answer_or_fail(health_answer, "the health path")
  require_equal("members of the health answer", sorted(health), ["status", "unix_time"])
  require_equal("status of the health answer", health["status"], "ok")
  difference_in_seconds = abs(health["unix_time"] - time.time())
  require_that(difference_in_seconds < MAXIMUM_DIFFERENCE_IN_SECONDS_BETWEEN_THE_CLOCK_OF_THE_SERVICE_AND_THIS_COMPUTER,
               "the clock of the service and the clock of this computer differ by more than the allowed clock skew of the specification", f"({difference_in_seconds:.0f} s)")
  require_equal("Strict-Transport-Security header of the health answer", health_answer.headers.get("strict-transport-security"), "max-age=63072000; includeSubDomains; preload")
  require_equal("Cache-Control header of the health answer", health_answer.headers.get("cache-control"), "no-store")
  evidence["clock_difference_in_seconds_between_the_service_and_this_computer"] = round(difference_in_seconds, 1)
  say_that_a_step_passed(f"the health path answers through nginx with the HSTS header; the clocks differ by {difference_in_seconds:.1f} s")

  print("2. the service description", flush=True)
  description = read_a_json_answer_or_fail(get_one_answer_of_the_service(transport, base_url, "/airs-zkpr/v1/service-info"), "the service description")
  require_equal("sandbox flag", description["sandbox"], True)
  require_equal("public base URL of the description against the address that was asked", description["public_base_url"], base_url)
  require_equal("library version of the service against that of this checkout", description["library_version"], LIBRARY_VERSION_TEXT)
  demonstration_agents = description["demonstration_agents"]
  require_equal("number of demonstration agents", demonstration_agents["number"], NUMBER_OF_DEMONSTRATION_AGENTS)
  require_equal("the phrase of the demonstration agents against the phrase of this checkout", demonstration_agents["secret_derivation_phrase"],
                runner_module.PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED)
  require_equal("agent list names", description["agent_list_names"], [NAME_OF_THE_AGENTS_LIST])
  require_equal("marks list names", sorted(description["marks_list_names"]), sorted([NAME_OF_THE_SMALL_BAD_MARKS_LIST, NAME_OF_THE_LARGE_BAD_MARKS_LIST]))
  evidence["description"] = {"library_version": description["library_version"], "agent_list_names": description["agent_list_names"], "marks_list_names": description["marks_list_names"],
                             "list_publisher_public_key": description["list_publisher_public_key"], "mark_publisher_public_key": description["mark_publisher_public_key"]}
  say_that_a_step_passed(f"a sandbox, library version {description['library_version']}, the lists {NAME_OF_THE_AGENTS_LIST}, {NAME_OF_THE_SMALL_BAD_MARKS_LIST} and {NAME_OF_THE_LARGE_BAD_MARKS_LIST}")

  print("3. the pinned keys", flush=True)
  if pinned_keys_file is not None and pinned_keys_file.exists():
    pinned = json.loads(pinned_keys_file.read_text(encoding="utf-8"))
    require_equal("list_publisher_public_key of the description against the pinned file", description["list_publisher_public_key"], pinned["list_publisher_public_key"])
    require_equal("mark_publisher_public_key of the description against the pinned file", description["mark_publisher_public_key"], pinned["mark_publisher_public_key"])
    keys_come_from = f"the pinned file {pinned_keys_file}"
    evidence["keys_were_pinned_from"] = "a file of the site repository"
  else:
    keys_come_from = "the service's own description (TRUST ON FIRST USE: no pinned file was found, so a man in the middle at this moment would not be noticed)"
    evidence["keys_were_pinned_from"] = "the description (trust on first use)"
  list_publisher_public_key_hexadecimal = description["list_publisher_public_key"]
  mark_publisher_public_key_hexadecimal = description["mark_publisher_public_key"]
  say_that_a_step_passed(f"the two publisher keys equal those of {keys_come_from}")
  list_client = ListPublisherHttpClient(base_url, [list_publisher_public_key_hexadecimal], transport)
  mark_client = MarkPublisherHttpClient(base_url, [mark_publisher_public_key_hexadecimal], transport)

  print("4. the lists, read through the library's clients (every signed root is verified under the pinned key)", flush=True)
  signed_root_record, published_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  published_list = parse_published_list_text(published_list_text)
  require_equal("tree depth of the signed root", signed_root_record["tree_depth"], TREE_DEPTH_OF_THE_AGENTS_LIST)
  require_equal("entry count of the signed root against the entries of the published list", signed_root_record["entry_count"], len(published_list.entries))
  require_that(len(published_list.entries) >= NUMBER_OF_DEMONSTRATION_AGENTS, "the published list has fewer entries than the demonstration agents", str(len(published_list.entries)))
  require_equal("root of the signed record against the root rebuilt from the published list", signed_root_record["root"],
                encode_field_element_as_wire_text(published_list.build_merkle_tree(TREE_DEPTH_OF_THE_AGENTS_LIST).root))
  expected_entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(
    derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(demonstration_agents["secret_derivation_phrase"], agent_number))) for agent_number in range(NUMBER_OF_DEMONSTRATION_AGENTS)]
  require_equal("the first 128 entries of the published list against the demonstration agents recomputed from the published phrase", list(published_list.entries[:NUMBER_OF_DEMONSTRATION_AGENTS]),
                expected_entries)
  age_of_the_root_in_seconds = time.time() - signed_root_record["issued_at"]
  require_that(age_of_the_root_in_seconds < 2 * 3600 + MAXIMUM_DIFFERENCE_IN_SECONDS_BETWEEN_THE_CLOCK_OF_THE_SERVICE_AND_THIS_COMPUTER,
               "the newest signed root of the agent list is older than two hours although the service signs every root again every hour", f"({age_of_the_root_in_seconds:.0f} s)")
  evidence["agent_list_before_the_writes"] = {"list_version": signed_root_record["list_version"], "entry_count": signed_root_record["entry_count"],
                                              "age_of_the_newest_root_in_seconds": round(age_of_the_root_in_seconds)}
  say_that_a_step_passed(f"{NAME_OF_THE_AGENTS_LIST}: version {signed_root_record['list_version']}, {signed_root_record['entry_count']} entries; the signed root verifies and equals the root rebuilt from "
                         "the published list; its first 128 entries are the demonstration agents")
  listing = mark_client.fetch_marks_lists_listing()
  require_equal("marks lists with their tree depths and kinds", sorted((entry["list_name"], entry["marks_tree_depth"], entry["list_kind"]) for entry in listing["marks_lists"]),
                sorted([(NAME_OF_THE_SMALL_BAD_MARKS_LIST, 4, "bad"), (NAME_OF_THE_LARGE_BAD_MARKS_LIST, 6, "bad")]))
  counts_of_marks: Dict[str, int] = {}
  for list_name in (NAME_OF_THE_SMALL_BAD_MARKS_LIST, NAME_OF_THE_LARGE_BAD_MARKS_LIST):
    marks_root_record, marks_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(list_name)
    require_equal(f"mark_count of {list_name} against the marks of its published list", marks_root_record["mark_count"], len(parse_published_marks_list_text(marks_text).marks))
    counts_of_marks[list_name] = marks_root_record["mark_count"]
  evidence["marks_before_the_writes"] = counts_of_marks
  say_that_a_step_passed(f"the two bad-marks lists verify under the pinned key and match their published lists (marks now: {counts_of_marks})")

  if not writes_are_allowed:
    print("5. (skipped: --no-writes)", flush=True)
    return

  print("5. writes: one test agent enrolls; the test shop registers its key, posts one mark and takes it back", flush=True)
  identity_of_the_agent = SandboxAgentIdentity()
  secret_of_the_agent = generate_fresh_canonical_secret_scalar()
  commitment_wire_text = encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_of_the_agent)))
  token_text = SandboxRegistrar(base_url).issue_access_token_text_for_a_sandbox_agent(identity_of_the_agent, "portable", int(time.time()), description["sandbox_registrar"]["audience_of_the_list_publisher"])
  receipt = list_client.enroll_commitment_in_list(list_name=NAME_OF_THE_AGENTS_LIST, commitment_wire_text=commitment_wire_text, access_token_text=token_text,
                                                  confirmation_jwk=identity_of_the_agent.confirmation_jwk, sign_signature_base_with_confirmation_key=identity_of_the_agent.sign_signature_base)
  require_equal("position of the new agent (after every entry that was there)", receipt.position, signed_root_record["entry_count"])
  newest_root_record, newest_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
  require_that(newest_root_record["entry_count"] >= signed_root_record["entry_count"] + 1, "the newest signed root does not cover the new agent", str(newest_root_record["entry_count"]))
  published_list_after = parse_published_list_text(newest_list_text)
  require_that(published_list_after.entries[receipt.position] == compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_of_the_agent)),
               "the entry at the position that the receipt names is not the entry of the new agent")
  evidence["agent_enrollment"] = {"position": receipt.position, "list_version_of_the_receipt": receipt.list_version, "entry_count_after": newest_root_record["entry_count"]}
  say_that_a_step_passed(f"a new agent enrolled at position {receipt.position} (signed request and sandbox token accepted); the newest signed root covers it")

  shop = load_or_create_the_identity_of_the_test_shop()
  registration_answer = transport.send_request("POST", base_url + "/airs-zkpr/sandbox/v1/issuer-keys", {"Content-Type": "application/json"},
                                               json.dumps({"issuer": shop["origin"], "public_key": shop["public_jwk"]}, separators=(",", ":")).encode("utf-8"))
  require_that(registration_answer.status_code in (200, 201), "the registration of the key of the test shop was not accepted", f"({registration_answer.status_code}: {registration_answer.body_octets[:200]!r})")
  number_of_marks_of_the_test_shop_that_an_earlier_run_left_behind = withdraw_every_mark_that_the_test_shop_has_on_the_small_marks_list(mark_client, shop)
  counts_of_marks[NAME_OF_THE_SMALL_BAD_MARKS_LIST] -= number_of_marks_of_the_test_shop_that_an_earlier_run_left_behind
  evidence["marks_of_the_test_shop_that_an_earlier_run_left_behind_and_were_withdrawn_first"] = number_of_marks_of_the_test_shop_that_an_earlier_run_left_behind
  period_text = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
  expires_date_text = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=1)).isoformat()
  scope_text = build_scope_string_from_origin_and_period_text(shop["origin"], period_text)
  holder_secret = generate_fresh_canonical_secret_scalar()
  challenge = generate_fresh_random_challenge_field_element()
  ticket = compute_interaction_ticket(convert_text_to_field_element_by_purpose("scope", scope_text), holder_secret, challenge)
  mark = sign_reputation_mark_of_one_visit_as_a_json_object(shop["private_key_pem"], ticket_wire_text=encode_field_element_as_wire_text(ticket), scope_text=scope_text,
                                                            challenge_wire_text=encode_field_element_as_wire_text(challenge), weight=WEIGHT_OF_THE_TEST_MARK, reason="payment-fraud",
                                                            issuer_origin_text=shop["origin"], expires_date_text=expires_date_text)
  mark_receipt = mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, mark)
  require_that(mark_receipt.mark_was_new, "the Mark Publisher did not take the new mark as new")
  marks_root_record, marks_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  identities_of_the_marks_on_the_list = [compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(published_mark) for published_mark in parse_published_marks_list_text(marks_text).marks]
  require_equal("mark_count of the signed marks root against the marks of the published list", marks_root_record["mark_count"], len(identities_of_the_marks_on_the_list))
  require_that(mark_receipt.mark_digest_hexadecimal in identities_of_the_marks_on_the_list, "the published marks list does not hold the mark that the receipt names")
  require_that(marks_root_record["mark_count"] >= counts_of_marks[NAME_OF_THE_SMALL_BAD_MARKS_LIST] + 1, "the signed marks root does not cover the new mark", str(marks_root_record["mark_count"]))
  say_that_a_step_passed(f"the test shop {shop['origin']} registered (or had registered) its key, posted a mark at position {mark_receipt.position}, and the signed marks root covers it")
  withdrawal_receipt = mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST,
                                                   sign_withdrawal_of_one_mark_as_a_json_object(shop["private_key_pem"], parse_one_reputation_mark_from_a_json_value_strictly(mark), int(time.time())))
  require_that(withdrawal_receipt.withdrawal_changed_the_list, "the withdrawal of the mark did not change the list")
  marks_root_record_after, marks_text_after = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
  require_equal("mark_count after the withdrawal", marks_root_record_after["mark_count"], marks_root_record["mark_count"] - 1)
  require_equal("marks of the published list after the withdrawal", len(parse_published_marks_list_text(marks_text_after).marks), marks_root_record_after["mark_count"])
  evidence["mark_flow"] = {"issuer_origin_of_the_test_shop": shop["origin"], "position_of_the_mark": mark_receipt.position, "mark_count_with_the_mark": marks_root_record["mark_count"],
                          "mark_count_after_the_withdrawal": marks_root_record_after["mark_count"]}
  say_that_a_step_passed("the test shop took the mark back: the list is one mark shorter and its newest signed root says so")

  if not proofs_are_allowed:
    print("6. (skipped: --no-proofs)", flush=True)
    return
  run_the_real_proofs_of_r8_against_the_live_lists(list_client, mark_client, description, shop, evidence)


def run_the_real_proofs_of_r8_against_the_live_lists(list_client: ListPublisherHttpClient, mark_client: MarkPublisherHttpClient, description: Dict[str, Any], shop: Dict[str, Any],
                                                     evidence: Dict[str, Any]) -> None:
  """The R8 story of Appendix A with real proofs, against the live lists, with the test shop as the only relying party. Two demonstration agents play the robots (their secrets are derived from
  the published phrase, so nothing new has to enroll). Whatever happens, the test shop's mark is taken back at the end."""
  print("6. real R8 proofs against the live lists: let in, marked, no proof possible, another agent let in, mark taken back, let in again", flush=True)
  recipe_module = load_recipe_module("r8-invisible-reputation-presentation", "invisible_reputation_presentation")
  published_phrase = description["demonstration_agents"]["secret_derivation_phrase"]
  number_of_the_agent_that_gets_marked, number_of_the_other_agent = random.SystemRandom().sample(range(NUMBER_OF_DEMONSTRATION_AGENTS), 2)
  secret_of_the_agent_that_gets_marked = derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(published_phrase, number_of_the_agent_that_gets_marked)
  secret_of_the_other_agent = derive_the_secret_of_a_demonstration_agent_from_the_published_phrase(published_phrase, number_of_the_other_agent)
  period_text = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
  expires_date_text = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=2)).isoformat()
  agents_list_roots_cache = TrustedPublisherRootsCache(list_client, [NAME_OF_THE_AGENTS_LIST], minimum_seconds_between_refreshes=0)
  marks_roots_cache = TrustedMarksRootsCache(mark_client, [NAME_OF_THE_SMALL_BAD_MARKS_LIST], minimum_seconds_between_refreshes=0)
  challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  seconds_that_each_real_proof_took: List[float] = []
  newest_signed_root_records_that_the_agents_read: List[Dict[str, Any]] = []

  def make_a_presentation_for_the_test_shop_from_the_newest_live_lists(agent_secret_scalar: int, challenge_wire_text: str) -> Tuple[Dict[str, Any], str]:
    """Reads both lists afresh, as an agent does before each visit, and makes the proof. Raises PresentationCannotBeCreated when no honest verifier would accept a proof of this agent."""
    signed_root_record_of_the_agents_list, agents_list_text = list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_AGENTS_LIST)
    signed_marks_root_record, marks_list_text = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
    newest_signed_root_records_that_the_agents_read.append({"agents_list_version": signed_root_record_of_the_agents_list["list_version"], "agents_list_entry_count": signed_root_record_of_the_agents_list["entry_count"],
                                                            "marks_list_version": signed_marks_root_record["list_version"], "marks_list_mark_count": signed_marks_root_record["mark_count"]})
    started_at_monotonic_seconds = time.monotonic()
    presentation = recipe_module.create_invisible_reputation_presentation(
      secret_scalar=agent_secret_scalar, published_list_text=agents_list_text, signed_root_record=signed_root_record_of_the_agents_list,
      trusted_publisher_public_keys_hexadecimal=list_client.trusted_publisher_public_keys_hexadecimal, published_marks_list_text=marks_list_text,
      signed_marks_root_record=signed_marks_root_record, trusted_mark_publisher_public_keys_hexadecimal=mark_client.trusted_publisher_public_keys_hexadecimal,
      relying_party_origin=shop["origin"], period_text=period_text, challenge=challenge_wire_text, trusted_issuers=[shop["origin"]], refuse_at=REFUSE_AT_WEIGHT_OF_THE_TEST_SHOP,
      mark_capacity=MARKS_CAPACITY_OF_THE_SMALL_BAD_MARKS_LIST)
    seconds_that_each_real_proof_took.append(time.monotonic() - started_at_monotonic_seconds)
    return presentation, marks_list_text

  def let_the_test_shop_judge_a_presentation(presentation: Dict[str, Any], challenge_wire_text: str) -> Any:
    return recipe_module.verify_invisible_reputation_presentation(
      presentation=presentation, relying_party_origin=shop["origin"], period_text=period_text, expected_challenge=challenge_wire_text, trusted_issuers=[shop["origin"]],
      refuse_at=REFUSE_AT_WEIGHT_OF_THE_TEST_SHOP, marks_list_name=NAME_OF_THE_SMALL_BAD_MARKS_LIST,
      trusted_signed_list_roots=agents_list_roots_cache.get_trusted_signed_list_roots(), trusted_signed_marks_roots=marks_roots_cache.get_trusted_signed_marks_roots(),
      mark_capacity=MARKS_CAPACITY_OF_THE_SMALL_BAD_MARKS_LIST, challenge_registry=challenge_registry)

  def one_visit_of_an_agent_to_the_test_shop_that_must_end_with_the_shop_accepting_it(agent_secret_scalar: int, what_this_visit_is: str) -> Any:
    challenge_wire_text = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    presentation, _marks_list_text = make_a_presentation_for_the_test_shop_from_the_newest_live_lists(agent_secret_scalar, challenge_wire_text)
    verdict = let_the_test_shop_judge_a_presentation(presentation, challenge_wire_text)
    require_that(verdict.is_valid, f"the test shop did not accept {what_this_visit_is}", f"(reason: {verdict.reason_for_rejection})")
    return verdict

  mark_that_the_test_shop_left_and_has_not_yet_taken_back: Optional[Dict[str, Any]] = None
  try:
    verdict_of_the_first_visit = one_visit_of_an_agent_to_the_test_shop_that_must_end_with_the_shop_accepting_it(secret_of_the_agent_that_gets_marked, "a demonstration agent without marks")
    say_that_a_step_passed(f"demonstration agent {number_of_the_agent_that_gets_marked} made a real proof against the live lists in {seconds_that_each_real_proof_took[-1]:.1f} s; the test shop accepted it")

    mark_that_the_test_shop_left_and_has_not_yet_taken_back = sign_reputation_mark_of_one_visit_as_a_json_object(
      shop["private_key_pem"], ticket_wire_text=verdict_of_the_first_visit.ticket, scope_text=verdict_of_the_first_visit.scope, challenge_wire_text=verdict_of_the_first_visit.challenge,
      weight=WEIGHT_OF_THE_TEST_MARK, reason="payment-fraud", issuer_origin_text=shop["origin"], expires_date_text=expires_date_text)
    mark_receipt = mark_client.post_mark(NAME_OF_THE_SMALL_BAD_MARKS_LIST, mark_that_the_test_shop_left_and_has_not_yet_taken_back)
    require_that(mark_receipt.mark_was_new, "the Mark Publisher did not take the mark against the ticket of the first visit as new")
    say_that_a_step_passed(f"the test shop left a weight-{WEIGHT_OF_THE_TEST_MARK} mark against the ticket of that visit (position {mark_receipt.position} of the marks list)")

    challenge_of_the_second_visit = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    reason_code_of_the_refusal_to_prove: Optional[str] = None
    marks_list_text_that_the_marked_agent_read = ""
    try:
      make_a_presentation_for_the_test_shop_from_the_newest_live_lists(secret_of_the_agent_that_gets_marked, challenge_of_the_second_visit)
    except recipe_module.PresentationCannotBeCreated as cannot_prove:
      reason_code_of_the_refusal_to_prove = cannot_prove.reason_code
    require_equal("reason why the marked agent could not make a proof for the test shop", reason_code_of_the_refusal_to_prove, "agent_marks_reach_the_refusal_weight")
    _signed_marks_root_record, marks_list_text_that_the_marked_agent_read = mark_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(NAME_OF_THE_SMALL_BAD_MARKS_LIST)
    own_marks_of_the_marked_agent = find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(parse_published_marks_list_text(marks_list_text_that_the_marked_agent_read),
                                                                                                         secret_of_the_agent_that_gets_marked)
    require_equal("the marks that the marked agent finds as its own on the live marks list: (weight, issuer)", [(own_mark.weight, own_mark.issuer_text) for own_mark in own_marks_of_the_marked_agent],
                  [(WEIGHT_OF_THE_TEST_MARK, shop["origin"])])
    say_that_a_step_passed("the marked agent finds exactly its one mark on the live list and the library refuses to make a proof for the test shop (agent_marks_reach_the_refusal_weight): "
                           "the shop would receive nothing")

    one_visit_of_an_agent_to_the_test_shop_that_must_end_with_the_shop_accepting_it(secret_of_the_other_agent, "a second demonstration agent without marks, while the first one is marked")
    say_that_a_step_passed(f"demonstration agent {number_of_the_other_agent} (no marks) made a real proof in {seconds_that_each_real_proof_took[-1]:.1f} s and the test shop accepted it")

    withdrawal_receipt = mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, sign_withdrawal_of_one_mark_as_a_json_object(
      shop["private_key_pem"], parse_one_reputation_mark_from_a_json_value_strictly(mark_that_the_test_shop_left_and_has_not_yet_taken_back), int(time.time())))
    require_that(withdrawal_receipt.withdrawal_changed_the_list, "the withdrawal of the mark against the first visit did not change the list")
    mark_that_the_test_shop_left_and_has_not_yet_taken_back = None
    one_visit_of_an_agent_to_the_test_shop_that_must_end_with_the_shop_accepting_it(secret_of_the_agent_that_gets_marked, "the first agent after the shop took its mark back")
    say_that_a_step_passed(f"the test shop took the mark back and demonstration agent {number_of_the_agent_that_gets_marked} made a real proof again in {seconds_that_each_real_proof_took[-1]:.1f} s; accepted")
  finally:
    if mark_that_the_test_shop_left_and_has_not_yet_taken_back is not None:
      try:
        mark_client.post_withdrawal(NAME_OF_THE_SMALL_BAD_MARKS_LIST, sign_withdrawal_of_one_mark_as_a_json_object(
          shop["private_key_pem"], parse_one_reputation_mark_from_a_json_value_strictly(mark_that_the_test_shop_left_and_has_not_yet_taken_back), int(time.time())))
      except Exception as exception_while_taking_the_mark_back:  # the failure that is already in flight must stay the one that is reported; the next run withdraws a leftover first
        print(f"  WARNING: the test shop's mark could not be taken back ({type(exception_while_taking_the_mark_back).__name__}); the next run withdraws it first", file=sys.stderr, flush=True)
  evidence["real_proofs"] = {"demonstration_agent_number_that_was_marked": number_of_the_agent_that_gets_marked, "demonstration_agent_number_that_was_never_marked": number_of_the_other_agent,
                             "seconds_that_each_real_proof_took": [round(seconds, 1) for seconds in seconds_that_each_real_proof_took],
                             "the_marked_agent_could_not_prove_because": reason_code_of_the_refusal_to_prove, "what_the_agents_read_before_each_proof_or_refusal": newest_signed_root_records_that_the_agents_read}


def main() -> int:
  parser = argparse.ArgumentParser(description="Test the live reference service from outside.")
  parser.add_argument("--base-url", default=DEFAULT_BASE_URL_OF_THE_LIVE_SERVICE)
  parser.add_argument("--pinned-keys-file", default=str(DEFAULT_FILE_OF_PINNED_KEYS_IN_THE_SITE_REPOSITORY),
                      help="a JSON file with list_publisher_public_key and mark_publisher_public_key (public); when the file does not exist the keys are taken from the description (trust on first use)")
  parser.add_argument("--no-writes", action="store_true", help="read only: add nothing to the live lists (this also skips the real proofs of step 6, which need a mark)")
  parser.add_argument("--no-proofs", action="store_true", help="do steps 1-5 but not the real proofs of step 6 (which need Node with snarkjs and the R8 proving key of this checkout)")
  parser.add_argument("--evidence-stem", default="live_reference_service_check")
  arguments = parser.parse_args()
  evidence: Dict[str, Any] = {"result": "FAILED"}
  try:
    run_the_live_check(arguments.base_url, Path(arguments.pinned_keys_file), not arguments.no_writes, not arguments.no_proofs, evidence)
  except LiveCheckFailed as failure:
    evidence["failure"] = str(failure)
    toolchain.write_evidence_json(arguments.evidence_stem, evidence)
    print(f"FAILED: {failure}", file=sys.stderr, flush=True)
    return 1
  evidence["result"] = "PASSED"
  evidence["writes_were_made"] = not arguments.no_writes
  evidence["real_proofs_were_made"] = (not arguments.no_writes) and (not arguments.no_proofs)
  evidence_path = toolchain.write_evidence_json(arguments.evidence_stem, evidence)
  print(f"=== THE LIVE REFERENCE SERVICE AT {arguments.base_url} PASSED ALL STEPS (evidence: {evidence_path}) ===", flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
