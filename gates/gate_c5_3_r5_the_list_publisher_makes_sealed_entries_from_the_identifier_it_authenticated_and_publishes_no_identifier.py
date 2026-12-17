"""Phase 5 gate C5.3 THE LIST PUBLISHER AND RECIPE R5 (DECISIONS F49 (1)): a SEALED list is a list whose entries the PUBLISHER makes from the enrollment commitment and the canonical identifier
of the credential it validated, entry = H(label sealed_entry, commitment, v); nothing that the publisher publishes holds the identifier; an agent whose identifier cannot be sealed is
refused; an agent cannot seal another identifier than the one the publisher bound.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r5-sealed-identifier-for-disclosure-agent). No network
(a real List Publisher and a real HTTP server on 127.0.0.1 are started and stopped here).

What this file writes itself (never taken from the library it tests): the identifier encoding (from the grammar of draft-drake-agent-identity-registry-06 section 3.1, with its own copy of the
consonants) and the formula of the entry, with the label text read from the specification file; the scan for every form of an identifier; the old database of check 5 (an old schema made by
SQL from a database that the current library wrote, so the only thing taken from the library is the data).

Checks -- GATED vs REPORTED:
  1. the leaf of a sealed list: GATED -- in the real publisher the published file of a sealed list holds, for each of 5 agents (the longest and the first identifier of both namespaces and a random
     one), H(label sealed_entry, commitment, v) of THIS file's formula; the ordinary list of the same agents holds the commitments; a sealed leaf is never the commitment; the leaf depends on the
     identifier (25 pairs of a commitment and an identifier: all different); the signed root is the root of the published file; removing an agent makes its leaf 0 in the next version and changes no
     other leaf, and the file of the earlier version is unchanged.
  2. what a sealed list makes public: GATED -- over a REAL HTTP server (the real signed enrollment flow, tokens of a test Registrar), 5 agents with grammar-valid identifiers enroll in a sealed and
     in an ordinary list; every public answer (the listing, the signed roots, every version of both published files, the log, every enrollment answer) is scanned for every form of every identifier
     (the text, the consonants, the number in decimal and in hexadecimal, the wire text) and holds none; the listing says `sealed_identifiers` for the sealed list and for no other, and the members
     of an ordinary list's answer are the same as before sealed lists existed.
  3. the refusals: GATED -- the layers: 10 texts that are not of the publisher's general pattern of an identifier (a handle, upper case, wrong group sizes, trailing white space, an empty text, a
     look-alike letter, ...) are refused by BOTH kinds of list as agent_does_not_qualify; 6 identifiers that pass that pattern but are not of the draft's grammar (another namespace, a digit or a
     hyphen in the namespace, vowels, the letters l and y) are refused by the sealed list as identifier_cannot_be_sealed, each with nothing changed (the listing, the file, the log), and the same
     credential enrolls in an ordinary list (control); the order of the rules (a tier that does not qualify is reported before an identifier that cannot be sealed); one entry per identifier and
     per commitment still hold; over HTTP the refusal is a 403 whose body names no identifier, as the raw answer and as the library's client reports it.
  4. a list is at most one kind: GATED -- a list that is sealed and a rate list is refused (ValueError), a sealed flag that is not a bool is refused (TypeError), creating a list that exists
     changes nothing (a sealed list stays sealed whatever the second definition says), and the listing of a rate list has no `sealed_identifiers` member.
  5. an old database: GATED -- a database made before rate lists and sealed lists existed (the `lists` table without both columns) is opened by the current publisher, which adds the columns once (a
     second opening adds nothing); the old list is an ordinary list whose published file still holds the commitments; a sealed list and a rate list can then be made in the same database.
  6. end to end with a REAL proof: GATED -- an agent that enrolled over HTTP takes the sealed list and the signed root from the publisher, makes an R5 presentation (the recipe's own create function)
     and a relying party that trusts the publisher's key accepts it; the Disclosure Agent opens the box to the identifier of the agent's TOKEN (the one the publisher bound); the same secret with
     another identifier cannot make a presentation (entry_not_on_the_list), neither can an R5 presentation be made from the ordinary list's file, nor an R1 presentation from the sealed list's file.
  7. negative controls: GATED -- the scan finds a planted identifier, a planted number and nothing in clean text; this file's own formula of the entry changes with the commitment, the identifier and
     the namespace; the old-database transformation really removes both columns.

Artifact: evidence/phase_c5_3_r5_publisher_sealed_lists.json
Approximate runtime: 40-60 seconds (one real proof of about 3 s and one real verification of about 1.4 s; the rest is the real publisher and a real HTTP server).
"""
import atexit
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as phase2_helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase5_gate_helpers as helpers  # noqa: E402
import publisher_test_support as support  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import ListPublisherRefusedRequest, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.disclosure.disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain import (  # noqa: E402
  BoxOpeningWithOneSecretKey, DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest, DisclosureDecision, DisclosureRequestLogHeldInProcessMemory)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import EnrollmentRefused, ListDefinition, ListPublisher  # noqa: E402

NUMBER_OF_CHECKS = 7
THE_GATES_OWN_COPY_OF_THE_CONSONANTS = helpers.THIS_GATES_OWN_COPY_OF_THE_CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR
THE_GATES_OWN_NAMESPACE_CODES = {"global": 0, "test": 1}
_CONSONANT_CLASS = "[" + THE_GATES_OWN_COPY_OF_THE_CONSONANTS + "]"
THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER = re.compile("urn:aid:(global|test):id-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-("
                                                             + _CONSONANT_CLASS + "{5})")
THE_GATES_OWN_LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
THE_GATES_OWN_LABEL_NUMBER_OF_SEALED_ENTRY = int.from_bytes(THE_GATES_OWN_LABEL_TEXT_BY_NAME["sealed_entry"].encode("ascii"), "big")
WORLD_SEED_TEXT = "c5-3-the-publisher-seals"
NAME_OF_THE_SEALED_LIST = "sealed-demo-list"
NAME_OF_THE_ORDINARY_LIST = "ordinary-demo-list"


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------------------ what this file writes itself
def compute_the_identifier_number_with_this_gates_own_encoding(canonical_identifier_text: str) -> int:
  match = THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER.fullmatch(canonical_identifier_text)
  require_that(match is not None, f"this gate's own pattern does not accept {canonical_identifier_text!r}")
  consonant_number = 0
  for consonant in "".join(match.group(group_number) for group_number in (2, 3, 4, 5)):
    consonant_number = consonant_number * 19 + THE_GATES_OWN_COPY_OF_THE_CONSONANTS.index(consonant)
  return 8 * consonant_number + THE_GATES_OWN_NAMESPACE_CODES[match.group(1)]


def compute_the_sealed_entry_with_this_gates_own_formula(enrollment_commitment: int, canonical_identifier_text: str) -> int:
  return poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_OF_SEALED_ENTRY, enrollment_commitment, compute_the_identifier_number_with_this_gates_own_encoding(canonical_identifier_text)])


def make_every_form_of_an_identifier_that_a_publisher_must_not_publish(canonical_identifier_text: str) -> List[str]:
  """The text and its twenty consonants; and, when the identifier number has at least 16 decimal digits, the number in decimal, in lower and upper case hexadecimal, zero-padded to 64 digits and as
  the wire text of a field element. A small number is no distinctive text: the number 0 of the first global identifier and the number 1 of the first test identifier have a padded form that is the
  genesis hash of every public log (64 zeros), so only the text and the consonants of those two identifiers are scanned. Forms shorter than 16 characters are always left out."""
  number = compute_the_identifier_number_with_this_gates_own_encoding(canonical_identifier_text)
  consonants = canonical_identifier_text.split(":id-")[1].replace("-", "")
  every_form = [canonical_identifier_text, consonants]
  if len(str(number)) >= 16:
    every_form += [str(number), format(number, "x"), format(number, "X"), format(number, "064x"), encode_field_element_as_wire_text(number)]
  return [form for form in every_form if len(form) >= 16]


def find_the_forms_of_identifiers_in_a_text(canonical_identifier_texts: Sequence[str], text_that_is_public: str) -> List[str]:
  found: List[str] = []
  for canonical_identifier_text in canonical_identifier_texts:
    found.extend(form for form in make_every_form_of_an_identifier_that_a_publisher_must_not_publish(canonical_identifier_text) if form in text_that_is_public)
  return found


def make_the_identifiers_of_the_world() -> List[str]:
  return helpers.make_the_identifiers_of_the_standard_sealed_world(WORLD_SEED_TEXT)


def make_the_credential(identifier_text: str, trust_tier: str = "sovereign", token_number: int = 0) -> ValidatedAgentCredential:
  return ValidatedAgentCredential(identifier_text, trust_tier, {}, f"token-{token_number}", "https://issuer.example", helpers.WORLD_CLOCK_UNIX_SECONDS + 10 ** 6)


def make_the_enrollment_commitment_of_an_agent(agent_number: int) -> Tuple[int, int]:
  secret = world_builder.derive_test_secret_from_seed_text_and_index(WORLD_SEED_TEXT + "|agents", agent_number)
  return secret, compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))


def make_a_fresh_publisher(directory_label: str, signing_seed_text: str = WORLD_SEED_TEXT) -> Tuple[ListPublisher, Path]:
  import tempfile
  directory = Path(tempfile.mkdtemp(prefix=f"airs_zkpr_c5_3_{directory_label}_"))
  atexit.register(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
  publisher = ListPublisher(directory / "publisher.sqlite", world_builder.derive_test_publisher_signing_seed_hexadecimal(signing_seed_text),
                            clock_returning_unix_seconds=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS)
  return publisher, directory


# ================================================================================================================================================================== check 1
def run_check_1_the_leaf_of_a_sealed_list(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, NUMBER_OF_CHECKS, "the leaf of a sealed list is H(sealed_entry, commitment, v) of this file's formula; an ordinary list holds the commitments; the root, the removal")
  world = helpers.build_sealed_world(WORLD_SEED_TEXT)
  atexit.register(helpers.remove_the_world, world)
  publisher = world.publisher
  sealed_file = parse_published_list_text(publisher.get_published_list_text(world.sealed_list_name))
  ordinary_file = parse_published_list_text(publisher.get_published_list_text(world.ordinary_list_name))
  require_that(len(sealed_file.entries) == 5 and len(ordinary_file.entries) == 5, "the world should have 5 agents on both lists", f"{len(sealed_file.entries)}, {len(ordinary_file.entries)}")
  for position, agent in enumerate(world.agents):
    expected_leaf = compute_the_sealed_entry_with_this_gates_own_formula(agent.enrollment_commitment, agent.canonical_identifier_text)
    require_that(sealed_file.entries[position] == expected_leaf, f"the sealed leaf of agent {position} is not H(sealed_entry, commitment, v) of this file's formula")
    require_that(ordinary_file.entries[position] == agent.enrollment_commitment, f"the ordinary leaf of agent {position} is not the commitment")
    require_that(sealed_file.entries[position] != agent.enrollment_commitment, f"the sealed leaf of agent {position} is the commitment: the identifier is not part of it")
  # the leaf is bound to the identifier: 5 commitments x 5 identifiers give 25 different values
  every_combination = {compute_the_sealed_entry_with_this_gates_own_formula(agent.enrollment_commitment, identifier)
                       for agent in world.agents for identifier in (other.canonical_identifier_text for other in world.agents)}
  require_that(len(every_combination) == 25, f"25 pairs of a commitment and an identifier gave {len(every_combination)} different entries")
  # the signed root is the root of the file
  tree = sealed_file.build_merkle_tree(20)
  require_that(world.trusted_signed_list_roots[0].root == tree.root, "the signed root is not the root of the published file of the sealed list")
  # removal: the leaf of the removed agent is 0 in the next version, no other leaf changes, the earlier version is unchanged
  version_before = publisher.get_current_signed_root_record(world.sealed_list_name)["list_version"]
  removed_agent = world.agents[2]
  new_record = publisher.remove_entry_of_identifier(world.sealed_list_name, removed_agent.canonical_identifier_text, "gate C5.3: the agent was removed")
  require_that(new_record is not None and new_record["list_version"] == version_before + 1, "removing an agent did not make the next version")
  entries_after = parse_published_list_text(publisher.get_published_list_text(world.sealed_list_name)).entries
  require_that(entries_after[2] == 0, "the leaf of a removed agent is not 0 in the next version")
  require_that(all(entries_after[position] == sealed_file.entries[position] for position in (0, 1, 3, 4)), "removing an agent changed the leaf of another agent")
  require_that(publisher.get_published_list_text(world.sealed_list_name, version_before) == world.published_list_text, "the file of the earlier version changed")
  print(f"      5 agents: each sealed leaf equals H(sealed_entry, commitment, v) of this file's formula, each ordinary leaf is the commitment; 25 pairs give 25 different entries; the signed root is the "
        "root of the file; the removed agent's leaf is 0 in the next version and the earlier version's file is unchanged")
  evidence["check_1"] = {"agents": 5, "pairs_of_commitment_and_identifier_all_different": len(every_combination)}
  print("      PASS")


# ================================================================================================================================================================== check 2
def make_an_agent_identity_with_this_identifier(seed_text: str, canonical_identifier_text: str) -> Any:
  identity = support.TestAgentIdentity(seed_text)
  identity.canonical_identifier = canonical_identifier_text  # the token that the test Registrar issues for this identity names this identifier
  return identity


def write_a_raw_answer_as_text(response: Any) -> str:
  """Everything a client of the publisher receives in one answer: the status, every header and the body, as one text to scan."""
  return f"{response.status_code}\n{json.dumps(response.headers, sort_keys=True)}\n{response.body_octets.decode('utf-8')}"


def run_check_2_what_a_sealed_list_makes_public(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, NUMBER_OF_CHECKS, "over a real HTTP server: no public answer holds any form of any identifier; the listing marks the sealed list and changes no other answer")
  identifiers = make_the_identifiers_of_the_world()
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(helpers.WORLD_CLOCK_UNIX_SECONDS)
  every_public_text: List[Tuple[str, str]] = []
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|http")) as service:
    atexit.register(lambda: __import__("shutil").rmtree(service.directory, ignore_errors=True))
    publisher = service.publisher
    require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "a sealed list over http", None, True)), "the sealed list could not be made")
    require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_ORDINARY_LIST, ("sovereign",), 20, "an ordinary list over http")), "the ordinary list could not be made")
    client = service.make_client()
    listing_before = {entry["list_name"]: entry for entry in client.fetch_publisher_listing()["lists"]}
    for agent_number, identifier in enumerate(identifiers):
      secret, commitment = make_the_enrollment_commitment_of_an_agent(agent_number)
      identity = make_an_agent_identity_with_this_identifier(f"{WORLD_SEED_TEXT}|http-agent|{agent_number}", identifier)
      for list_name in (NAME_OF_THE_SEALED_LIST, NAME_OF_THE_ORDINARY_LIST):
        clock.advance(1)
        raw_request = support.build_signed_enrollment_request(
          base_url=service.base_url, identity=identity, access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now), list_name=list_name,
          commitment_wire_text=encode_field_element_as_wire_text(commitment), created_unix_seconds=clock.unix_seconds_now)
        response = support.send_a_raw_request(raw_request)  # the RAW answer (status, every header, body), not what the library's client picks out of it
        require_that(response.status_code == 201, f"agent {agent_number} could not enroll in {list_name}", f"{response.status_code} {response.body_octets.decode('utf-8')}")
        every_public_text.append((f"the raw enrollment answer for agent {agent_number} on {list_name}", write_a_raw_answer_as_text(response)))
    transport = UrllibHttpTransport(allow_plain_http_for_testing=True)

    def fetch_a_raw_public_answer_as_text(path_and_query: str) -> str:
      return write_a_raw_answer_as_text(transport.send_request("GET", service.base_url + "/airs-zkpr/v1" + path_and_query, {"Accept": "application/json"}, None))

    listing = client.fetch_publisher_listing()
    every_public_text.append(("the listing", fetch_a_raw_public_answer_as_text("/lists")))
    for list_name in (NAME_OF_THE_SEALED_LIST, NAME_OF_THE_ORDINARY_LIST):
      every_public_text.append((f"the current signed root of {list_name}", fetch_a_raw_public_answer_as_text(f"/signed-roots?list={list_name}")))
      every_public_text.append((f"every signed root of {list_name}", fetch_a_raw_public_answer_as_text(f"/signed-roots?list={list_name}&issued_after=0")))
      every_public_text.append((f"the log of {list_name}", fetch_a_raw_public_answer_as_text(f"/log?list={list_name}")))
      newest_version = client.fetch_signed_root_records(list_name)[0]["list_version"]
      for version in range(1, newest_version + 1):
        every_public_text.append((f"version {version} of the published file of {list_name}", fetch_a_raw_public_answer_as_text(f"/published-list?list={list_name}&version={version}")))
      every_public_text.append((f"the answer for a version of {list_name} that does not exist", fetch_a_raw_public_answer_as_text(f"/published-list?list={list_name}&version=999")))
    every_public_text.append(("the answer for a path that does not exist", fetch_a_raw_public_answer_as_text("/nothing-here")))
    every_public_text.append(("the answer for a list that does not exist", fetch_a_raw_public_answer_as_text("/log?list=no-such-list")))
    findings = [(description, forms) for description, public_text in every_public_text if (forms := find_the_forms_of_identifiers_in_a_text(identifiers, public_text))]
    require_that(not findings, "a public answer of the publisher holds a form of an identifier", json.dumps(findings, indent=1))
    by_name = {entry["list_name"]: entry for entry in listing["lists"]}
    require_that(by_name[NAME_OF_THE_SEALED_LIST].get("sealed_identifiers") is True, "the listing does not say that the sealed list is sealed", json.dumps(by_name[NAME_OF_THE_SEALED_LIST]))
    require_that("sealed_identifiers" not in by_name[NAME_OF_THE_ORDINARY_LIST], "the listing of the ordinary list has a sealed_identifiers member", json.dumps(by_name[NAME_OF_THE_ORDINARY_LIST]))
    members_of_an_ordinary_answer = sorted(["list_name", "list_version", "live_entry_count", "qualifying_trust_tiers", "tree_depth", "description", "current_signed_root_issued_at"])
    require_that(sorted(by_name[NAME_OF_THE_ORDINARY_LIST].keys()) == members_of_an_ordinary_answer, "the listing of an ordinary list changed: it must have the members it always had",
                 json.dumps(by_name[NAME_OF_THE_ORDINARY_LIST]))
    require_that(sorted(listing_before[NAME_OF_THE_ORDINARY_LIST].keys()) == members_of_an_ordinary_answer, "the listing of the empty ordinary list has other members")
    sealed_members = sorted(set(by_name[NAME_OF_THE_SEALED_LIST].keys()) - set(members_of_an_ordinary_answer))
    require_that(sealed_members == ["sealed_identifiers"], f"the listing of the sealed list has other new members than sealed_identifiers: {sealed_members}")
  scanned_forms = sum(len(make_every_form_of_an_identifier_that_a_publisher_must_not_publish(identifier)) for identifier in identifiers)
  print(f"      {len(identifiers)} agents enrolled over HTTP in a sealed and an ordinary list; {len(every_public_text)} public answers (listing, signed roots, every version of both files, both logs, "
        f"every enrollment answer) hold none of the {scanned_forms} scanned forms of the identifiers; the listing marks the sealed list and no other")
  evidence["check_2"] = {"agents": len(identifiers), "public_answers_scanned": len(every_public_text), "forms_scanned": scanned_forms}
  print("      PASS")


# ================================================================================================================================================================== check 3
# The publisher's checks come in layers, and this gate pins both: (1) the publisher's general pattern of a canonical identifier (urn:aid:[a-z0-9-]+:id- and four groups of five lower-case
# letters, nothing after the last letter) refuses what is not of that shape on EVERY kind of list, as agent_does_not_qualify; (2) only what passes (1) but is not of the grammar of the draft
# (a namespace other than global and test, a letter that is not one of the 19 consonants: the vowels and also l and y) is refused by a SEALED list, as identifier_cannot_be_sealed, and an
# ordinary list takes it.
THE_IDENTIFIERS_THAT_THE_GENERAL_PATTERN_OF_THE_PUBLISHER_REFUSES_ON_EVERY_KIND_OF_LIST = [
  ("a handle", "urn:aid:global:alice"),
  ("upper case", "urn:aid:global:id-BCDFG-hjkmn-pqrst-vwxzb"),
  ("a group of four", "urn:aid:global:id-bcdf-ghjkm-npqrs-tvwxz"),
  ("three groups", "urn:aid:global:id-bcdfg-hjkmn-pqrst"),
  ("five groups", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzb-cdfgh"),
  ("a line feed at the end", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzb\n"),
  ("a space at the end", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzb "),
  ("an empty text", ""),
  ("no urn prefix", "global:id-bcdfg-hjkmn-pqrst-vwxzb"),
  ("a look-alike letter (Cyrillic es for c)", "urn:aid:global:id-b\u0441dfg-hjkmn-pqrst-vwxzb")]
THE_IDENTIFIERS_THAT_ONLY_A_SEALED_LIST_REFUSES = [
  ("another namespace", "urn:aid:other:id-bcdfg-hjkmn-pqrst-vwxzb"),
  ("a namespace with a digit", "urn:aid:test2:id-bcdfg-hjkmn-pqrst-vwxzb"),
  ("a namespace with a hyphen", "urn:aid:test-net:id-bcdfg-hjkmn-pqrst-vwxzb"),
  ("vowels", "urn:aid:global:id-abcde-fghij-klmno-pqrst"),
  ("the letter l, which is no consonant of the alphabet", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzl"),
  ("the letter y, which is no consonant of the alphabet", "urn:aid:test:id-ybcdf-ghjkm-npqrs-tvwxz")]


def count_what_a_publisher_shows_of_a_list(publisher: ListPublisher, list_name: str) -> Tuple[int, int, str]:
  summary = [summary for summary in publisher.list_summaries() if summary.list_name == list_name][0]
  return summary.live_entry_count, len(publisher.get_public_log_entries(list_name, 0)), publisher.get_published_list_text(list_name)


def run_check_3_the_refusals(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, NUMBER_OF_CHECKS, "an identifier that is not a canonical AIRS identifier of the draft's grammar cannot be sealed (nothing changes); the layers and the order of the rules; one entry per identifier and per commitment")
  publisher, _ = make_a_fresh_publisher("refusals")
  publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign", "portable"), 20, "a sealed list", None, True))
  publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_ORDINARY_LIST, ("sovereign", "portable"), 20, "an ordinary list"))
  good_identifier = make_the_identifiers_of_the_world()[4]
  _, first_commitment = make_the_enrollment_commitment_of_an_agent(0)
  publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(first_commitment), make_the_credential(good_identifier))
  state_of_the_sealed_list_before = count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_SEALED_LIST)
  state_of_the_ordinary_list_before = count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_ORDINARY_LIST)
  number_of_agents_on_the_ordinary_list = 0
  for position, (description, bad_identifier) in enumerate(THE_IDENTIFIERS_THAT_THE_GENERAL_PATTERN_OF_THE_PUBLISHER_REFUSES_ON_EVERY_KIND_OF_LIST, start=1):
    _, commitment = make_the_enrollment_commitment_of_an_agent(100 + position)
    for list_name in (NAME_OF_THE_SEALED_LIST, NAME_OF_THE_ORDINARY_LIST):
      try:
        publisher.enroll_commitment_for_authenticated_agent(list_name, encode_field_element_as_wire_text(commitment), make_the_credential(bad_identifier, token_number=position))
      except EnrollmentRefused as refusal:
        require_that(refusal.reason_code == "agent_does_not_qualify", f"{description} on {list_name}: refused for another reason than the publisher's general pattern", refusal.reason_code)
      else:
        raise AssertionError(f"{description}: an identifier that is not of the publisher's general pattern was enrolled in {list_name}")
    require_that(count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_SEALED_LIST) == state_of_the_sealed_list_before
                 and count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_ORDINARY_LIST) == state_of_the_ordinary_list_before, f"{description}: a refused enrollment changed what the publisher shows")
  for position, (description, bad_identifier) in enumerate(THE_IDENTIFIERS_THAT_ONLY_A_SEALED_LIST_REFUSES, start=1):
    _, commitment = make_the_enrollment_commitment_of_an_agent(150 + position)
    try:
      publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(commitment), make_the_credential(bad_identifier, token_number=50 + position))
    except EnrollmentRefused as refusal:
      require_that(refusal.reason_code == "identifier_cannot_be_sealed", f"{description}: refused for another reason", refusal.reason_code)
      require_that(bad_identifier not in refusal.message and bad_identifier.split(":id-")[1] not in refusal.message, f"{description}: the refusal message names the identifier", refusal.message)
    else:
      raise AssertionError(f"{description}: an identifier that cannot be sealed was enrolled in a sealed list")
    require_that(count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_SEALED_LIST) == state_of_the_sealed_list_before, f"{description}: a refused enrollment changed what the publisher shows")
    receipt = publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_ORDINARY_LIST, encode_field_element_as_wire_text(commitment), make_the_credential(bad_identifier, token_number=50 + position))
    require_that(receipt.position == number_of_agents_on_the_ordinary_list, f"{description}: the ordinary list did not accept the same credential (the control)", str(receipt.position))
    number_of_agents_on_the_ordinary_list += 1
    state_of_the_ordinary_list_before = count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_ORDINARY_LIST)
  # the order of the rules: a tier that does not qualify is reported before the identifier that cannot be sealed (the identifier below passes the general pattern and is not of the grammar)
  _, commitment_for_the_tier_test = make_the_enrollment_commitment_of_an_agent(200)
  try:
    publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(commitment_for_the_tier_test), make_the_credential("urn:aid:other:id-bcdfg-hjkmn-pqrst-vwxzb", "declared"))
  except EnrollmentRefused as refusal:
    require_that(refusal.reason_code == "agent_does_not_qualify", "a tier that does not qualify was not reported before an identifier that cannot be sealed", refusal.reason_code)
  else:
    raise AssertionError("an agent of a tier that does not qualify was enrolled")
  # one entry per identifier and per commitment still hold on a sealed list
  _, another_commitment = make_the_enrollment_commitment_of_an_agent(201)
  try:
    publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(another_commitment), make_the_credential(good_identifier, token_number=300))
  except EnrollmentRefused as refusal:
    require_that(refusal.reason_code == "identifier_already_has_an_entry", "a second entry for one identifier was not refused as identifier_already_has_an_entry", refusal.reason_code)
  else:
    raise AssertionError("a second entry for one identifier was enrolled in a sealed list")
  try:
    publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(first_commitment), make_the_credential(make_the_identifiers_of_the_world()[0], token_number=301))
  except EnrollmentRefused as refusal:
    require_that(refusal.reason_code == "commitment_already_on_the_list", "a second entry for one commitment was not refused as commitment_already_on_the_list", refusal.reason_code)
  else:
    raise AssertionError("a commitment that is already on a sealed list was enrolled for another identifier")
  require_that(count_what_a_publisher_shows_of_a_list(publisher, NAME_OF_THE_SEALED_LIST) == state_of_the_sealed_list_before, "the refused enrollments changed what the publisher shows")
  print(f"      {len(THE_IDENTIFIERS_THAT_THE_GENERAL_PATTERN_OF_THE_PUBLISHER_REFUSES_ON_EVERY_KIND_OF_LIST)} identifiers of no canonical shape are refused by both kinds of list as "
        f"agent_does_not_qualify; {len(THE_IDENTIFIERS_THAT_ONLY_A_SEALED_LIST_REFUSES)} identifiers of the publisher's shape but not of the draft's grammar are each refused by the sealed list as "
        "identifier_cannot_be_sealed with nothing changed and the same credential enrolls in an ordinary list; a tier that does not qualify is reported first; one entry per identifier and "
        "per commitment still hold")
  # over HTTP: a 403 whose body names no identifier (the identity of the test helpers has lower-case letters with vowels, so it is not a canonical identifier of the grammar)
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(helpers.WORLD_CLOCK_UNIX_SECONDS)
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|http-refusal")) as service:
    atexit.register(lambda: __import__("shutil").rmtree(service.directory, ignore_errors=True))
    service.publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "a sealed list over http", None, True))
    identity = support.TestAgentIdentity(WORLD_SEED_TEXT + "|http-refused-agent")
    require_that(THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER.fullmatch(identity.canonical_identifier) is None,
                 "the identity of the test helpers is a canonical identifier of the grammar (this check needs one that is not)", identity.canonical_identifier)
    _, commitment = make_the_enrollment_commitment_of_an_agent(300)
    clock.advance(1)
    raw_request = support.build_signed_enrollment_request(
      base_url=service.base_url, identity=identity, access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now), list_name=NAME_OF_THE_SEALED_LIST,
      commitment_wire_text=encode_field_element_as_wire_text(commitment), created_unix_seconds=clock.unix_seconds_now)
    response = support.send_a_raw_request(raw_request)
    body_text = response.body_octets.decode("utf-8")
    require_that(response.status_code == 403, "the refusal over HTTP is not a 403", f"{response.status_code} {body_text}")
    require_that(json.loads(body_text)["error"] == "identifier_cannot_be_sealed", "the refusal over HTTP names another reason", body_text)
    require_that(identity.canonical_identifier not in body_text and identity.canonical_identifier.split(":id-")[1] not in body_text, "the body of the refusal names the identifier", body_text)
    clock.advance(1)  # the same refusal as the library's own client sees it (a new token: the first one was spent on the raw request)
    try:
      service.make_client().enroll_commitment_in_list(
        list_name=NAME_OF_THE_SEALED_LIST, commitment_wire_text=encode_field_element_as_wire_text(commitment), access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now),
        confirmation_jwk=identity.confirmation_jwk, sign_signature_base_with_confirmation_key=identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=clock.unix_seconds_now)
    except ListPublisherRefusedRequest as refusal_seen_by_the_client:
      require_that(refusal_seen_by_the_client.status_code == 403 and refusal_seen_by_the_client.reason_code == "identifier_cannot_be_sealed",
                   "the client does not report the refusal as a 403 identifier_cannot_be_sealed", str(refusal_seen_by_the_client))
      require_that(identity.canonical_identifier not in refusal_seen_by_the_client.message, "the message of the refusal as the client reports it names the identifier", refusal_seen_by_the_client.message)
    else:
      raise AssertionError("the client enrolled an agent whose identifier cannot be sealed")
    listing = {entry["list_name"]: entry for entry in service.make_client().fetch_publisher_listing()["lists"]}
    require_that(listing[NAME_OF_THE_SEALED_LIST]["live_entry_count"] == 0 and listing[NAME_OF_THE_SEALED_LIST]["list_version"] == 1, "a refused enrollment over HTTP changed the sealed list")
  print("      over HTTP the same refusal is a 403 identifier_cannot_be_sealed whose body names no identifier (raw request and the library's client), and the list is unchanged")
  evidence["check_3"] = {"identifiers_refused_on_every_kind_of_list": [description for description, _ in THE_IDENTIFIERS_THAT_THE_GENERAL_PATTERN_OF_THE_PUBLISHER_REFUSES_ON_EVERY_KIND_OF_LIST],
                         "identifiers_refused_only_by_a_sealed_list": [description for description, _ in THE_IDENTIFIERS_THAT_ONLY_A_SEALED_LIST_REFUSES], "http_status": 403}
  print("      PASS")


# ================================================================================================================================================================== check 4
def run_check_4_a_list_is_at_most_one_kind(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, NUMBER_OF_CHECKS, "a list is at most one kind (ordinary, rate or sealed); creating a list that exists changes nothing; the listing of a rate list has no sealed member")
  publisher, _ = make_a_fresh_publisher("kinds")
  try:
    publisher.create_list_if_absent(ListDefinition("both-kinds", ("sovereign",), 20, "refused", 3, True))
  except ValueError:
    pass
  else:
    raise AssertionError("a list that is both a rate list and a sealed list was made")
  for bad_flag in ("yes", 1, None, 0):
    try:
      publisher.create_list_if_absent(ListDefinition("bad-flag", ("sovereign",), 20, "refused", None, bad_flag))  # type: ignore[arg-type]
    except TypeError:
      continue
    raise AssertionError(f"a list with the sealed flag {bad_flag!r} was made but the flag must be a bool")
  require_that(publisher.list_summaries() == [], "a refused list was made nevertheless")
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "sealed", None, True)) is True, "the sealed list could not be made")
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "second definition: not sealed", None, False)) is False,
               "a second definition of an existing list was accepted")
  require_that(publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "third definition: a rate list", 5, False)) is False,
               "a third definition of an existing list was accepted")
  require_that([summary.sealed_identifiers for summary in publisher.list_summaries()] == [True] and publisher.list_summaries()[0].ticket_limit_per_period is None,
               "a second definition changed the kind of an existing list")
  require_that(publisher.create_list_if_absent(ListDefinition("rate-list", ("sovereign",), 20, "rate", 3)) is True, "the rate list could not be made")
  by_name = {summary.list_name: summary for summary in publisher.list_summaries()}
  require_that(by_name["rate-list"].sealed_identifiers is False and by_name["rate-list"].ticket_limit_per_period == 3, "the summary of the rate list is wrong")
  print("      a sealed rate list is a ValueError, a flag that is not a bool is a TypeError (4 kinds of flag), a second definition of an existing list changes nothing, and the rate list is not sealed")
  evidence["check_4"] = {"refused_definitions": 5}
  print("      PASS")


# ================================================================================================================================================================== check 5
def make_an_old_database_by_taking_both_columns_out_of_the_lists_table(database_path: Path) -> None:
  """The `lists` table as it was before rate lists and sealed lists existed (five columns), made by SQL from the data that the current library wrote (the other tables did not change)."""
  connection = sqlite3.connect(str(database_path), isolation_level=None)
  try:
    connection.executescript("""
      CREATE TABLE lists_in_the_old_schema (
        list_name TEXT PRIMARY KEY, tree_depth INTEGER NOT NULL, qualifying_trust_tiers_json TEXT NOT NULL, description_text TEXT NOT NULL, current_version INTEGER NOT NULL);
      INSERT INTO lists_in_the_old_schema SELECT list_name, tree_depth, qualifying_trust_tiers_json, description_text, current_version FROM lists;
      DROP TABLE lists;
      ALTER TABLE lists_in_the_old_schema RENAME TO lists;
    """)
  finally:
    connection.close()


def read_the_column_names_of_the_lists_table(database_path: Path) -> List[str]:
  connection = sqlite3.connect(str(database_path))
  try:
    return [row[1] for row in connection.execute("PRAGMA table_info(lists)").fetchall()]
  finally:
    connection.close()


def run_check_5_an_old_database(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, NUMBER_OF_CHECKS, "a database made before rate lists and sealed lists existed is opened, migrated once, and its list stays an ordinary list with the commitments as leaves")
  publisher, directory = make_a_fresh_publisher("old-database")
  publisher.create_list_if_absent(ListDefinition("old-list", ("sovereign",), 20, "a list made before sealed lists existed"))
  commitments = []
  for agent_number in range(3):
    _, commitment = make_the_enrollment_commitment_of_an_agent(400 + agent_number)
    commitments.append(commitment)
    publisher.enroll_commitment_for_authenticated_agent("old-list", encode_field_element_as_wire_text(commitment), make_the_credential(make_the_identifiers_of_the_world()[agent_number], token_number=agent_number))
  text_before = publisher.get_published_list_text("old-list")
  record_before = publisher.get_current_signed_root_record("old-list")
  database_path = directory / "publisher.sqlite"
  make_an_old_database_by_taking_both_columns_out_of_the_lists_table(database_path)
  columns_of_the_old_table = read_the_column_names_of_the_lists_table(database_path)
  require_that("ticket_limit_per_period" not in columns_of_the_old_table and "sealed_identifiers" not in columns_of_the_old_table, "the old database still has a new column", str(columns_of_the_old_table))
  reopened = ListPublisher(database_path, world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT), clock_returning_unix_seconds=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS)
  columns_after = read_the_column_names_of_the_lists_table(database_path)
  require_that(columns_after.count("ticket_limit_per_period") == 1 and columns_after.count("sealed_identifiers") == 1, "the migration did not add each column exactly once", str(columns_after))
  require_that(reopened.get_published_list_text("old-list") == text_before, "the published file of the old list changed after the migration")
  require_that(reopened.get_current_signed_root_record("old-list") == record_before, "the current signed root of the old list changed after the migration")
  require_that(parse_published_list_text(text_before).entries == tuple(commitments), "the leaves of the old list are not the commitments")
  summary = reopened.list_summaries()[0]
  require_that(summary.sealed_identifiers is False and summary.ticket_limit_per_period is None, "the old list is not an ordinary list after the migration", str(summary))
  ListPublisher(database_path, world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT), clock_returning_unix_seconds=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS)
  require_that(read_the_column_names_of_the_lists_table(database_path) == columns_after, "a second opening changed the columns")
  # the migrated database takes the new kinds of list, and the old list takes new agents as before
  require_that(reopened.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "sealed, in an old database", None, True)) is True, "the sealed list could not be made in the migrated database")
  require_that(reopened.create_list_if_absent(ListDefinition("rate-list", ("sovereign",), 20, "rate, in an old database", 2)) is True, "the rate list could not be made in the migrated database")
  _, new_commitment = make_the_enrollment_commitment_of_an_agent(410)
  identifier_of_the_new_agent = make_the_identifiers_of_the_world()[3]
  reopened.enroll_commitment_for_authenticated_agent("old-list", encode_field_element_as_wire_text(new_commitment), make_the_credential(identifier_of_the_new_agent, token_number=10))
  reopened.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SEALED_LIST, encode_field_element_as_wire_text(new_commitment), make_the_credential(identifier_of_the_new_agent, token_number=11))
  require_that(parse_published_list_text(reopened.get_published_list_text("old-list")).entries == tuple(commitments) + (new_commitment,), "the old list did not take a new agent as before")
  require_that(parse_published_list_text(reopened.get_published_list_text(NAME_OF_THE_SEALED_LIST)).entries
               == (compute_the_sealed_entry_with_this_gates_own_formula(new_commitment, identifier_of_the_new_agent),), "the sealed list of the migrated database has another leaf than this file's formula")
  print(f"      the old schema ({', '.join(columns_of_the_old_table)}) is migrated once (a second opening changes nothing); the old list keeps its file, its signed root and its leaves (the commitments); "
        "a sealed list and a rate list can then be made in the same database")
  evidence["check_5"] = {"columns_before": columns_of_the_old_table, "columns_after": columns_after}
  print("      PASS")


# ================================================================================================================================================================== check 6
def run_check_6_end_to_end_with_a_real_proof(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, NUMBER_OF_CHECKS, "end to end over HTTP with a REAL proof: the list and the root from the publisher, the box opens to the identifier of the TOKEN; no other identifier can be sealed")
  identifiers = make_the_identifiers_of_the_world()
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(helpers.WORLD_CLOCK_UNIX_SECONDS)
  r5_module = helpers.load_python_r5_module()
  r1_module = phase2_helpers.load_python_recipe_module("scoped-nickname-presentation")
  disclosure_agent_secret = world_builder.derive_test_secret_from_seed_text_and_index(WORLD_SEED_TEXT + "|disclosure-agent", 0)
  disclosure_agent_key = derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret)
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT + "|http-e2e")) as service:
    atexit.register(lambda: __import__("shutil").rmtree(service.directory, ignore_errors=True))
    service.publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SEALED_LIST, ("sovereign",), 20, "a sealed list over http", None, True))
    service.publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_ORDINARY_LIST, ("sovereign",), 20, "an ordinary list over http"))
    client = service.make_client()
    secrets_of_the_agents = []
    for agent_number, identifier in enumerate(identifiers[:4]):
      secret, commitment = make_the_enrollment_commitment_of_an_agent(agent_number)
      secrets_of_the_agents.append(secret)
      identity = make_an_agent_identity_with_this_identifier(f"{WORLD_SEED_TEXT}|e2e-agent|{agent_number}", identifier)
      for list_name in (NAME_OF_THE_SEALED_LIST, NAME_OF_THE_ORDINARY_LIST):
        clock.advance(1)
        client.enroll_commitment_in_list(
          list_name=list_name, commitment_wire_text=encode_field_element_as_wire_text(commitment), access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now),
          confirmation_jwk=identity.confirmation_jwk, sign_signature_base_with_confirmation_key=identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=clock.unix_seconds_now)
    sealed_record, sealed_text = client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_SEALED_LIST)
    ordinary_record, ordinary_text = client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(NAME_OF_THE_ORDINARY_LIST)
    publisher_keys = [service.publisher_public_key_hexadecimal]
    origin, period = "https://shop.example", "2026-12"
    now = clock.unix_seconds_now + 10

    def create_r5_presentation(secret: int, identifier_text: str, list_text: str, record: Dict[str, Any], challenge: str, engine: Any = None) -> Dict[str, Any]:
      return r5_module.create_sealed_identifier_presentation(
        secret_scalar=secret, canonical_identifier_text=identifier_text, published_list_text=list_text, signed_root_record=record, trusted_publisher_public_keys_hexadecimal=publisher_keys,
        relying_party_origin=origin, nickname_period=period, challenge=challenge, disclosure_agent_public_key=disclosure_agent_key, minimum_list_size=2, now_unix_seconds=now,
        groth16_proof_generation_engine=engine)

    def expect_no_presentation_can_be_made(description: str, function_that_makes_one) -> None:
      try:
        function_that_makes_one()
      except PresentationCannotBeCreated as refusal:
        require_that(refusal.reason_code == "entry_not_on_the_list", f"{description}: refused for another reason", refusal.reason_code)
        return
      raise AssertionError(f"{description}: a presentation was made")

    challenge = helpers.make_fresh_challenge_wire_text()
    started = time.time()
    presentation = create_r5_presentation(secrets_of_the_agents[0], identifiers[0], sealed_text, sealed_record, challenge)
    seconds_to_create = time.time() - started
    started = time.time()
    verdict = r5_module.verify_sealed_identifier_presentation(
      presentation=presentation, relying_party_origin=origin, nickname_period=period, expected_challenge=challenge, disclosure_agent_public_key=disclosure_agent_key,
      trusted_signed_list_roots=trust_signed_list_roots([sealed_record], publisher_keys), minimum_list_size=2, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=now)
    seconds_to_verify = time.time() - started
    require_that(verdict.is_valid is True, "the relying party did not accept a presentation made from the list and the root that the publisher published", str(verdict))
    disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
      box_opening_method=BoxOpeningWithOneSecretKey(disclosure_agent_secret), decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "gate C5.3: granted"),
      request_log=DisclosureRequestLogHeldInProcessMemory(), now_unix_seconds_function=lambda: now)
    outcome = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=verdict.box, evidence_octets=b"gate C5.3", requester_text="gate C5.3")
    require_that(outcome.was_opened is True and outcome.canonical_identifier_text == identifiers[0], "the Disclosure Agent did not open the box to the identifier of the agent's token", str(outcome))
    # the agent cannot seal another identifier than the one the publisher bound, nor use another kind of list
    engine_that_must_not_be_called = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
    expect_no_presentation_can_be_made("the secret of agent 0 with the identifier of agent 1", lambda: create_r5_presentation(
      secrets_of_the_agents[0], identifiers[1], sealed_text, sealed_record, helpers.make_fresh_challenge_wire_text(), engine_that_must_not_be_called))
    expect_no_presentation_can_be_made("an R5 presentation from the ordinary list's file", lambda: create_r5_presentation(
      secrets_of_the_agents[0], identifiers[0], ordinary_text, ordinary_record, helpers.make_fresh_challenge_wire_text(), engine_that_must_not_be_called))
    expect_no_presentation_can_be_made("an R1 presentation from the sealed list's file", lambda: r1_module.create_scoped_nickname_presentation(
      secret_scalar=secrets_of_the_agents[0], published_list_text=sealed_text, signed_root_record=sealed_record, trusted_publisher_public_keys_hexadecimal=publisher_keys,
      relying_party_origin=origin, nickname_period=period, challenge=helpers.make_fresh_challenge_wire_text(), minimum_list_size=2, now_unix_seconds=now,
      groth16_proof_generation_engine=engine_that_must_not_be_called))
    require_that(engine_that_must_not_be_called.number_of_calls == 0, "a refused attempt reached the proof engine: it was refused only after a proof was made", str(engine_that_must_not_be_called.number_of_calls))
  print(f"      a REAL presentation from the list and the signed root of the real publisher (created in {seconds_to_create:.1f} s, verified in {seconds_to_verify:.1f} s) is accepted and the Disclosure "
        "Agent opens the box to the identifier of the agent's token; the same secret with another identifier, an R5 presentation from the ordinary file and an R1 presentation from the sealed file "
        "are each refused as entry_not_on_the_list before any proof")
  evidence["check_6"] = {"seconds_to_create_a_real_proof_and_presentation": round(seconds_to_create, 2), "seconds_to_verify_it_in_pure_python": round(seconds_to_verify, 2)}
  print("      PASS")


# ================================================================================================================================================================== check 7
def run_check_7_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, NUMBER_OF_CHECKS, "negative controls: the scan, the formula of the entry and the old-database transformation are themselves checked")
  identifier = make_the_identifiers_of_the_world()[4]
  number = compute_the_identifier_number_with_this_gates_own_encoding(identifier)
  consonants = identifier.split(":id-")[1].replace("-", "")
  require_that(find_the_forms_of_identifiers_in_a_text([identifier], f"a text that holds {identifier} in the middle"), "the scan does not find a planted identifier")
  require_that(find_the_forms_of_identifiers_in_a_text([identifier], f"a text that holds the number {number} in the middle"), "the scan does not find a planted number")
  require_that(find_the_forms_of_identifiers_in_a_text([identifier], f"a text that holds the consonants {consonants} in the middle"), "the scan does not find planted consonants")
  require_that(find_the_forms_of_identifiers_in_a_text([identifier], f"a text that holds {format(number, 'x')} in hexadecimal"), "the scan does not find a planted hexadecimal number")
  require_that(not find_the_forms_of_identifiers_in_a_text([identifier], "a clean text with a list of 12345 and some words"), "the scan finds something in clean text")
  commitment = 123456789
  base = compute_the_sealed_entry_with_this_gates_own_formula(commitment, identifier)
  require_that(base != compute_the_sealed_entry_with_this_gates_own_formula(commitment + 1, identifier), "this file's formula of the entry does not depend on the commitment")
  require_that(base != compute_the_sealed_entry_with_this_gates_own_formula(commitment, make_the_identifiers_of_the_world()[3]), "this file's formula of the entry does not depend on the identifier")
  require_that(base != compute_the_sealed_entry_with_this_gates_own_formula(commitment, identifier.replace(":global:", ":test:")), "this file's formula of the entry does not depend on the namespace")
  publisher, directory = make_a_fresh_publisher("control-of-the-old-database")
  columns_before = read_the_column_names_of_the_lists_table(directory / "publisher.sqlite")
  require_that("ticket_limit_per_period" in columns_before and "sealed_identifiers" in columns_before, "a database of the current library lacks a column (the control needs both)", str(columns_before))
  del publisher
  make_an_old_database_by_taking_both_columns_out_of_the_lists_table(directory / "publisher.sqlite")
  columns_after = read_the_column_names_of_the_lists_table(directory / "publisher.sqlite")
  require_that(columns_after == ["list_name", "tree_depth", "qualifying_trust_tiers_json", "description_text", "current_version"], "the transformation did not make the old schema", str(columns_after))
  print("      the scan finds a planted identifier, number, consonants and hexadecimal number and nothing in clean text; the formula of the entry changes with the commitment, the identifier and the "
        "namespace; the old-database transformation leaves exactly the five old columns")
  evidence["check_7"] = {"forms_scanned_for": ["text", "consonants", "decimal", "hexadecimal", "wire text"]}
  print("      PASS")


CHECKS = [
  ("the leaf of a sealed list", lambda evidence: run_check_1_the_leaf_of_a_sealed_list(evidence)),
  ("what a sealed list makes public", lambda evidence: run_check_2_what_a_sealed_list_makes_public(evidence)),
  ("the refusals", lambda evidence: run_check_3_the_refusals(evidence)),
  ("a list is at most one kind", lambda evidence: run_check_4_a_list_is_at_most_one_kind(evidence)),
  ("an old database", lambda evidence: run_check_5_an_old_database(evidence)),
  ("end to end with a real proof", lambda evidence: run_check_6_end_to_end_with_a_real_proof(evidence)),
  ("negative controls", lambda evidence: run_check_7_negative_controls(evidence))]


def main() -> None:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the number of checks is wrong")
  evidence: Dict[str, Any] = {"gate": "C5.3", "checks_run": NUMBER_OF_CHECKS}
  started = time.time()
  for _, check in CHECKS:
    check(evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  evidence_path = toolchain.write_evidence_json("phase_c5_3_r5_publisher_sealed_lists", evidence)
  print(f"      wrote {evidence_path}")
  print("\n=== ALL PHASE 5 R5 PUBLISHER SEALED LISTS (C5.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
