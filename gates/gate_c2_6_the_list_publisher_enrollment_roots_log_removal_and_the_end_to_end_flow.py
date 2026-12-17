"""Phase 2 gate C2.6 THE LIST PUBLISHER -- enrollment, signed roots, the public log, removal and the whole flow from an agent joining a list to a relying party accepting its proof.
Contract RC-03 (a)-(d), RC-14, RC-20 (reissue), RC-21; PHASE_GATES C2.6 ("publisher integration").
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost sockets only; no other network.

What is under test is the REAL publisher stack: ListPublisher (SQLite), the WSGI application served by a threading server on a real socket, the HTTP client and roots cache, the request
authentication (AIRS access token + RFC 9421 signature through the vendored module), the public-log auditor, and -- in check 13 -- the real provers and verifiers of both languages.
The Registrar, the agents' keys and the clock are test doubles OUTSIDE the component (tools/publisher_test_support.py); nothing inside the component is replaced except where a check
PLANTS a faulty publisher on purpose as a negative control.

The expectations below are written HERE, by hand, from the meaning of the contract; none of them is copied from a library's output.

Checks -- GATED vs REPORTED:
   1. joining over HTTP: GATED -- the published list holds exactly the commitments in join order; every enrollment makes a new version whose signed root equals an independently built
      Merkle root and covers list name, version, entry count, time, depth and root (changing any one field breaks the signature); a list name with "/", ":" and "@" round-trips.
   2. qualification by the tier of the binding used: GATED -- only the tiers a list names may join; claims that merely ASSERT a higher tier (maxActiveTrustTier, registrar assertion,
      a top-level trust_tier) do not count; the same identifier may join two different lists.
   3. one live entry per identifier and per commitment: GATED -- refused with 409; 8 simultaneous requests of one identifier: exactly one wins; two publisher objects on one database
      (two processes) likewise; 8 different agents all join with distinct positions and consecutive versions; negative control: a planted check-then-act publisher is caught.
   4. the request must be authenticated: GATED -- 23 ways to be wrong (no or foreign signature, changed body or list or commitment, other URI or host, replay, stale or future
      signature, short nonce, wrong scheme, oversized or odd bodies ...) each get the exact refusal and CHANGE NOTHING; the honest control and a spoofed Host header are accepted.
   5. the access token must be valid: GATED -- 24 defective tokens (audience, expiry, lifetime, signature, key, algorithm, header tricks, issuer, confirmation key, claims, edited
      payload, authority unavailable ...) each get the exact reason code with 401 and change nothing.
   6. nothing private is public: GATED -- no identifier, token, nonce or signature appears in any public answer, error body, header or public method result; the same scan finds
      them in the private database (positive control) and in two planted leaking publishers (negative controls); database file 0600.
   7. the public log: GATED -- the auditor accepts the real log, also resumed in the middle; and rejects 13 kinds of damage, including a history rewritten by the key holder when the
      auditor remembers an earlier hash.
   8. every version can be rebuilt: GATED -- for every version of every list, the published list of that version rebuilds exactly the root that was signed for it.
   9. the HTTP interface is robust: GATED -- wrong methods, paths, queries, body limits, a stalled upload, 56 odd URLs: never a 5xx, always JSON, CORS only on the public reads.
  10. removal and re-issue: GATED -- entries of identifiers that stop qualifying (or are no longer operational) are removed in ONE new version, the position stays with leaf 0, positions
      are never reused, old versions stay rebuildable, the tier lookups run outside the write transaction, a re-issued root keeps version and root and moves the time.
  11. the clients: GATED -- a record signed by another key, or naming another list, is refused; plain http, redirects and oversized answers are refused; the roots cache drops roots older
      than the window and keeps serving what it has while the publisher is down.
  12. restart, key binding and files: GATED -- a restarted publisher sees everything; another signing key on the same database is refused; database and key file are owner-only.
  13. END TO END with real proofs: GATED -- 101 agents join by HTTP (one with the vault), the newest signed root and list are fetched by the client, a real R1 presentation is made by
      the Python prover and verified by BOTH verifiers against roots from the cache; a removed agent cannot prove against the newest root, can still prove against an older one inside
      the window (documented limit of rule 4), and cannot once that root has aged out; a re-issued root keeps an honest agent's old presentation valid past the window.

Artifact: evidence/phase_c2_6_the_list_publisher.json
Approximate runtime: about 1 minute (3 real proofs, 101 enrollments over HTTP, 8 pure-Python verifications and 1 JavaScript verification).
"""
import base64
import concurrent.futures
import copy
import http.client
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import socket
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from wsgiref.simple_server import make_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import publisher_test_support as support  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import PerListSecretVault  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.secret_sealing_backends import SoftwareKeyFileSealingBackend  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients import (HttpTransport, HttpResponse, ListPublisherAnswerNotTrusted, ListPublisherHttpClient,  # noqa: E402
                                                         ListPublisherRefusedRequest, TrustedPublisherRootsCache, UrllibHttpTransport)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.public_log_chain import (EMPTY_LOG_HASH_HEXADECIMAL, PublicLogChainBroken,  # noqa: E402
                                                                       compute_public_log_entry_hash_hexadecimal,
                                                                       verify_public_log_entries_form_an_unbroken_chain_or_raise)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, parse_published_list_text, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (SignedRootRecordError, create_signed_root_record,  # noqa: E402
                                                                          generate_publisher_signing_seed_and_public_key_hexadecimal,
                                                                          select_newest_signed_root_record_of_a_list, trust_signed_list_roots,
                                                                          verify_signed_root_record_against_trusted_publisher_keys)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import (AGENT_CREDENTIAL_REJECTION_REASON_CODES, AgentCredentialRejected,  # noqa: E402
                                                                                       FixedIssuerAuthorityLookup, ValidatedAgentCredential)
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import (ListDefinition, ListPublisher, PublisherKeyDoesNotMatchTheDatabase,  # noqa: E402
                                                                               EnrollmentRefused, load_or_create_publisher_signing_seed_from_key_file)

TIERS_OF_THE_OPEN_LIST = ("sovereign", "portable", "enclave")
EPOCH = 1800000000
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_6"
ORIGIN = "https://shop.example"
PERIOD = "2026-12"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def commitment_text_of_a_number(number: int) -> str:
  """A well-formed commitment for tests of the publisher's mechanics (the publisher cannot and does not check that a commitment came from a secret)."""
  return encode_field_element_as_wire_text(10 ** 40 + number)


def expected_root_text_of(list_name: str, list_version: int, leaves: List[int], tree_depth: int) -> str:
  return encode_field_element_as_wire_text(PublishedList(list_name, list_version, leaves).build_merkle_tree(tree_depth).root)


class Scenario:
  """One registrar + one manual clock + one running publisher, with short helpers for what almost every check does."""

  def __init__(self, registrar=None, clock=None, **service_options):
    self.registrar = registrar if registrar is not None else support.LocalTestRegistrar()
    self.clock = clock if clock is not None else support.ManualClock(EPOCH)
    self.service = support.RunningListPublisherService(self.registrar, self.clock, **service_options)
    self.client = self.service.make_client()
    self.public_texts_seen: List[str] = []  # every answer body and header block this scenario saw (for the "nothing private is public" scan)
    self.secret_strings_of_this_scenario: List[str] = []

  def __enter__(self):
    self.service.__enter__()
    return self

  def __exit__(self, *information):
    self.service.__exit__(*information)

  @property
  def publisher(self) -> ListPublisher:
    return self.service.publisher

  def create_list(self, list_name: str, tiers=TIERS_OF_THE_OPEN_LIST, depth: int = 8, description: str = "gate test list") -> None:
    require_that(self.publisher.create_list_if_absent(ListDefinition(list_name, tuple(tiers), depth, description)) is True, f"the list {list_name!r} could not be created")

  def new_identity(self, seed_text: str) -> support.TestAgentIdentity:
    identity = support.TestAgentIdentity(seed_text)
    self.secret_strings_of_this_scenario.append(identity.canonical_identifier)
    self.secret_strings_of_this_scenario.append(identity.canonical_identifier.split(":")[-1])
    return identity

  def token_for(self, identity: support.TestAgentIdentity, tier: str, **overrides) -> str:
    token = self.registrar.issue_token_text(identity, tier, overrides.pop("issued_at_unix_seconds", self.clock.unix_seconds_now), **overrides)
    self.secret_strings_of_this_scenario.append(token)
    self.secret_strings_of_this_scenario.append(token.split(".")[1])
    return token

  def enroll(self, identity: support.TestAgentIdentity, tier: str, list_name: str, commitment_wire_text: str, **token_overrides):
    """The honest agent's way in (the real client). Returns the EnrollmentReceipt or raises ListPublisherRefusedRequest."""
    return self.client.enroll_commitment_in_list(
      list_name=list_name, commitment_wire_text=commitment_wire_text, access_token_text=self.token_for(identity, tier, **token_overrides), confirmation_jwk=identity.confirmation_jwk,
      sign_signature_base_with_confirmation_key=identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=self.clock.unix_seconds_now)

  def raw_request(self, identity, tier, list_name, commitment_wire_text, token_overrides=None, **request_options) -> support.RawEnrollmentRequest:
    token = self.token_for(identity, tier, **(token_overrides or {}))
    request = support.build_signed_enrollment_request(
      base_url=self.service.base_url, identity=identity, access_token_text=token, list_name=list_name, commitment_wire_text=commitment_wire_text,
      created_unix_seconds=request_options.pop("created_unix_seconds", self.clock.unix_seconds_now), **request_options)
    for header_name in ("Signature", "Signature-Input"):
      if header_name in request.headers:
        self.secret_strings_of_this_scenario.append(request.headers[header_name])
        match = re.search(r'nonce="([^"]+)"', request.headers.get("Signature-Input", ""))
        if match:
          self.secret_strings_of_this_scenario.append(match.group(1))
    return request

  def send(self, request: support.RawEnrollmentRequest) -> Tuple[int, Dict[str, Any], HttpResponse]:
    response = support.send_a_raw_request(request)
    self.public_texts_seen.append(response.body_octets.decode("utf-8", "replace") + json.dumps(response.headers))
    document = json.loads(response.body_octets.decode("utf-8"))
    return response.status_code, document, response

  def snapshot(self, list_name: str) -> Dict[str, Any]:
    return {"record": self.publisher.get_current_signed_root_record(list_name), "log_length": len(self.publisher.get_public_log_entries(list_name, 0, 100000)),
            "text": self.publisher.get_published_list_text(list_name)}


def require_nothing_changed(before: Dict[str, Any], after: Dict[str, Any], description: str) -> None:
  require_that(before == after, f"{description}: the list changed although the request was refused")


def expect_refusal(action, expected_status: int, expected_reason: str, description: str) -> None:
  try:
    action()
  except ListPublisherRefusedRequest as refusal:
    require_that((refusal.status_code, refusal.reason_code) == (expected_status, expected_reason),
                 f"{description}: expected {expected_status} {expected_reason}, got {refusal.status_code} {refusal.reason_code}")
    return
  raise AssertionError(f"{description}: the request was accepted but must be refused with {expected_status} {expected_reason}")


# ==========================================================================================================================================================================
# 1. joining over HTTP

def check_1_joining_over_http(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6.example/list:one@2026"  # every character the list name pattern allows beyond letters and digits except the plain ones
    scenario.create_list(list_name, depth=8, description="the list of check 1")
    require_that(scenario.publisher.create_list_if_absent(ListDefinition(list_name, ("sovereign",), 12, "changed?")) is False, "creating a list that exists must report False")
    listing = scenario.client.fetch_publisher_listing()
    expected_listing_entry = {"list_name": list_name, "list_version": 1, "live_entry_count": 0, "qualifying_trust_tiers": list(TIERS_OF_THE_OPEN_LIST), "tree_depth": 8,
                              "description": "the list of check 1", "current_signed_root_issued_at": EPOCH}
    require_that(listing["publisher_public_key"] == scenario.service.publisher_public_key_hexadecimal and listing["lists"] == [expected_listing_entry],
                 "the publisher's listing is not what was created (and creating the list again must not change it)", json.dumps(listing))
    first_records = scenario.client.fetch_signed_root_records(list_name)
    require_that(len(first_records) == 1 and first_records[0]["list_version"] == 1 and first_records[0]["entry_count"] == 0 and first_records[0]["issued_at"] == EPOCH
                 and first_records[0]["root"] == expected_root_text_of(list_name, 1, [], 8), "the first signed root of an empty list is wrong")

    tiers_in_join_order = ["sovereign", "portable", "enclave", "sovereign", "portable"]
    commitments_in_join_order: List[int] = []
    records_in_join_order: List[Dict[str, Any]] = []
    for join_index, tier in enumerate(tiers_in_join_order):
      scenario.clock.advance(10)
      commitment_number = 10 ** 40 + join_index
      commitments_in_join_order.append(commitment_number)
      identity = scenario.new_identity(f"check1-agent-{join_index}")
      receipt = scenario.enroll(identity, tier, list_name, encode_field_element_as_wire_text(commitment_number))
      expected_version = join_index + 2  # version 1 was the empty list
      require_that(receipt.position == join_index and receipt.list_version == expected_version, f"join {join_index}: position/version are {receipt.position}/{receipt.list_version}")
      record = receipt.signed_root_record
      require_that((record["list_name"], record["list_version"], record["entry_count"], record["issued_at"], record["tree_depth"]) ==
                   (list_name, expected_version, join_index + 1, scenario.clock.unix_seconds_now, 8), f"join {join_index}: the signed record names the wrong list/version/count/time/depth")
      require_that(record["root"] == expected_root_text_of(list_name, expected_version, commitments_in_join_order, 8),
                   f"join {join_index}: the signed root is not the root of the commitments in join order (independently built)")
      require_that(record["publisher_public_key"] == scenario.service.publisher_public_key_hexadecimal, "the record names another publisher key")
      records_in_join_order.append(record)
    final_record, final_text = scenario.client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(list_name)
    require_that(final_record == records_in_join_order[-1], "the newest signed record is not the last one issued")
    require_that(final_text == render_published_list_text(PublishedList(list_name, 6, commitments_in_join_order)),
                 "the published list is not exactly the commitments in join order", final_text)
    for historic_version in range(1, 7):
      expected_text = render_published_list_text(PublishedList(list_name, historic_version, commitments_in_join_order[:historic_version - 1]))
      require_that(scenario.client.fetch_published_list_text(list_name, historic_version) == expected_text, f"the published list of version {historic_version} is not rebuilt exactly")

    tampered_variants = {"list_name": "gate-c2-6.example/list:two@2026", "list_version": final_record["list_version"] + 1, "entry_count": final_record["entry_count"] + 1,
                         "issued_at": final_record["issued_at"] + 1, "tree_depth": 9, "root": expected_root_text_of(list_name, 6, commitments_in_join_order[:3], 8),
                         "publisher_public_key": "11" * 32, "signature": ("0" if final_record["signature"][0] != "0" else "1") + final_record["signature"][1:]}
    for field_name, replacement in tampered_variants.items():
      modified = dict(final_record)
      modified[field_name] = replacement
      try:
        verify_signed_root_record_against_trusted_publisher_keys(modified, [scenario.service.publisher_public_key_hexadecimal])
      except SignedRootRecordError:
        continue
      raise AssertionError(f"a signed record with its {field_name} changed still verifies: that field is not covered by the signature")
    print(f"      5 joins (3 tiers): positions 0..4, versions 2..6, every signed root equals an independently built Merkle root; the list file is exactly the commitments in join order")
    print(f"      all 6 versions rebuild exactly; changing any one of the 8 record fields ({', '.join(tampered_variants)}) breaks verification; a list name with '/', ':' and '@' round-trips")
    evidence["check_1"] = {"joins": 5, "versions": 6, "tampered_fields": sorted(tampered_variants)}


# ==========================================================================================================================================================================
# 2. qualification

def check_2_qualification_by_the_tier_of_the_binding_used(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    open_list, strict_list = "gate-c2-6-open", "gate-c2-6-sovereign-only"
    scenario.create_list(open_list, TIERS_OF_THE_OPEN_LIST)
    scenario.create_list(strict_list, ("sovereign",))
    expected_status = {"sovereign": True, "portable": True, "enclave": True, "virtual": False, "declared": False}
    for number, (tier, may_join) in enumerate(expected_status.items()):
      identity = scenario.new_identity(f"check2-tier-{tier}")
      before = scenario.snapshot(open_list)
      if may_join:
        require_that(scenario.enroll(identity, tier, open_list, commitment_text_of_a_number(number)).position == number, f"a {tier} agent could not join the open list")
      else:
        expect_refusal(lambda: scenario.enroll(identity, tier, open_list, commitment_text_of_a_number(number)), 403, "agent_does_not_qualify", f"a {tier} agent on the open list")
        require_nothing_changed(before, scenario.snapshot(open_list), f"{tier} refused")
    require_that(scenario.snapshot(open_list)["record"]["entry_count"] == 3, "the open list must hold exactly the three qualifying agents")
    portable_agent = scenario.new_identity("check2-portable-on-strict")
    expect_refusal(lambda: scenario.enroll(portable_agent, "portable", strict_list, commitment_text_of_a_number(20)), 403, "agent_does_not_qualify", "a portable agent on the sovereign-only list")
    sovereign_agent = scenario.new_identity("check2-sovereign-on-both")
    require_that(scenario.enroll(sovereign_agent, "sovereign", strict_list, commitment_text_of_a_number(21)).position == 0, "a sovereign agent could not join the strict list")
    # the same identifier on a SECOND list with another commitment: one entry per identifier PER LIST
    require_that(scenario.enroll(sovereign_agent, "sovereign", open_list, commitment_text_of_a_number(22)).position == 3, "the same identifier could not join a second list")
    # assertions of a higher tier are not the tier of the binding that was used
    claim_inflating_agent = scenario.new_identity("check2-claim-inflation")
    inflated_claims = {"aid": {"trust_tier": "virtual", "maxActiveTrustTier": "sovereign", "registrar_assertion": "sovereign", "hardware_locked": True},
                       "trust_tier": "sovereign", "maxActiveTrustTier": "sovereign", "scope": "sovereign enclave portable"}
    before = scenario.snapshot(strict_list)
    expect_refusal(lambda: scenario.enroll(claim_inflating_agent, "virtual", strict_list, commitment_text_of_a_number(23), extra_payload_members=inflated_claims), 403,
                   "agent_does_not_qualify", "a virtual binding whose token also asserts maxActiveTrustTier sovereign")
    require_nothing_changed(before, scenario.snapshot(strict_list), "claim inflation refused")
    print("      open list: sovereign, portable and enclave join; virtual and declared are refused (403 agent_does_not_qualify); a portable agent is refused on the sovereign-only list")
    print("      a virtual binding whose token also asserts maxActiveTrustTier/registrar_assertion/trust_tier 'sovereign' is refused (only aid.trust_tier of the binding used counts)")
    print("      the same identifier joins two lists with two commitments (one entry per identifier per list)")
    evidence["check_2"] = {"tiers_tested": list(expected_status), "claim_inflation_refused": True}


# ==========================================================================================================================================================================
# 3. uniqueness and concurrency

class PlantedPublisherWithoutAtomicIdentifierCheck(ListPublisher):
  """NEGATIVE CONTROL: checks 'is the identifier already on the list?' in one step and writes in another (with a pause between), on a database without the unique indexes."""

  def __init__(self, *arguments, **keyword_arguments):
    super().__init__(*arguments, **keyword_arguments)
    with self._connection() as connection:
      connection.execute("DROP INDEX IF EXISTS one_live_entry_per_identifier")
      connection.execute("DROP INDEX IF EXISTS one_live_entry_per_commitment")

  def enroll_commitment_for_authenticated_agent(self, list_name, commitment_wire_text, credential):
    with self._connection() as connection:
      already_there = connection.execute("SELECT 1 FROM entries WHERE list_name = ? AND canonical_identifier = ? AND removed_in_version IS NULL",
                                         (list_name, credential.canonical_identifier)).fetchone()
    if already_there is not None:
      raise EnrollmentRefused("identifier_already_has_an_entry", "planted check")
    time.sleep(0.15)  # the window in which a second request passes the same check
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name)
      position = connection.execute("SELECT COUNT(*) FROM entries WHERE list_name = ?", (list_name,)).fetchone()[0]
      connection.execute("INSERT INTO entries (list_name, position, commitment, canonical_identifier, enrolled_in_version) VALUES (?, ?, ?, ?, ?)",
                         (list_name, position, commitment_wire_text, credential.canonical_identifier, current_version + 1))
      connection.execute("UPDATE lists SET current_version = ? WHERE list_name = ?", (current_version + 1, list_name))
      record = self._sign_and_log_the_root_of_a_version(connection, list_name, current_version + 1, definition.tree_depth)
    from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import EnrollmentOutcome
    return EnrollmentOutcome(position, current_version + 1, record)


def run_simultaneous_enrollments_through_http(scenario: Scenario, list_name: str, jobs: List[Tuple[support.TestAgentIdentity, str]]) -> List[Tuple[str, Any]]:
  """Each job is (identity, commitment text). All requests are signed first, then released together. Returns ('ok', position) or ('refused', (status, reason)) per job."""
  requests = [scenario.raw_request(identity, "sovereign", list_name, commitment) for identity, commitment in jobs]
  barrier = threading.Barrier(len(requests))

  def send_when_released(request):
    barrier.wait(timeout=30)
    response = support.send_a_raw_request(request)
    document = json.loads(response.body_octets.decode("utf-8"))
    return ("ok", document["position"]) if response.status_code == 201 else ("refused", (response.status_code, document["error"]))

  with concurrent.futures.ThreadPoolExecutor(max_workers=len(requests)) as pool:
    return list(pool.map(send_when_released, requests))


def check_3_one_live_entry_per_identifier_and_commitment(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-unique"
    scenario.create_list(list_name)
    first_agent = scenario.new_identity("check3-first")
    first_commitment = commitment_text_of_a_number(1)
    scenario.enroll(first_agent, "sovereign", list_name, first_commitment)
    before = scenario.snapshot(list_name)
    expect_refusal(lambda: scenario.enroll(first_agent, "sovereign", list_name, commitment_text_of_a_number(2)), 409, "identifier_already_has_an_entry", "the same identifier with a new commitment")
    expect_refusal(lambda: scenario.enroll(first_agent, "sovereign", list_name, first_commitment), 409, "identifier_already_has_an_entry", "the same identifier with the same commitment again")
    other_agent = scenario.new_identity("check3-other")
    expect_refusal(lambda: scenario.enroll(other_agent, "sovereign", list_name, first_commitment), 409, "commitment_already_on_the_list", "another identifier with a commitment already on the list")
    require_nothing_changed(before, scenario.snapshot(list_name), "duplicate identifier / commitment refused")

    # 8 simultaneous requests, one identifier, eight different commitments
    simultaneous_agent = scenario.new_identity("check3-simultaneous")
    before = scenario.snapshot(list_name)
    outcomes = run_simultaneous_enrollments_through_http(scenario, list_name, [(simultaneous_agent, commitment_text_of_a_number(100 + index)) for index in range(8)])
    winners = [outcome for outcome in outcomes if outcome[0] == "ok"]
    require_that(len(winners) == 1 and all(outcome == ("refused", (409, "identifier_already_has_an_entry")) for outcome in outcomes if outcome[0] != "ok"),
                 "8 simultaneous requests of one identifier must give exactly one 201 and seven 409 identifier_already_has_an_entry", str(outcomes))
    after = scenario.snapshot(list_name)
    require_that(after["record"]["entry_count"] == before["record"]["entry_count"] + 1 and after["record"]["list_version"] == before["record"]["list_version"] + 1
                 and after["log_length"] == before["log_length"] + 1, "the winner must add exactly one entry, one version and one log entry")
    # 8 simultaneous requests of DIFFERENT identifiers with ONE commitment
    before = scenario.snapshot(list_name)
    outcomes = run_simultaneous_enrollments_through_http(scenario, list_name, [(scenario.new_identity(f"check3-same-commitment-{index}"), commitment_text_of_a_number(500)) for index in range(8)])
    require_that(len([outcome for outcome in outcomes if outcome[0] == "ok"]) == 1 and all(outcome == ("refused", (409, "commitment_already_on_the_list")) for outcome in outcomes if outcome[0] != "ok"),
                 "8 simultaneous requests with one commitment must give exactly one 201 and seven 409 commitment_already_on_the_list", str(outcomes))
    require_that(scenario.snapshot(list_name)["record"]["entry_count"] == before["record"]["entry_count"] + 1, "exactly one entry may be added for one commitment")
    # 8 different agents, 8 different commitments: no lost update
    before = scenario.snapshot(list_name)
    outcomes = run_simultaneous_enrollments_through_http(scenario, list_name, [(scenario.new_identity(f"check3-distinct-{index}"), commitment_text_of_a_number(900 + index)) for index in range(8)])
    require_that(all(outcome[0] == "ok" for outcome in outcomes), "8 different agents must all join", str(outcomes))
    positions = sorted(outcome[1] for outcome in outcomes)
    first_free = before["record"]["entry_count"]
    require_that(positions == list(range(first_free, first_free + 8)), "8 simultaneous joins must take 8 distinct consecutive positions", str(positions))
    after = scenario.snapshot(list_name)
    log_entries = scenario.publisher.get_public_log_entries(list_name, before["log_length"], 100)
    require_that(after["record"]["list_version"] == before["record"]["list_version"] + 8 and [entry["signed_root_record"]["list_version"] for entry in log_entries] ==
                 list(range(before["record"]["list_version"] + 1, before["record"]["list_version"] + 9)), "8 joins must make 8 consecutive versions, each logged once")
    # two publisher objects on one database file = two processes (the database lock, not the Python lock, must decide)
    second_publisher_object = ListPublisher(scenario.service.database_path, scenario.service.signing_seed_hexadecimal, clock_returning_unix_seconds=scenario.clock)
    race_agent = scenario.new_identity("check3-two-processes")
    credential = ValidatedAgentCredential(race_agent.canonical_identifier, "sovereign", race_agent.confirmation_jwk, "token-x", scenario.registrar.issuer, EPOCH + 10 ** 6)
    barrier = threading.Barrier(8)

    def join_with_one_of_two_publisher_objects(index):
      barrier.wait(timeout=30)
      publisher_object = scenario.publisher if index % 2 == 0 else second_publisher_object
      try:
        publisher_object.enroll_commitment_for_authenticated_agent(list_name, commitment_text_of_a_number(2000 + index), credential)
        return "ok"
      except EnrollmentRefused as refusal:
        return refusal.reason_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
      race_outcomes = list(pool.map(join_with_one_of_two_publisher_objects, range(8)))
    require_that(race_outcomes.count("ok") == 1 and race_outcomes.count("identifier_already_has_an_entry") == 7, "two publisher objects on one database must still admit exactly one", str(race_outcomes))
    print("      refused with 409: a second entry for an identifier (new or same commitment) and a commitment already on the list; nothing changed")
    print("      8 simultaneous requests of one identifier: exactly one wins (one entry, one version, one log entry); 8 agents with one commitment: exactly one wins; 8 different agents: 8 consecutive positions and versions")
    print("      two publisher objects on one database file (two processes), 8 simultaneous joins of one identifier: exactly one wins")

  # negative control: the same checker must catch a planted publisher that checks and writes in separate steps
  with Scenario(publisher_class=PlantedPublisherWithoutAtomicIdentifierCheck) as planted_scenario:
    planted_scenario.create_list("gate-c2-6-planted")
    planted_agent = planted_scenario.new_identity("check3-planted")
    planted_outcomes = run_simultaneous_enrollments_through_http(planted_scenario, "gate-c2-6-planted", [(planted_agent, commitment_text_of_a_number(3000 + index)) for index in range(8)])
    planted_winners = len([outcome for outcome in planted_outcomes if outcome[0] == "ok"])
    require_that(planted_winners >= 2, "NEGATIVE CONTROL FAILED: the planted check-then-act publisher was not caught by the simultaneous-enrollment check", str(planted_outcomes))
    print(f"      negative control: a planted check-then-act publisher let {planted_winners} of 8 requests of one identifier win; the check above would have failed it")
    evidence["check_3"] = {"planted_winners": planted_winners, "real_publisher_race_outcomes": race_outcomes}


# ==========================================================================================================================================================================
# 4. the request must be authenticated

def check_4_every_way_to_be_wrong_in_the_request_is_refused_and_changes_nothing(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-authentication"
    scenario.create_list(list_name)
    counter = [0]

    def next_commitment() -> str:
      counter[0] += 1
      return commitment_text_of_a_number(7000 + counter[0])

    control_agent = scenario.new_identity("check4-control")
    control_response = scenario.send(scenario.raw_request(control_agent, "sovereign", list_name, next_commitment()))
    require_that(control_response[0] == 201, "the honest control request must be accepted (the builder of the variants below is the same)", str(control_response[1]))

    thief = scenario.new_identity("check4-thief")  # holds its own key, and possibly somebody else's token
    now = scenario.clock.unix_seconds_now
    variants: Dict[str, Any] = {}

    def variant(name, expected_status, expected_reason, build_request):
      variants[name] = (expected_status, expected_reason, build_request)

    def fresh(name):
      return scenario.new_identity("check4-" + name)

    def simple(name, **request_options):
      agent = fresh(name)
      return scenario.raw_request(agent, "sovereign", list_name, next_commitment(), **request_options)

    def without_header(request, *header_names):
      lowered = {name.lower() for name in header_names}
      return support.RawEnrollmentRequest(request.method, request.absolute_url, {name: value for name, value in request.headers.items() if name.lower() not in lowered}, request.body_octets)

    def with_header(request, header_name, header_value):
      return support.RawEnrollmentRequest(request.method, request.absolute_url, {**request.headers, header_name: header_value}, request.body_octets)

    variant("no_authorization_field", 401, "authorization_header_missing", lambda: without_header(simple("no_authorization_field"), "Authorization"))
    variant("bearer_token_without_any_signature", 401, "request_signature_invalid", lambda: without_header(simple("bearer_token_without_any_signature"), "Signature", "Signature-Input", "Content-Digest"))
    variant("signed_by_a_key_that_is_not_the_tokens", 401, "request_signature_invalid", lambda: simple("signed_by_a_key_that_is_not_the_tokens", signing_key_holder=thief))
    variant("commitment_changed_after_signing", 401, "request_signature_invalid", lambda: simple(
      "commitment_changed_after_signing", body_octets_to_send_instead_of_the_signed_ones=json.dumps({"list": list_name, "commitment": commitment_text_of_a_number(99)}, separators=(",", ":")).encode()))
    variant("list_changed_after_signing", 401, "request_signature_invalid", lambda: simple(
      "list_changed_after_signing", body_octets_to_send_instead_of_the_signed_ones=json.dumps({"list": "another-list", "commitment": commitment_text_of_a_number(98)}, separators=(",", ":")).encode()))
    variant("signed_for_another_path_and_query", 401, "request_signature_invalid", lambda: simple(
      "signed_for_another_path_and_query", target_uri_to_sign=scenario.service.base_url + "/airs-zkpr/v1/enrollments?x=1"))
    variant("signed_for_another_host", 401, "request_signature_invalid", lambda: simple("signed_for_another_host", target_uri_to_sign="https://evil.example/airs-zkpr/v1/enrollments"))
    variant("signature_older_than_allowed", 401, "request_signature_invalid", lambda: simple("signature_older_than_allowed", created_unix_seconds=now - 200))
    variant("signature_dated_in_the_future", 401, "request_signature_invalid", lambda: simple("signature_dated_in_the_future", created_unix_seconds=now + 200))
    variant("nonce_too_short", 401, "request_signature_invalid", lambda: simple("nonce_too_short", nonce="abc"))
    variant("authorization_scheme_not_bearer", 401, "authorization_scheme_not_bearer", lambda: with_header(simple("authorization_scheme_not_bearer"), "Authorization", "Basic dXNlcjpwYXNz"))
    variant("signature_label_missing", 401, "request_signature_invalid", lambda: with_header(simple("signature_label_missing"), "Signature", "other=:AAAA:"))
    variant("signature_not_base64", 401, "request_signature_invalid", lambda: with_header(simple("signature_not_base64"), "Signature", "airs=:%%%%:"))
    # correctly signed, but the body is not acceptable
    variant("body_with_an_extra_member", 400, "request_body_not_acceptable", lambda: simple(
      "body_with_an_extra_member", body_octets_to_sign_and_send=json.dumps({"list": list_name, "commitment": commitment_text_of_a_number(97), "extra": 1}).encode()))
    variant("body_with_a_duplicate_member", 400, "request_body_not_acceptable", lambda: simple(
      "body_with_a_duplicate_member", body_octets_to_sign_and_send=('{"list":"%s","list":"other","commitment":"%s"}' % (list_name, commitment_text_of_a_number(96))).encode()))
    variant("body_that_is_not_json", 400, "request_body_not_acceptable", lambda: simple("body_that_is_not_json", body_octets_to_sign_and_send=b"list=a&commitment=b"))
    variant("body_whose_commitment_is_a_number", 400, "request_body_not_acceptable", lambda: simple(
      "body_whose_commitment_is_a_number", body_octets_to_sign_and_send=json.dumps({"list": list_name, "commitment": 5}).encode()))
    variant("body_that_is_a_json_list", 400, "request_body_not_acceptable", lambda: simple("body_that_is_a_json_list", body_octets_to_sign_and_send=b'["a","b"]'))
    variant("commitment_not_a_field_element", 400, "commitment_malformed", lambda: simple("commitment_not_a_field_element", body_octets_to_sign_and_send=json.dumps(
      {"list": list_name, "commitment": "0x" + "ff" * 32}).encode()))  # larger than the field prime
    variant("commitment_zero_is_the_removed_marker", 400, "commitment_malformed", lambda: simple(
      "commitment_zero_is_the_removed_marker", body_octets_to_sign_and_send=json.dumps({"list": list_name, "commitment": encode_field_element_as_wire_text(0)}).encode()))
    variant("list_that_does_not_exist", 404, "list_unknown", lambda: simple("list_that_does_not_exist", body_octets_to_sign_and_send=json.dumps(
      {"list": "no-such-list", "commitment": next_commitment()}).encode()))
    variant("content_type_not_json", 415, "content_type_not_json", lambda: simple("content_type_not_json", content_type_to_sign_and_send="text/plain"))
    variant("body_over_the_limit", 413, "body_too_large", lambda: simple("body_over_the_limit", body_octets_to_sign_and_send=b'{"list":"' + b"a" * 5000 + b'"}'))

    for name, (expected_status, expected_reason, build_request) in variants.items():
      request = build_request()
      before = scenario.snapshot(list_name)
      status, document, _ = scenario.send(request)
      require_that((status, document.get("error")) == (expected_status, expected_reason), f"variant {name}: expected {expected_status} {expected_reason}, got {status} {document}")
      require_nothing_changed(before, scenario.snapshot(list_name), f"variant {name}")

    # a replay of an accepted request, and a replay of a refused one
    replayed_agent = scenario.new_identity("check4-replay")
    accepted_request = scenario.raw_request(replayed_agent, "sovereign", list_name, next_commitment())
    first_answer = scenario.send(accepted_request)
    require_that(first_answer[0] == 201, "the request to be replayed must be accepted the first time", str(first_answer[1]))
    before = scenario.snapshot(list_name)
    for attempt in range(2):
      status, document, _ = scenario.send(accepted_request)
      require_that((status, document.get("error")) == (401, "request_signature_invalid"), f"replay {attempt}: expected 401 request_signature_invalid, got {status} {document}")
    require_nothing_changed(before, scenario.snapshot(list_name), "replays of an accepted request")
    refused_but_valid_signature = scenario.raw_request(replayed_agent, "sovereign", list_name, next_commitment())  # the identifier is already on the list: 409, and its nonce is spent
    first_status = scenario.send(refused_but_valid_signature)[:2]
    second_status = scenario.send(refused_but_valid_signature)[:2]
    require_that((first_status[0], first_status[1].get("error")) == (409, "identifier_already_has_an_entry") and (second_status[0], second_status[1].get("error")) == (401, "request_signature_invalid"),
                 "a request refused for 409 must not be replayable (its nonce is spent)", f"{first_status} {second_status}")
    # wrong methods
    for method, path in (("GET", "/airs-zkpr/v1/enrollments"), ("PUT", "/airs-zkpr/v1/enrollments"), ("POST", "/airs-zkpr/v1/lists"), ("DELETE", "/airs-zkpr/v1/signed-roots?list=x")):
      connection = http.client.HTTPConnection("127.0.0.1", int(scenario.service.base_url.rsplit(":", 1)[1]), timeout=30)
      connection.request(method, path, body=b"{}" if method in ("POST", "PUT") else None, headers={"Content-Type": "application/json"} if method in ("POST", "PUT") else {})
      response = connection.getresponse()
      body = json.loads(response.read().decode("utf-8"))
      require_that(response.status == 405 and body["error"] == "method_not_allowed" and response.getheader("Allow") in ("GET", "POST"), f"{method} {path} must be 405 with an Allow field", f"{response.status} {body}")
      connection.close()
    # the target URI is the configured public URL, never the Host header or forwarding headers
    spoofing_agent = scenario.new_identity("check4-spoofed-host")
    honest = scenario.raw_request(spoofing_agent, "sovereign", list_name, next_commitment())
    spoofed = support.RawEnrollmentRequest(honest.method, honest.absolute_url, {**honest.headers, "Host": "evil.example", "X-Forwarded-Host": "evil.example", "Forwarded": "host=evil.example;proto=https",
                                                                                 "X-Forwarded-Proto": "https"}, honest.body_octets)
    spoofed_status, spoofed_document, _ = scenario.send(spoofed)
    require_that(spoofed_status == 201, "a spoofed Host / forwarding header must not change which URI the signature is checked against", str(spoofed_document))
    print(f"      the honest control is accepted; {len(variants)} defective requests get exactly the refusal named for them (401 for authentication, 400/404/413/415 for the body) and change nothing")
    print("      replay of an accepted request, and of one refused for 409: 401 request_signature_invalid (the nonce is spent); wrong methods: 405 with Allow")
    print("      a spoofed Host / X-Forwarded-Host / Forwarded header does not matter: the signature is checked against the configured public URL")
    evidence["check_4"] = {"variants": sorted(variants), "variant_count": len(variants)}


# ==========================================================================================================================================================================
# 5. the access token must be valid

class LookupThatCannotResolveSomeIdentifiers(FixedIssuerAuthorityLookup):
  def __init__(self, unresolvable_identifiers, *arguments):
    super().__init__(*arguments)
    self._unresolvable_identifiers = set(unresolvable_identifiers)

  def resolve_current_authorized_issuer_of_identifier(self, canonical_identifier):
    if canonical_identifier in self._unresolvable_identifiers:
      raise AgentCredentialRejected("issuer_authority_unavailable", "the resolution of this identifier is unreachable")
    return super().resolve_current_authorized_issuer_of_identifier(canonical_identifier)


def check_5_every_defective_access_token_is_refused_for_its_own_reason(evidence: Dict[str, Any]) -> None:
  registrar = support.LocalTestRegistrar()
  unresolvable_identity = support.TestAgentIdentity("check5-unresolvable")
  lookup = LookupThatCannotResolveSomeIdentifiers([unresolvable_identity.canonical_identifier], {"*": registrar.issuer}, {registrar.issuer: registrar.json_web_key_set})
  other_registrar = support.LocalTestRegistrar(issuer="https://another-registrar.gate-test.example")
  attacker_key = ec.generate_private_key(ec.SECP256R1())
  clock = support.ManualClock(EPOCH)
  with Scenario(registrar=registrar, clock=clock, issuer_authority_lookup=lookup) as scenario:
    service = scenario.service
    list_name = "gate-c2-6-tokens"
    scenario.create_list(list_name)
    now = clock.unix_seconds_now

    def sign_with_attacker_key(text_octets):
      return support.sign_text_with_an_es256_private_key_returning_raw_r_and_s(attacker_key, text_octets)

    def edited_payload_token(identity):
      token = registrar.issue_token_text(identity, "virtual", now)
      header_segment, payload_segment, signature_segment = token.split(".")
      padded = payload_segment + "=" * (-len(payload_segment) % 4)
      payload = json.loads(base64.urlsafe_b64decode(padded))
      payload["aid"]["trust_tier"] = "sovereign"  # privilege escalation: the agent edits its own token
      new_payload_segment = support.encode_base64url_without_padding(json.dumps(payload, separators=(",", ":")).encode())
      return header_segment + "." + new_payload_segment + "." + signature_segment

    # name -> (expected reason, function(identity) -> token text)
    cases: Dict[str, Tuple[str, Any]] = {
      "wrong_audience": ("token_audience_mismatch", lambda identity: registrar.issue_token_text(identity, "sovereign", now, audience="some-other-publisher.example")),
      "expired": ("token_expired", lambda identity: registrar.issue_token_text(identity, "sovereign", now - 4000, lifetime_in_seconds=300)),
      "issued_in_the_future": ("token_issued_in_the_future", lambda identity: registrar.issue_token_text(identity, "sovereign", now + 600)),
      "lifetime_too_long": ("token_lifetime_too_long", lambda identity: registrar.issue_token_text(identity, "sovereign", now, lifetime_in_seconds=7200)),
      "signed_by_an_attacker_key": ("token_signature_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, sign_text_with_issuer_key=sign_with_attacker_key)),
      "key_identifier_unknown": ("issuer_key_not_found", lambda identity: registrar.issue_token_text(identity, "sovereign", now, key_identifier="no-such-key")),
      "algorithm_none": ("token_algorithm_not_accepted", lambda identity: registrar.issue_token_text(identity, "sovereign", now, algorithm="none")),
      "algorithm_hs256": ("token_algorithm_not_accepted", lambda identity: registrar.issue_token_text(identity, "sovereign", now, algorithm="HS256")),
      "type_is_plain_jwt": ("token_type_not_accepted", lambda identity: registrar.issue_token_text(identity, "sovereign", now, extra_header_members={"typ": "JWT"})),
      "header_names_a_key_url": ("token_malformed", lambda identity: registrar.issue_token_text(identity, "sovereign", now, extra_header_members={"jku": "https://evil.example/keys.json"})),
      "header_embeds_a_key": ("token_malformed", lambda identity: registrar.issue_token_text(identity, "sovereign", now, extra_header_members={"jwk": dict(identity.confirmation_jwk)})),
      "issuer_is_not_the_authorized_one": ("issuer_not_authoritative_for_identifier", lambda identity: other_registrar.issue_token_text(identity, "sovereign", now)),
      "no_confirmation_key": ("token_confirmation_key_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, extra_payload_members={"cnf": {}})),
      "confirmation_key_has_private_member": ("token_confirmation_key_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, confirmation_jwk=dict(identity.confirmation_jwk, d="AAAA"))),
      "subject_is_not_a_canonical_identifier": ("token_claim_missing_or_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, canonical_identifier="urn:aid:global:not-an-id")),
      "trust_tier_is_not_one_of_the_five": ("trust_tier_invalid", lambda identity: registrar.issue_token_text(identity, "gold", now)),
      "trust_claim_is_not_an_object": ("trust_tier_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, extra_payload_members={"aid": "sovereign"})),
      "token_identifier_empty": ("token_claim_missing_or_invalid", lambda identity: registrar.issue_token_text(identity, "sovereign", now, token_identifier="")),
      "only_two_segments": ("token_malformed", lambda identity: registrar.issue_token_text(identity, "sovereign", now).rsplit(".", 1)[0]),
      "segments_are_not_base64url": ("token_malformed", lambda identity: "a+b.c/d.e+f"),  # legal characters of an Authorization token, illegal in base64url
      "segment_has_padding": ("token_malformed", lambda identity: ".".join(segment + "=" for segment in registrar.issue_token_text(identity, "sovereign", now).split("."))),
      "token_longer_than_16384": ("token_malformed", lambda identity: "a" * 16385),
      "payload_edited_to_claim_sovereign": ("token_signature_invalid", edited_payload_token),
    }
    cases_with_their_own_identity = {"authority_unavailable": ("issuer_authority_unavailable", lambda identity: registrar.issue_token_text(identity, "sovereign", now))}
    valid_control_identity = support.TestAgentIdentity("check5-control")
    require_that(scenario.client.enroll_commitment_in_list(list_name=list_name, commitment_wire_text=commitment_text_of_a_number(1), access_token_text=registrar.issue_token_text(
      valid_control_identity, "sovereign", now), confirmation_jwk=valid_control_identity.confirmation_jwk, sign_signature_base_with_confirmation_key=valid_control_identity.sign_signature_base,
      now_unix_seconds_as_the_issuer_sees_it=now).position == 0, "the valid control token must be accepted")
    for case_number, (name, (expected_reason, make_token_text)) in enumerate(list(cases.items()) + [("authority_unavailable", cases_with_their_own_identity["authority_unavailable"])]):
      identity = unresolvable_identity if name == "authority_unavailable" else support.TestAgentIdentity(f"check5-{name}")
      token_text = make_token_text(identity)
      before = scenario.snapshot(list_name)
      request = support.build_signed_enrollment_request(base_url=service.base_url, identity=identity, access_token_text=token_text, list_name=list_name,
                                                        commitment_wire_text=commitment_text_of_a_number(10 + case_number), created_unix_seconds=now)
      response = support.send_a_raw_request(request)
      document = json.loads(response.body_octets.decode("utf-8"))
      require_that(response.status_code == 401 and document.get("error") == expected_reason, f"token case {name}: expected 401 {expected_reason}, got {response.status_code} {document}")
      require_that(expected_reason in AGENT_CREDENTIAL_REJECTION_REASON_CODES, f"{expected_reason} is not a documented rejection reason")
      require_that(token_text not in response.body_octets.decode("utf-8") and (len(token_text) < 40 or token_text[10:40] not in response.body_octets.decode("utf-8")), f"token case {name}: the refusal repeats the token")
      require_nothing_changed(before, scenario.snapshot(list_name), f"token case {name}")
    reasons_covered = sorted({reason for reason, _ in cases.values()} | {"issuer_authority_unavailable"})
    require_that(set(reasons_covered) == set(AGENT_CREDENTIAL_REJECTION_REASON_CODES), "every documented token rejection reason must be exercised by a case",
                 str(sorted(set(AGENT_CREDENTIAL_REJECTION_REASON_CODES) - set(reasons_covered))))
    print(f"      the valid control is accepted; {len(cases) + 1} defective tokens each get 401 with their own reason code; none changes the list; no refusal repeats the token")
    print(f"      all {len(AGENT_CREDENTIAL_REJECTION_REASON_CODES)} documented rejection reasons are exercised: {', '.join(reasons_covered)}")
    evidence["check_5"] = {"cases": sorted(list(cases) + ["authority_unavailable"]), "reasons_covered": reasons_covered}


# ==========================================================================================================================================================================
# 6. nothing private is public

class PlantedPublisherLeakingIdentifiersInThePublishedList(ListPublisher):
  """NEGATIVE CONTROL: appends the identifier of the first live entry to the published list text."""

  def get_published_list_text(self, list_name, list_version=None):
    text = super().get_published_list_text(list_name, list_version)
    if text is None:
      return None
    with self._connection() as connection:
      row = connection.execute("SELECT canonical_identifier FROM entries WHERE list_name = ? ORDER BY position LIMIT 1", (list_name,)).fetchone()
    return text if row is None else text + "# " + row["canonical_identifier"] + "\n"


class PlantedPublisherLeakingIdentifiersInTheLog(ListPublisher):
  """NEGATIVE CONTROL: adds a member with the identifier to every log entry."""

  def get_public_log_entries(self, list_name, after_sequence_number=0, maximum_number_of_entries=1000):
    entries = super().get_public_log_entries(list_name, after_sequence_number, maximum_number_of_entries)
    if entries is None:
      return None
    with self._connection() as connection:
      row = connection.execute("SELECT canonical_identifier FROM entries WHERE list_name = ? ORDER BY position LIMIT 1", (list_name,)).fetchone()
    return [dict(entry, enrolled_by=row["canonical_identifier"]) for entry in entries] if row is not None else entries


def collect_every_public_answer_of_a_service(scenario: Scenario, list_names: List[str]) -> List[str]:
  """Everything a stranger can read: the listing, current and all signed records, every version of every list, the log -- over HTTP (bodies and headers) and through the public methods."""
  texts: List[str] = []
  base_url = scenario.service.base_url
  transport = UrllibHttpTransport(allow_plain_http_for_testing=True)

  def get(path_and_query):
    response = transport.send_request("GET", base_url + path_and_query, {"Accept": "application/json"}, None)
    texts.append(response.body_octets.decode("utf-8", "replace") + "\n" + json.dumps(response.headers))
    return response

  get("/airs-zkpr/v1/lists")
  for list_name in list_names:
    quoted = urllib.parse.quote(list_name, safe="")
    get(f"/airs-zkpr/v1/signed-roots?list={quoted}")
    records = json.loads(get(f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=0").body_octets.decode("utf-8"))["signed_root_records"]
    for version in range(1, max(record["list_version"] for record in records) + 1):
      get(f"/airs-zkpr/v1/published-list?list={quoted}&version={version}")
    get(f"/airs-zkpr/v1/log?list={quoted}")
    texts.append(json.dumps(scenario.publisher.get_public_log_entries(list_name, 0, 100000)))
    texts.append(json.dumps(scenario.publisher.get_signed_root_records_issued_at_or_after(list_name, 0)))
    texts.append(scenario.publisher.get_published_list_text(list_name) or "")
  texts.append(repr(scenario.publisher.list_summaries()))
  texts.append(repr(scenario.publisher))
  texts.extend(scenario.public_texts_seen)
  return texts


def find_forbidden_strings(texts: List[str], forbidden_strings: List[str]) -> List[str]:
  return sorted({forbidden for forbidden in forbidden_strings if forbidden and any(forbidden in text for text in texts)})


def check_6_nothing_private_is_public(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_names = ["gate-c2-6-privacy-a", "gate-c2-6-privacy-b"]
    scenario.create_list(list_names[0])
    scenario.create_list(list_names[1], ("sovereign",))
    identities = [scenario.new_identity(f"check6-agent-{index}") for index in range(4)]
    for index, identity in enumerate(identities):
      scenario.clock.advance(5)
      requests = [scenario.raw_request(identity, "sovereign", list_names[0], commitment_text_of_a_number(4000 + index))]
      for request in requests:
        status, document, _ = scenario.send(request)
        require_that(status == 201, "setup join failed", str(document))
    # refusals of several kinds (their bodies are public too)
    declared_agent = scenario.new_identity("check6-declared")
    for request in (scenario.raw_request(declared_agent, "declared", list_names[0], commitment_text_of_a_number(4100)),  # 403
                    scenario.raw_request(identities[0], "sovereign", list_names[0], commitment_text_of_a_number(4101)),  # 409 identifier
                    scenario.raw_request(scenario.new_identity("check6-thief"), "sovereign", list_names[0], commitment_text_of_a_number(4102), signing_key_holder=identities[1]),  # 401
                    scenario.raw_request(scenario.new_identity("check6-expired"), "sovereign", list_names[0], commitment_text_of_a_number(4103), token_overrides={"issued_at_unix_seconds": EPOCH - 99999})):
      scenario.send(request)
    scenario.publisher.remove_entry_of_identifier(list_names[0], identities[2].canonical_identifier, "operator action")
    public_texts = collect_every_public_answer_of_a_service(scenario, list_names)
    forbidden = list(dict.fromkeys(scenario.secret_strings_of_this_scenario))
    found = find_forbidden_strings(public_texts, forbidden)
    require_that(not found, "private strings appear in public answers", str([text[:80] for text in found]))
    require_that(len(public_texts) > 20 and len(forbidden) > 40, "the scan covers too little to mean anything", f"{len(public_texts)} texts, {len(forbidden)} strings")
    database_bytes = scenario.service.database_path.read_bytes().decode("latin-1")
    identifiers_in_database = [identity.canonical_identifier for identity in identities if identity.canonical_identifier in database_bytes]
    require_that(len(identifiers_in_database) == 4, "positive control: the scan must find the identifiers where they belong, in the private database", str(len(identifiers_in_database)))
    require_that(stat.S_IMODE(scenario.service.database_path.stat().st_mode) == 0o600, "the database file must be owner-only (0600)")
    published_text = scenario.publisher.get_published_list_text(list_names[0])
    parsed = parse_published_list_text(published_text)
    require_that(set(json.loads(published_text).keys()) == {"format", "list_name", "list_version", "entries"} and all(entry == 0 or entry >= 10 ** 40 for entry in parsed.entries),
                 "the published list must hold the four members and commitments only")
    print(f"      {len(public_texts)} public texts (every endpoint, every version, error bodies, headers, public method results, reprs) hold none of {len(forbidden)} private strings (identifiers, tokens and their payloads, nonces, signatures)")
    print("      positive control: the same strings ARE found in the private database file (mode 0600), which is where they belong")
    evidence["check_6"] = {"public_texts_scanned": len(public_texts), "private_strings_searched": len(forbidden)}

  for planted_class, label in ((PlantedPublisherLeakingIdentifiersInThePublishedList, "the published list"), (PlantedPublisherLeakingIdentifiersInTheLog, "the log")):
    with Scenario(publisher_class=planted_class) as planted_scenario:
      planted_scenario.create_list("gate-c2-6-planted-leak")
      leaked_agent = planted_scenario.new_identity("check6-planted-agent")
      planted_scenario.enroll(leaked_agent, "sovereign", "gate-c2-6-planted-leak", commitment_text_of_a_number(1))
      planted_texts = collect_every_public_answer_of_a_service(planted_scenario, ["gate-c2-6-planted-leak"])
      require_that(find_forbidden_strings(planted_texts, planted_scenario.secret_strings_of_this_scenario),
                   f"NEGATIVE CONTROL FAILED: the scan did not find the identifier planted in {label}")
      print(f"      negative control: an identifier planted in {label} is found by the scan")


# ==========================================================================================================================================================================
# 7. the public log

def check_7_the_public_log_is_an_auditable_hash_chain(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-log"
    scenario.create_list(list_name)
    other_list_name = "gate-c2-6-log-other"
    scenario.create_list(other_list_name)
    public_key = scenario.service.publisher_public_key_hexadecimal
    for index in range(6):
      scenario.clock.advance(7)
      scenario.enroll(scenario.new_identity(f"check7-agent-{index}"), "sovereign", list_name, commitment_text_of_a_number(index))
      if index == 2:
        scenario.publisher.reissue_current_signed_root(list_name)
    scenario.publisher.remove_entry_of_identifier(list_name, make_identifier_of_position(scenario, list_name, 1), "check 7 removal")
    scenario.enroll(scenario.new_identity("check7-other-list"), "sovereign", other_list_name, commitment_text_of_a_number(77))
    entries = scenario.client.fetch_public_log_entries(list_name)
    other_entries = scenario.client.fetch_public_log_entries(other_list_name)
    require_that(len(entries) == 9 and [entry["sequence_number"] for entry in entries] == list(range(1, 10)), "the log must hold the list's 9 signed roots (create, 6 joins, 1 reissue, 1 removal) in order", str(len(entries)))
    last_hash = verify_public_log_entries_form_an_unbroken_chain_or_raise(entries, [public_key], list_name)
    require_that(last_hash == entries[-1]["entry_hash"], "the auditor must return the hash of the last entry")
    middle_hash = verify_public_log_entries_form_an_unbroken_chain_or_raise(entries[:4], [public_key], list_name)
    resumed_hash = verify_public_log_entries_form_an_unbroken_chain_or_raise(entries[4:], [public_key], list_name, middle_hash, 4)
    require_that(resumed_hash == last_hash, "an audit resumed from the remembered hash must end at the same hash")
    require_that(scenario.client.fetch_public_log_entries(list_name, 4) == entries[4:], "the log must be readable from a later sequence number")
    require_that(entries[0]["previous_entry_hash"] == EMPTY_LOG_HASH_HEXADECIMAL, "the first entry must start from the all-zero hash")
    for entry in entries:
      require_that(entry["entry_hash"] == compute_public_log_entry_hash_hexadecimal(entry["previous_entry_hash"], entry["sequence_number"], entry["signed_root_record"]), "an entry hash is not recomputable")

    publisher_seed = scenario.service.signing_seed_hexadecimal

    def damaged(description, mutate, expected_fragment=None):
      copy_of_entries = copy.deepcopy(entries)
      mutate(copy_of_entries)
      try:
        verify_public_log_entries_form_an_unbroken_chain_or_raise(copy_of_entries, [public_key], list_name)
      except PublicLogChainBroken as problem:
        if expected_fragment is not None:
          require_that(expected_fragment in str(problem), f"damage '{description}' was caught for another reason than expected", str(problem))
        return description
      raise AssertionError(f"the auditor accepted a log with damage: {description}")

    def resign(record, **changes):
      """A record signed by the REAL publisher key with some fields changed (what the key holder, or a thief of the key, could do). `root` is an integer."""
      values = {"list_name": record["list_name"], "list_version": record["list_version"], "entry_count": record["entry_count"], "issued_at": record["issued_at"],
                "tree_depth": record["tree_depth"], "root": int(record["root"], 16)}
      values.update(changes)
      return create_signed_root_record(publisher_seed, values["list_name"], values["list_version"], values["entry_count"], values["issued_at"], values["tree_depth"], values["root"])

    def edit_record_field(copy_of_entries):
      copy_of_entries[4]["signed_root_record"]["issued_at"] += 1

    def drop_an_entry(copy_of_entries):
      del copy_of_entries[3]

    def swap_two_entries(copy_of_entries):
      copy_of_entries[2], copy_of_entries[3] = copy_of_entries[3], copy_of_entries[2]

    def repeat_an_entry(copy_of_entries):
      copy_of_entries.insert(4, copy.deepcopy(copy_of_entries[3]))

    def edit_entry_hash(copy_of_entries):
      copy_of_entries[6]["entry_hash"] = "ab" * 32

    def edit_previous_hash(copy_of_entries):
      copy_of_entries[5]["previous_entry_hash"] = "cd" * 32

    def splice_in_a_record_of_another_list(copy_of_entries):
      foreign = other_entries[-1]
      copy_of_entries[7] = {"sequence_number": 8, "previous_entry_hash": copy_of_entries[6]["entry_hash"], "entry_hash": compute_public_log_entry_hash_hexadecimal(
        copy_of_entries[6]["entry_hash"], 8, foreign["signed_root_record"]), "signed_root_record": foreign["signed_root_record"]}

    def add_an_unexpected_member(copy_of_entries):
      copy_of_entries[1]["extra"] = 1

    def make_time_go_backwards_with_valid_signature(copy_of_entries):
      record = resign(copy_of_entries[5]["signed_root_record"], issued_at=copy_of_entries[4]["signed_root_record"]["issued_at"] - 100)
      copy_of_entries[5]["signed_root_record"] = record
      rehash_from(copy_of_entries, 5)

    def make_the_version_jump_with_valid_signature(copy_of_entries):
      record = resign(copy_of_entries[5]["signed_root_record"], list_version=copy_of_entries[5]["signed_root_record"]["list_version"] + 5)
      copy_of_entries[5]["signed_root_record"] = record
      rehash_from(copy_of_entries, 5)

    def change_the_root_of_a_reissue_with_valid_signature(copy_of_entries):
      reissue_index = next(index for index in range(1, len(copy_of_entries)) if copy_of_entries[index]["signed_root_record"]["list_version"] == copy_of_entries[index - 1]["signed_root_record"]["list_version"])
      record = resign(copy_of_entries[reissue_index]["signed_root_record"], root=123456789)
      copy_of_entries[reissue_index]["signed_root_record"] = record
      rehash_from(copy_of_entries, reissue_index)

    def rehash_from(copy_of_entries, start_index):
      for index in range(start_index, len(copy_of_entries)):
        copy_of_entries[index]["previous_entry_hash"] = EMPTY_LOG_HASH_HEXADECIMAL if index == 0 else copy_of_entries[index - 1]["entry_hash"]
        copy_of_entries[index]["entry_hash"] = compute_public_log_entry_hash_hexadecimal(copy_of_entries[index]["previous_entry_hash"], copy_of_entries[index]["sequence_number"],
                                                                                         copy_of_entries[index]["signed_root_record"])

    caught = [
      damaged("a field of a signed record edited (issued_at + 1)", edit_record_field, "does not verify"),
      damaged("an entry dropped from the middle", drop_an_entry, "sequence number"),
      damaged("two entries swapped", swap_two_entries, "sequence number"),
      damaged("an entry repeated", repeat_an_entry, "sequence number"),
      damaged("an entry_hash edited", edit_entry_hash),
      damaged("a previous_entry_hash edited", edit_previous_hash, "previous_entry_hash"),
      damaged("a record of another list spliced in (validly signed and chained)", splice_in_a_record_of_another_list, "another list"),
      damaged("an unexpected member in an entry", add_an_unexpected_member, "four log entry members"),
      damaged("issue time going backwards (re-signed with the publisher key, re-chained)", make_time_go_backwards_with_valid_signature, "goes backwards"),
      damaged("a list version jumping by 5 (re-signed, re-chained)", make_the_version_jump_with_valid_signature, "jumps"),
      damaged("a re-issued record with another root (re-signed, re-chained)", change_the_root_of_a_reissue_with_valid_signature, "re-issued record"),
    ]
    try:
      verify_public_log_entries_form_an_unbroken_chain_or_raise(entries, ["22" * 32], list_name)
      raise AssertionError("the auditor accepted a log whose key it does not trust")
    except PublicLogChainBroken:
      caught.append("an untrusted publisher key")
    # history rewritten by the key holder: valid signatures, valid chain, but not the history this auditor remembers
    rewritten_clock = support.ManualClock(EPOCH)
    with Scenario(registrar=scenario.registrar, clock=rewritten_clock, signing_seed_hexadecimal=publisher_seed) as rewriting_scenario:
      rewriting_scenario.create_list(list_name, depth=8, description="rewritten")
      for index in range(6):
        rewritten_clock.advance(7)
        rewriting_scenario.enroll(rewriting_scenario.new_identity(f"check7-rewrite-{index}"), "sovereign", list_name, commitment_text_of_a_number(50 + index))
      rewritten_entries = rewriting_scenario.publisher.get_public_log_entries(list_name, 4, 100)
    verify_public_log_entries_form_an_unbroken_chain_or_raise(rewritten_entries, [public_key], list_name, rewritten_entries[0]["previous_entry_hash"], 4)  # on its own it is a valid chain
    try:
      verify_public_log_entries_form_an_unbroken_chain_or_raise(rewritten_entries, [public_key], list_name, middle_hash, 4)
      raise AssertionError("the auditor accepted a rewritten history although it remembered the hash of entry 4")
    except PublicLogChainBroken as problem:
      require_that("previous_entry_hash" in str(problem), "the rewritten history must be caught by the remembered hash", str(problem))
      caught.append("a history rewritten by the key holder (caught by the remembered hash)")
    print(f"      the real log (9 entries: create, 6 joins, 1 re-issue, 1 removal) passes; resumed from a remembered hash it ends at the same hash; entries recompute; reads from a later number work")
    print(f"      {len(caught)} kinds of damage are caught: {'; '.join(caught)}")
    evidence["check_7"] = {"entries": len(entries), "damage_kinds_caught": caught}


def make_identifier_of_position(scenario: Scenario, list_name: str, position: int) -> str:
  with scenario.publisher._connection() as connection:  # the gate reads the PRIVATE table (test code only) to name the identifier that stands behind a position
    return connection.execute("SELECT canonical_identifier FROM entries WHERE list_name = ? AND position = ?", (list_name, position)).fetchone()["canonical_identifier"]


# ==========================================================================================================================================================================
# 8. every version can be rebuilt

def check_8_every_version_rebuilds_exactly_the_root_that_was_signed_for_it(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_names = ["gate-c2-6-history-a", "gate-c2-6-history-b"]
    scenario.create_list(list_names[0], depth=6)
    scenario.create_list(list_names[1], ("sovereign",), depth=9)
    for index in range(9):
      scenario.clock.advance(3)
      scenario.enroll(scenario.new_identity(f"check8-a-{index}"), "sovereign", list_names[0], commitment_text_of_a_number(index))
      if index % 3 == 1:
        scenario.enroll(scenario.new_identity(f"check8-b-{index}"), "sovereign", list_names[1], commitment_text_of_a_number(100 + index))
    scenario.publisher.remove_entry_of_identifier(list_names[0], make_identifier_of_position(scenario, list_names[0], 3), "history test")
    scenario.publisher.remove_entry_of_identifier(list_names[0], make_identifier_of_position(scenario, list_names[0], 0), "history test")
    scenario.clock.advance(3)
    scenario.publisher.reissue_current_signed_root(list_names[0])
    versions_checked = 0
    for list_name in list_names:
      records = scenario.client.fetch_signed_root_records(list_name, 0)
      records_by_version: Dict[int, List[Dict[str, Any]]] = {}
      for record in records:
        records_by_version.setdefault(record["list_version"], []).append(record)
      require_that(sorted(records_by_version) == list(range(1, max(records_by_version) + 1)), f"{list_name}: every version must have at least one signed record")
      previous_live_entries = None
      for version, version_records in records_by_version.items():
        text = scenario.client.fetch_published_list_text(list_name, version)
        parsed = parse_published_list_text(text)
        require_that(parsed.list_name == list_name and parsed.list_version == version, f"{list_name} v{version}: the file names another list or version")
        for record in version_records:
          rebuilt_root = encode_field_element_as_wire_text(parsed.build_merkle_tree(record["tree_depth"]).root)
          require_that(rebuilt_root == record["root"] and parsed.number_of_live_entries == record["entry_count"],
                       f"{list_name} v{version}: the published list does not rebuild the signed root and count")
        live_entries = {entry for entry in parsed.entries if entry != 0}
        if previous_live_entries is not None:
          require_that(len(live_entries - previous_live_entries) + len(previous_live_entries - live_entries) == 1, f"{list_name} v{version}: every version must differ from the one before by exactly one join or one removal")
        previous_live_entries = live_entries
        versions_checked += 1
      require_that(scenario.client.fetch_published_list_text(list_name) == scenario.client.fetch_published_list_text(list_name, max(records_by_version)),
                   f"{list_name}: the current list must be the newest version")
    for bad_query in ("version=0", f"version={max(records_by_version) + 1}"):
      response = UrllibHttpTransport(allow_plain_http_for_testing=True).send_request(
        "GET", scenario.service.base_url + f"/airs-zkpr/v1/published-list?list={list_names[1]}&{bad_query}", {}, None)
      require_that(response.status_code == 404, f"a version that does not exist must be 404 ({bad_query})")
    print(f"      {versions_checked} versions of 2 lists (joins, 2 removals, a re-issue): the published list of each version rebuilds exactly the root and the entry count signed for it, and every version differs from the one before by exactly one join or one removal")
    evidence["check_8"] = {"versions_checked": versions_checked}


# ==========================================================================================================================================================================
# 9. robustness of the HTTP interface

def check_9_the_http_interface_is_robust(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-robust"
    scenario.create_list(list_name)
    scenario.enroll(scenario.new_identity("check9-agent"), "sovereign", list_name, commitment_text_of_a_number(1))
    port = int(scenario.service.base_url.rsplit(":", 1)[1])
    quoted = urllib.parse.quote(list_name, safe="")

    def raw_get(path, method="GET", headers=None, body=None):
      connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
      connection.request(method, path, body=body, headers=headers or {})
      response = connection.getresponse()
      content = response.read()
      result = (response.status, content, {name.lower(): value for name, value in response.getheaders()})
      connection.close()
      return result

    odd_urls = ["/", "/airs-zkpr", "/airs-zkpr/v1", "/airs-zkpr/v1/", "/airs-zkpr/v2/lists", "/AIRS-ZKPR/v1/lists", "/airs-zkpr/v1/lists/", "/airs-zkpr/v1//lists", "/airs-zkpr/v1/lists?x=1",
                "/airs-zkpr/v1/lists?", "/airs-zkpr/v1/signed-roots", "/airs-zkpr/v1/signed-roots?list=", f"/airs-zkpr/v1/signed-roots?list={quoted}&list={quoted}",
                f"/airs-zkpr/v1/signed-roots?list={quoted}&unknown=1", f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=-1", f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=abc",
                f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=1.5", f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=01", f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=1e3",
                f"/airs-zkpr/v1/signed-roots?list={quoted}&issued_after=99999999999999999999", "/airs-zkpr/v1/signed-roots?list=no-such-list", "/airs-zkpr/v1/signed-roots?list=%00",
                "/airs-zkpr/v1/signed-roots?list=%FF%FE", "/airs-zkpr/v1/signed-roots?list=%E2%82%AC", "/airs-zkpr/v1/signed-roots?list=" + "a" * 5000,
                "/airs-zkpr/v1/signed-roots?list=../../etc/passwd", "/airs-zkpr/v1/signed-roots?list=a%2Fb%3Ac%40d", "/airs-zkpr/v1/signed-roots?%6Cist=" + quoted,
                f"/airs-zkpr/v1/published-list?list={quoted}&version=0", f"/airs-zkpr/v1/published-list?list={quoted}&version=-1", f"/airs-zkpr/v1/published-list?list={quoted}&version=2.0",
                f"/airs-zkpr/v1/published-list?list={quoted}&version=0x2", f"/airs-zkpr/v1/published-list?list={quoted}&version=%202", f"/airs-zkpr/v1/published-list?list={quoted}&version=999",
                f"/airs-zkpr/v1/published-list?list={quoted}&version=", f"/airs-zkpr/v1/published-list?version=1", f"/airs-zkpr/v1/log?list={quoted}&after=-1", f"/airs-zkpr/v1/log?list={quoted}&after=x",
                f"/airs-zkpr/v1/log?list={quoted}&after=999999", "/airs-zkpr/v1/log?list=no-such-list", f"/airs-zkpr/v1/log?list={quoted}&after=1&after=2",
                "/airs-zkpr/v1/log?list=%27%20OR%201%3D1--", "/airs-zkpr/v1/log?list=%22%3B%20DROP%20TABLE%20entries%3B--", "/airs-zkpr/v1/published-list?list=%27%20OR%20%271%27%3D%271&version=1",
                "/airs-zkpr/v1/signed-roots?list=" + quoted + "&" + "&".join(f"p{index}=1" for index in range(40)), "/airs-zkpr/v1/%00", "/airs-zkpr/v1/lists%00", "/airs-zkpr/v1/lists;x=1",
                "/airs-zkpr/v1/lists#fragment", "/airs-zkpr/v1/enrollments/extra", "/airs-zkpr/v1/%2e%2e/lists", "/..%2f..%2fetc/passwd", "/airs-zkpr/v1/lists?%", "/airs-zkpr/v1/lists?%zz=1",
                "/airs-zkpr/v1/signed-roots?list=" + quoted + "&issued_after=" + "9" * 400, "/airs-zkpr/v1/published-list?list=" + quoted + "&version=" + "9" * 400]
    for url in odd_urls:
      status, content, headers = raw_get(url)
      require_that(status < 500, f"GET {url[:100]} gave a server error", f"{status} {content[:200]!r}")
      require_that(headers.get("content-type", "").startswith("application/json"), f"GET {url[:100]} did not answer JSON", f"{status} {headers.get('content-type')}")
      if status >= 400:
        require_that(set(json.loads(content).keys()) == {"error", "message"}, f"GET {url[:100]}: an error answer must be exactly {{error, message}}", content[:200].decode("utf-8", "replace"))
    # more methods and bodies on every path (never a 5xx)
    for path in ("/airs-zkpr/v1/lists", "/airs-zkpr/v1/signed-roots", "/airs-zkpr/v1/published-list", "/airs-zkpr/v1/log", "/airs-zkpr/v1/enrollments", "/nowhere"):
      for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
        status, content, headers = raw_get(path, method=method, headers={"Content-Type": "application/json", "Content-Length": "2"} if method in ("POST", "PUT", "PATCH") else {},
                                           body=b"{}" if method in ("POST", "PUT", "PATCH") else None)
        require_that(status < 500, f"{method} {path} gave a server error", str(status))
    garbage_bodies = [b"", b"\x00" * 100, b"{", b"[]", b"null", b'{"list":"x"}', os.urandom(300), b'{"list":"%s","commitment":"0x01"}' % (b"x" * 4000), b"\xff\xfe\xfd"]
    for garbage in garbage_bodies:
      status, content, _ = raw_get("/airs-zkpr/v1/enrollments", method="POST", headers={"Content-Type": "application/json", "Content-Length": str(len(garbage)), "Authorization": "Bearer abc.def.ghi"}, body=garbage)
      require_that(status in (400, 401, 413), f"garbage body {garbage[:20]!r} must be refused with 400, 401 or 413", f"{status} {content[:120]!r}")
    # CORS: public reads allow any origin, the write does not; preflight for reads
    for path in ("/airs-zkpr/v1/lists", f"/airs-zkpr/v1/signed-roots?list={quoted}", f"/airs-zkpr/v1/published-list?list={quoted}", f"/airs-zkpr/v1/log?list={quoted}"):
      status, _, headers = raw_get(path)
      require_that(status == 200 and headers.get("access-control-allow-origin") == "*" and "max-age" in headers.get("cache-control", ""), f"GET {path[:60]}: public reads must allow any origin and be cacheable briefly")
    status, _, headers = raw_get("/airs-zkpr/v1/lists", method="OPTIONS")
    require_that(status == 200 and headers.get("access-control-allow-methods") == "GET, OPTIONS" and headers.get("access-control-allow-origin") == "*", "the preflight of a public read must be answered")
    honest = scenario.raw_request(scenario.new_identity("check9-cors"), "sovereign", list_name, commitment_text_of_a_number(2))
    status, _, response = scenario.send(honest)
    require_that(status == 201 and "access-control-allow-origin" not in response.headers and response.headers.get("cache-control") == "no-store", "the enrollment answer must not allow other origins and must not be cached")
    # a stalled upload (Content-Length 100, 10 octets sent, connection kept open) occupies only its own thread: other requests are still answered
    stalled = socket.create_connection(("127.0.0.1", port), timeout=30)
    stalled.sendall(b"POST /airs-zkpr/v1/enrollments HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n0123456789")
    time.sleep(0.5)  # gate-only pause: gives the server time to block on the stalled upload
    status, _, _ = raw_get("/airs-zkpr/v1/lists")
    require_that(status == 200, "a stalled upload must not block other requests")
    stalled.close()
    print(f"      {len(odd_urls)} odd URLs and queries, every method on every path, {len(garbage_bodies)} garbage bodies: never a 5xx, always JSON with exactly {{error, message}}, bodies refused with 400/401/413")
    print("      public reads allow any origin and cache briefly; the preflight answers; the enrollment answer allows no origin and is no-store")

  # an UNEXPECTED failure inside the publisher (planted: reading the log raises, with private-looking text in the exception) must reach the client as exactly
  # {error: internal_error, message: <fixed text>} with status 500 and NOT contain the exception text, and the operator's reporter must get the exception;
  # a reporter that itself fails must not change the answer
  reported_exceptions = []
  secret_looking_text_inside_the_exception = "did:private:identifier-id-zzzzz-zzzzz-zzzzz-zzzzz /var/lib/airs/secret.sqlite"

  class PlantedPublisherThatFailsWhenTheLogIsRead(ListPublisher):
    def get_public_log_entries(self, *arguments, **keyword_arguments):
      raise RuntimeError(secret_looking_text_inside_the_exception)

  def reporter_that_records_the_exception(problem):
    reported_exceptions.append(problem)

  def reporter_that_itself_fails(problem):
    raise RuntimeError("the reporter itself is broken")

  for reporter, label in ((reporter_that_records_the_exception, "a recording reporter"), (reporter_that_itself_fails, "a reporter that itself fails"), (None, "no reporter")):
    with Scenario(publisher_class=PlantedPublisherThatFailsWhenTheLogIsRead, unexpected_error_reporter=reporter) as faulty_scenario:
      faulty_scenario.create_list("gate-c2-6-faulty")
      faulty_port = int(faulty_scenario.service.base_url.rsplit(":", 1)[1])
      connection = http.client.HTTPConnection("127.0.0.1", faulty_port, timeout=30)
      connection.request("GET", "/airs-zkpr/v1/log?list=gate-c2-6-faulty")
      response = connection.getresponse()
      content = response.read()
      connection.close()
      require_that(response.status == 500 and response.getheader("Content-Type", "").startswith("application/json"), f"an unexpected failure ({label}) must be a JSON 500", f"{response.status} {content[:200]!r}")
      require_that(json.loads(content) == {"error": "internal_error", "message": "the publisher could not handle the request"}, f"the 500 answer ({label}) must be exactly the fixed text", content.decode("utf-8", "replace"))
      require_that(secret_looking_text_inside_the_exception.encode("utf-8") not in content and b"Traceback" not in content, f"the 500 answer ({label}) must not show the exception text or a trace")
      second_connection = http.client.HTTPConnection("127.0.0.1", faulty_port, timeout=30)
      second_connection.request("GET", "/airs-zkpr/v1/lists")
      status_of_a_public_read_that_still_works = second_connection.getresponse().status
      second_connection.close()
      require_that(status_of_a_public_read_that_still_works == 200, f"after an unexpected failure ({label}) the service must still answer other requests")
  require_that(len(reported_exceptions) == 1 and isinstance(reported_exceptions[0], RuntimeError) and secret_looking_text_inside_the_exception in str(reported_exceptions[0]),
               "the operator's reporter must receive exactly the unexpected exception", repr(reported_exceptions))
  print("      an unexpected failure inside the publisher is a JSON 500 with a fixed message (no exception text, no trace), the operator's reporter receives the exception, a broken reporter changes nothing, and the service keeps answering")
  evidence["check_9"] = {"odd_urls": len(odd_urls), "garbage_bodies": len(garbage_bodies), "unexpected_failure_answers_checked": 3}


# ==========================================================================================================================================================================
# 10. removal and re-issue

def check_10_removal_when_an_identifier_stops_qualifying_and_reissue(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-removal"
    scenario.create_list(list_name, ("sovereign", "portable"), depth=8)
    identities = [scenario.new_identity(f"check10-agent-{index}") for index in range(6)]
    commitments = [10 ** 40 + 600 + index for index in range(6)]
    for index, identity in enumerate(identities):
      scenario.clock.advance(1)
      scenario.enroll(identity, "sovereign" if index % 2 == 0 else "portable", list_name, encode_field_element_as_wire_text(commitments[index]))
    version_before_removal = scenario.snapshot(list_name)["record"]["list_version"]
    require_that(version_before_removal == 7, "setup: 6 joins make version 7")
    tiers_now = {identities[0].canonical_identifier: "sovereign", identities[1].canonical_identifier: "portable", identities[2].canonical_identifier: "virtual",
                 identities[3].canonical_identifier: "portable", identities[4].canonical_identifier: None, identities[5].canonical_identifier: "sovereign"}
    lookups_made: List[str] = []
    reissue_during_lookup_finished = []

    def current_tier_of(identifier):
      lookups_made.append(identifier)
      if len(lookups_made) == 1:  # a write from INSIDE the first lookup: it can only finish if the lookups run outside the write transaction
        scenario.publisher.reissue_current_signed_root(list_name)
        reissue_during_lookup_finished.append(True)
      return tiers_now[identifier]

    result_holder: List[int] = []
    worker = threading.Thread(target=lambda: result_holder.append(scenario.publisher.remove_entries_of_identifiers_that_no_longer_qualify(list_name, current_tier_of)), daemon=True)
    scenario.clock.advance(60)
    worker.start()
    worker.join(timeout=60)
    require_that(not worker.is_alive(), "the removal never finished: the tier lookups must not run inside the write transaction (a write from a lookup blocked)")
    require_that(result_holder == [2] and reissue_during_lookup_finished == [True] and sorted(lookups_made) == sorted(tiers_now), "two identifiers (virtual, not operational) must be removed after all 6 were looked up",
                 f"{result_holder} {lookups_made}")
    snapshot = scenario.snapshot(list_name)
    require_that(snapshot["record"]["list_version"] == version_before_removal + 1 and snapshot["record"]["entry_count"] == 4, "both removals must make ONE new version with 4 live entries")
    parsed = parse_published_list_text(snapshot["text"])
    expected_leaves = [commitments[0], commitments[1], 0, commitments[3], 0, commitments[5]]
    require_that(list(parsed.entries) == expected_leaves, "positions 2 and 4 must stay in place with leaf 0; the others unchanged", str(parsed.entries))
    require_that(snapshot["record"]["root"] == expected_root_text_of(list_name, version_before_removal + 1, expected_leaves, 8), "the root after the removals is not the independently built root")
    # the old version is still there, with the old leaves
    old_parsed = parse_published_list_text(scenario.client.fetch_published_list_text(list_name, version_before_removal))
    require_that(list(old_parsed.entries) == commitments, "the version before the removal must stay rebuildable with its old leaves")
    # nobody to remove: no new version; unknown identifier: None
    version_now = snapshot["record"]["list_version"]
    require_that(scenario.publisher.remove_entries_of_identifiers_that_no_longer_qualify(list_name, lambda identifier: "sovereign") == 0 and scenario.snapshot(list_name)["record"]["list_version"] == version_now,
                 "when everybody still qualifies nothing may change")
    require_that(scenario.publisher.remove_entry_of_identifier(list_name, "urn:aid:global:id-aaaaa-aaaaa-aaaaa-aaaaa", "nobody") is None, "removing an identifier without an entry must return None")
    require_that(scenario.snapshot(list_name)["record"]["list_version"] == version_now, "removing nobody must not change the version")
    # a removed identifier may join again, at a NEW position (positions are never reused)
    scenario.clock.advance(1)
    rejoin_receipt = scenario.enroll(identities[2], "sovereign", list_name, commitment_text_of_a_number(9999))
    require_that(rejoin_receipt.position == 6, "a returning identifier must get a new position (6), never its old one", str(rejoin_receipt.position))
    # re-issue: same version, same root, same count, newer time, logged
    before = scenario.snapshot(list_name)
    scenario.clock.advance(3600)
    reissued = scenario.publisher.reissue_current_signed_root(list_name)
    require_that((reissued["list_version"], reissued["root"], reissued["entry_count"]) == (before["record"]["list_version"], before["record"]["root"], before["record"]["entry_count"])
                 and reissued["issued_at"] == before["record"]["issued_at"] + 3600 and reissued["signature"] != before["record"]["signature"], "a re-issued record must keep version, root and count and move the time")
    require_that(scenario.snapshot(list_name)["log_length"] == before["log_length"] + 1 and scenario.snapshot(list_name)["text"] == before["text"], "a re-issue adds one log entry and changes no list")
    verify_signed_root_record_against_trusted_publisher_keys(before["record"], [scenario.service.publisher_public_key_hexadecimal])  # the older record still verifies
    print("      two of six identifiers stop qualifying (one 'virtual', one no longer operational): ONE new version, positions kept with leaf 0, root equals the independently built root, the old version still rebuilds")
    print("      the tier lookups run OUTSIDE the write transaction (a write from inside a lookup completes); nobody to remove or an unknown identifier changes nothing")
    print("      a removed identifier joins again at a NEW position (6); a re-issue keeps version, root and count, moves the time by 3600, adds one log entry")
    evidence["check_10"] = {"removed": 2, "rejoin_position": rejoin_receipt.position}


# ==========================================================================================================================================================================
# 11. the clients

class QueryRewritingTransport(HttpTransport):
  """NEGATIVE-CONTROL-STYLE test double at the client boundary: answers the question for list B when the client asked for list A (a confused or malicious cache in the middle)."""

  def __init__(self, real_transport, ask_for_instead):
    self._real_transport = real_transport
    self._ask_for_instead = ask_for_instead

  def send_request(self, method, absolute_url, headers, body_octets):
    return self._real_transport.send_request(method, re.sub(r"list=[^&]+", "list=" + urllib.parse.quote(self._ask_for_instead, safe=""), absolute_url), headers, body_octets)


def start_a_small_wsgi_service(application):
  server = make_server("127.0.0.1", 0, application, handler_class=support.QuietWsgiRequestHandler)
  threading.Thread(target=server.serve_forever, daemon=True).start()
  return server, f"http://127.0.0.1:{server.server_port}"


def check_11_the_clients_refuse_what_they_cannot_trust(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_a, list_b = "gate-c2-6-client-a", "gate-c2-6-client-b"
    scenario.create_list(list_a)
    scenario.create_list(list_b)
    for index in range(3):
      scenario.clock.advance(5)
      scenario.enroll(scenario.new_identity(f"check11-a-{index}"), "sovereign", list_a, commitment_text_of_a_number(index))
    scenario.enroll(scenario.new_identity("check11-b"), "sovereign", list_b, commitment_text_of_a_number(50))
    key = scenario.service.publisher_public_key_hexadecimal
    plain = UrllibHttpTransport(allow_plain_http_for_testing=True)
    other_seed, other_key = generate_publisher_signing_seed_and_public_key_hexadecimal()
    # 1. a record signed by another key than the one configured
    other_key_client = scenario.service.make_client(trusted_publisher_public_keys_hexadecimal=[other_key])
    for call in (lambda: other_key_client.fetch_signed_root_records(list_a), lambda: other_key_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(list_a),
                 lambda: other_key_client.fetch_signed_root_records(list_a, 0)):
      try:
        call()
        raise AssertionError("a client configured with another publisher key accepted the answer")
      except ListPublisherAnswerNotTrusted:
        pass
    # 2. a verified record that names another list
    confused_client = scenario.service.make_client(http_transport=QueryRewritingTransport(plain, list_b))
    try:
      confused_client.fetch_signed_root_records(list_a)
      raise AssertionError("a client accepted a validly signed record of another list")
    except ListPublisherAnswerNotTrusted as problem:
      require_that("another list" in str(problem), "the refusal must say that the record names another list", str(problem))
    # 3. plain http is refused by default; 4. no redirect is followed (and the Authorization field goes nowhere else); 5. an oversized answer is refused
    try:
      UrllibHttpTransport().send_request("GET", scenario.service.base_url + "/airs-zkpr/v1/lists", {}, None)
      raise AssertionError("plain http was used without allow_plain_http_for_testing")
    except ValueError:
      pass
    requests_seen_by_the_redirect_target: List[Dict[str, str]] = []

    def target_application(environ, start_response):
      requests_seen_by_the_redirect_target.append({"authorization": environ.get("HTTP_AUTHORIZATION", ""), "path": environ.get("PATH_INFO", "")})
      start_response("200 OK", [("Content-Type", "application/json")])
      return [b'{"lists":[],"publisher_public_key":"00"}']

    target_server, target_url = start_a_small_wsgi_service(target_application)

    def redirecting_application(environ, start_response):
      start_response("302 Found", [("Location", target_url + "/stolen"), ("Content-Type", "text/plain")])
      return [b"moved"]

    redirect_server, redirect_url = start_a_small_wsgi_service(redirecting_application)
    redirected_client = ListPublisherHttpClient(redirect_url, [key], plain)
    try:
      redirected_client.fetch_publisher_listing()
      raise AssertionError("the client followed or accepted a redirect")
    except ListPublisherAnswerNotTrusted:
      pass
    agent = scenario.new_identity("check11-redirected")
    try:
      redirected_client.enroll_commitment_in_list(list_name=list_a, commitment_wire_text=commitment_text_of_a_number(77), access_token_text=scenario.token_for(agent, "sovereign"),
                                                  confirmation_jwk=agent.confirmation_jwk, sign_signature_base_with_confirmation_key=agent.sign_signature_base,
                                                  now_unix_seconds_as_the_issuer_sees_it=scenario.clock.unix_seconds_now)
      raise AssertionError("an enrollment answered by a redirect was treated as success")
    except (ListPublisherAnswerNotTrusted, ListPublisherRefusedRequest):
      pass
    require_that(requests_seen_by_the_redirect_target == [], "a redirect target received a request: the Authorization field could have been sent to another host", str(requests_seen_by_the_redirect_target))
    target_server.shutdown()
    redirect_server.shutdown()

    def large_application(environ, start_response):
      start_response("200 OK", [("Content-Type", "application/json")])
      return [b"x" * (3 * 1024 * 1024)]

    large_server, large_url = start_a_small_wsgi_service(large_application)
    try:
      UrllibHttpTransport(maximum_response_octets=1024 * 1024, allow_plain_http_for_testing=True).send_request("GET", large_url + "/", {}, None)
      raise AssertionError("an oversized answer was accepted")
    except ValueError:
      pass
    large_server.shutdown()
    # 6. the roots cache
    cache_clock = support.ManualClock(scenario.clock.unix_seconds_now)
    cache = TrustedPublisherRootsCache(scenario.service.make_client(), [list_a], maximum_root_age_in_seconds=86400, minimum_seconds_between_refreshes=0, clock_returning_unix_seconds=cache_clock)
    roots = cache.get_trusted_signed_list_roots()
    require_that(sorted(root.list_version for root in roots) == [1, 2, 3, 4] and all(root.list_name == list_a for root in roots), "the cache must hold every root inside the window", str([r.list_version for r in roots]))
    scenario.clock.advance(50000)
    cache_clock.unix_seconds_now = scenario.clock.unix_seconds_now
    scenario.publisher.reissue_current_signed_root(list_a)  # fresh record of the unchanged version 4
    scenario.clock.advance(40000)  # now the first four records are older than 86400 s, the re-issue is 40000 s old
    cache_clock.unix_seconds_now = scenario.clock.unix_seconds_now
    roots = cache.get_trusted_signed_list_roots()
    require_that([(root.list_version, root.issued_at) for root in roots] == [(4, scenario.clock.unix_seconds_now - 40000)], "the cache must drop roots older than the window and keep the re-issued one",
                 str([(root.list_version, root.issued_at) for root in roots]))
    # a second cache whose network can be cut and restored: a failure that is reported while the publisher is down must no longer be reported once a refresh has worked again
    # (found by gate C4.3 in the marks roots cache of the Mark Publisher client; the same one-line defect was in this cache)
    class TransportThatCanBeCut:
      def __init__(self):
        self.the_network_is_cut = False
        self._real_transport = UrllibHttpTransport(allow_plain_http_for_testing=True)

      def send_request(self, method, url, headers, body_octets):
        if self.the_network_is_cut:
          raise OSError("the network is cut (this gate cut it)")
        return self._real_transport.send_request(method, url, headers, body_octets)

    cuttable_transport = TransportThatCanBeCut()
    cache_with_a_cuttable_network = TrustedPublisherRootsCache(scenario.service.make_client(http_transport=cuttable_transport), [list_a], maximum_root_age_in_seconds=86400,
                                                               minimum_seconds_between_refreshes=0, clock_returning_unix_seconds=cache_clock)
    describe_roots = lambda served_roots: [(root.list_name, root.list_version, root.issued_at, root.root) for root in served_roots]  # noqa: E731  (what a cache serves, as comparable values)
    roots_before_the_cut = describe_roots(cache_with_a_cuttable_network.get_trusted_signed_list_roots())
    require_that(len(roots_before_the_cut) == 1 and cache_with_a_cuttable_network.last_refresh_failure_text is None, "a cache that has just reached the publisher must serve its roots and report no failure")
    cuttable_transport.the_network_is_cut = True
    cache_clock.advance(1)
    require_that(describe_roots(cache_with_a_cuttable_network.get_trusted_signed_list_roots()) == roots_before_the_cut
                 and (cache_with_a_cuttable_network.last_refresh_failure_text or "").startswith("OSError"),
                 "with the network cut the cache must keep serving its roots and report the failure", str(cache_with_a_cuttable_network.last_refresh_failure_text))
    cuttable_transport.the_network_is_cut = False
    cache_clock.advance(1)
    require_that(describe_roots(cache_with_a_cuttable_network.get_trusted_signed_list_roots()) == roots_before_the_cut and cache_with_a_cuttable_network.last_refresh_failure_text is None,
                 "after the network came back and the cache refreshed, it still reports the failure of the earlier refresh", str(cache_with_a_cuttable_network.last_refresh_failure_text))
    scenario.service.stop()
    cache_clock.advance(100)
    still_served = cache.get_trusted_signed_list_roots()
    require_that(len(still_served) == 1 and cache.last_refresh_failure_text is not None, "while the publisher is down the cache must keep serving what it has and report the failure",
                 str(cache.last_refresh_failure_text))
    empty_cache = TrustedPublisherRootsCache(scenario.service.make_client(), [list_a], clock_returning_unix_seconds=cache_clock)
    try:
      empty_cache.get_trusted_signed_list_roots()
      raise AssertionError("a cache that never reached the publisher returned roots")
    except (OSError, ListPublisherAnswerNotTrusted, ListPublisherRefusedRequest):
      pass
    print("      a client configured with another publisher key refuses every answer; a validly signed record of another list is refused ('names another list')")
    print("      plain http refused by default; a redirect is neither followed nor accepted and its target saw no request (the Authorization field goes nowhere else); an answer over the size cap is refused")
    print("      the roots cache holds the 4 records inside the window, drops those older than 86400 s and keeps the re-issued one, keeps serving it while the publisher is down (and says so), and raises if it never had any")
    evidence["check_11"] = {"cache_roots_after_expiry": 1}


# ==========================================================================================================================================================================
# 12. restart, key binding, files

def check_12_restart_key_binding_and_files(evidence: Dict[str, Any]) -> None:
  with Scenario() as scenario:
    list_name = "gate-c2-6-restart"
    scenario.create_list(list_name)
    for index in range(3):
      scenario.clock.advance(2)
      scenario.enroll(scenario.new_identity(f"check12-{index}"), "sovereign", list_name, commitment_text_of_a_number(index))
    before = scenario.snapshot(list_name)
    log_before = scenario.publisher.get_public_log_entries(list_name, 0, 100)
    restarted = ListPublisher(scenario.service.database_path, scenario.service.signing_seed_hexadecimal, clock_returning_unix_seconds=scenario.clock)
    require_that(restarted.get_current_signed_root_record(list_name) == before["record"] and restarted.get_published_list_text(list_name) == before["text"] and
                 restarted.get_public_log_entries(list_name, 0, 100) == log_before and restarted.publisher_public_key_hexadecimal == scenario.service.publisher_public_key_hexadecimal,
                 "a restarted publisher must see exactly the state of the old one")
    other_seed, _ = generate_publisher_signing_seed_and_public_key_hexadecimal()
    try:
      ListPublisher(scenario.service.database_path, other_seed, clock_returning_unix_seconds=scenario.clock)
      raise AssertionError("a publisher with another signing key was allowed to open the database")
    except PublisherKeyDoesNotMatchTheDatabase:
      pass
    require_that(scenario.snapshot(list_name) == before, "refusing the wrong key must not touch the database")
    require_that(stat.S_IMODE(scenario.service.database_path.stat().st_mode) == 0o600, "the database file must be created with mode 0600", oct(stat.S_IMODE(scenario.service.database_path.stat().st_mode)))
    # the key file loader
    key_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_gate_publisher_key_"))
    key_path = key_directory / "sub" / "publisher_signing_seed.hex"
    first_seed = load_or_create_publisher_signing_seed_from_key_file(key_path)
    require_that(re.fullmatch(r"[0-9a-f]{64}", first_seed) and stat.S_IMODE(key_path.stat().st_mode) == 0o600 and stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700,
                 "the key file must be 64 hex digits, mode 0600, in a 0700 directory")
    require_that(load_or_create_publisher_signing_seed_from_key_file(key_path) == first_seed, "a second load must return the same seed")
    key_path.chmod(0o640)
    try:
      load_or_create_publisher_signing_seed_from_key_file(key_path)
      raise AssertionError("a key file readable by the group was accepted")
    except PermissionError:
      pass
    key_path.chmod(0o600)
    key_path.write_text("not a key\n")
    try:
      load_or_create_publisher_signing_seed_from_key_file(key_path)
      raise AssertionError("a malformed key file was accepted")
    except ValueError:
      pass
    shutil.rmtree(key_directory, ignore_errors=True)
    print("      a restarted publisher (new object, same database and key) sees the same record, list text and log; another signing key on the same database is refused and nothing is touched")
    print("      database file mode 0600; key file: created once with 0600 in a 0700 directory, reloaded identically; group-readable or malformed key files are refused")
    evidence["check_12"] = {"restart_state_identical": True}


# ==========================================================================================================================================================================
# 13. end to end with real proofs

def check_13_end_to_end_with_real_proofs(evidence: Dict[str, Any]) -> None:
  scratch = SCRATCH_DIRECTORY / "e2e"
  shutil.rmtree(scratch, ignore_errors=True)
  scratch.mkdir(parents=True)
  list_name = "gate-c2-6-e2e"
  with Scenario() as scenario:
    scenario.create_list(list_name, TIERS_OF_THE_OPEN_LIST, depth=20, description="end to end")
    vault = PerListSecretVault(scratch / "vault", SoftwareKeyFileSealingBackend(scratch / "keys" / "vault_key.hex"))
    secrets_by_index: Dict[int, int] = {}
    commitments: List[int] = []
    identities = [scenario.new_identity(f"check13-agent-{index}") for index in range(101)]
    started = time.monotonic()
    for index, identity in enumerate(identities):
      scenario.clock.advance(1)
      if index == 0:  # the first agent is the one that really uses the vault, as the README will show
        commitment_text = vault.get_commitment_wire_text_for_list(list_name)
        secrets_by_index[0] = vault.get_or_create_secret_scalar_for_list(list_name)
      else:
        secrets_by_index[index] = world_builder.derive_test_secret_from_seed_text_and_index("c2-6-e2e", index)
        commitment_text = encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secrets_by_index[index])))
      commitments.append(int(commitment_text, 16))
      receipt = scenario.enroll(identity, TIERS_OF_THE_OPEN_LIST[index % 3], list_name, commitment_text)
      require_that(receipt.position == index, f"agent {index} got position {receipt.position}")
    seconds_to_enroll_101 = time.monotonic() - started
    record_before_removal, text_before_removal = scenario.client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(list_name)
    require_that(record_before_removal["entry_count"] == 101 and record_before_removal["list_version"] == 102 and
                 record_before_removal["root"] == expected_root_text_of(list_name, 102, commitments, 20), "101 joins must make version 102 with the independently built root")
    options_for_verification = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD}
    trusted_keys = [scenario.service.publisher_public_key_hexadecimal]

    def make_presentation(agent_index: int, record: Dict[str, Any], list_text: str, now: int):
      challenge = helpers.make_fresh_challenge_wire_text()
      presentation, seconds = helpers.create_presentation_in_python("scoped-nickname-presentation", {
        "secret_scalar": secrets_by_index[agent_index], "published_list_text": list_text, "signed_root_record": record, "trusted_publisher_public_keys_hexadecimal": trusted_keys,
        "relying_party_origin": ORIGIN, "nickname_period": PERIOD, "challenge": challenge, "now_unix_seconds": now})
      return presentation, challenge, seconds

    def verify_in_python(presentation, challenge, now, roots, expect_reason, roots_are_already_trusted_values=False):
      outcomes = helpers.verify_cases_in_python("scoped-nickname-presentation", dict(options_for_verification, now_unix_seconds=now), [{"name": "case", "presentation": presentation, "expected_challenge": challenge}],
                                                roots, trusted_keys, pass_the_records_unverified_as_the_trusted_roots=roots_are_already_trusted_values, use_one_registry_for_all_cases=False)
      result = outcomes[0]["result"]
      require_that(result["is_valid"] == (expect_reason is None) and result["reason_for_rejection"] == expect_reason, f"verification at {now}: expected {expect_reason}, got {result}")
      return result

    cache_clock = support.ManualClock(scenario.clock.unix_seconds_now)
    cache = TrustedPublisherRootsCache(scenario.service.make_client(), [list_name], maximum_root_age_in_seconds=86400, minimum_seconds_between_refreshes=0, clock_returning_unix_seconds=cache_clock)

    def trusted_records_now() -> List[Dict[str, Any]]:
      cache_clock.unix_seconds_now = scenario.clock.unix_seconds_now
      return scenario.client.fetch_signed_root_records(list_name, scenario.clock.unix_seconds_now - 86400)

    # (a) control: agent 1 proves membership BEFORE any removal
    scenario.clock.advance(100)
    presentation_1, challenge_1, seconds_1 = make_presentation(1, record_before_removal, text_before_removal, scenario.clock.unix_seconds_now)
    first_result = verify_in_python(presentation_1, challenge_1, scenario.clock.unix_seconds_now, trusted_records_now(), None)
    nickname_of_agent_1 = first_result["nickname"]
    # (b) agent 1 stops qualifying and is removed in a new version
    scenario.clock.advance(3500)
    removed_count = scenario.publisher.remove_entries_of_identifiers_that_no_longer_qualify(
      list_name, lambda identifier: "declared" if identifier == identities[1].canonical_identifier else "sovereign")
    require_that(removed_count == 1, "exactly agent 1 must be removed")
    record_after_removal, text_after_removal = scenario.client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(list_name)
    require_that(record_after_removal["list_version"] == 103 and record_after_removal["entry_count"] == 100 and record_after_removal["issued_at"] == scenario.clock.unix_seconds_now,
                 "after the removal: version 103, 100 live entries")
    # (c) the removed agent cannot prove against the newest root ...
    try:
      make_presentation(1, record_after_removal, text_after_removal, scenario.clock.unix_seconds_now)
      raise AssertionError("a removed agent made a presentation against the newest root")
    except PresentationCannotBeCreated as refusal:
      require_that(refusal.reason_code == "entry_not_on_the_list", "the prover must refuse with entry_not_on_the_list", refusal.reason_code)
    # ... but can against an OLDER root, while that root is inside the window: the documented limit of rule 4
    scenario.clock.advance(100)
    presentation_2, challenge_2, _ = make_presentation(1, record_before_removal, text_before_removal, scenario.clock.unix_seconds_now)
    verify_in_python(presentation_2, challenge_2, scenario.clock.unix_seconds_now, trusted_records_now(), None)
    # (d) an honest agent proves against the newest root from the cache, and BOTH verifiers accept it
    honest_record = select_newest_signed_root_record_of_a_list(scenario.client.fetch_signed_root_records(list_name, 0), list_name, trusted_keys)
    require_that(honest_record == record_after_removal, "the newest-root helper must pick the record issued by the removal")
    presentation_0, challenge_0, seconds_0 = make_presentation(0, honest_record, scenario.client.fetch_published_list_text(list_name, honest_record["list_version"]), scenario.clock.unix_seconds_now)
    now_for_checks = scenario.clock.unix_seconds_now
    cache_clock.unix_seconds_now = now_for_checks
    roots_from_cache = cache.get_trusted_signed_list_roots()
    result_python = verify_in_python(presentation_0, challenge_0, now_for_checks, roots_from_cache, None, roots_are_already_trusted_values=True)
    javascript_outcomes = helpers.verify_cases_in_javascript(
      "scoped-nickname-presentation", dict(options_for_verification, now_unix_seconds=now_for_checks), [{"name": "case", "presentation": presentation_0, "expected_challenge": challenge_0}],
      scenario.client.fetch_signed_root_records(list_name, now_for_checks - 86400), trusted_keys, use_one_registry_for_all_cases=False)
    require_that(javascript_outcomes[0]["result"]["is_valid"] is True and javascript_outcomes[0]["result"]["nickname"] == result_python["nickname"],
                 "the JavaScript verifier must accept the same presentation and compute the same nickname", str(javascript_outcomes))
    require_that(result_python["nickname"] != nickname_of_agent_1, "two agents must have different nicknames at one service")
    # (e) after the old root has aged out: the removed agent's presentation is refused
    scenario.clock.advance(86400 - 3500 - 100 - 100 + 500)  # now the pre-removal record is older than 86400 s, the removal record is not
    now_late = scenario.clock.unix_seconds_now
    require_that(now_late - record_before_removal["issued_at"] > 86400 and now_late - record_after_removal["issued_at"] <= 86400, "setup of the window test is wrong")
    verify_in_python(presentation_2, challenge_2, now_late, scenario.client.fetch_signed_root_records(list_name, 0), "root_too_old")  # a verifier that never drops old roots: refused by age
    verify_in_python(presentation_2, challenge_2, now_late, scenario.client.fetch_signed_root_records(list_name, now_late - 86400), "root_not_trusted")  # a verifier whose cache dropped them
    verify_in_python(presentation_0, challenge_0, now_late, scenario.client.fetch_signed_root_records(list_name, now_late - 86400), None)  # the honest agent's newer root still works
    # (f) re-issue: the honest agent's old presentation survives past the window of the removal record
    scenario.clock.advance(10000)
    now_after_the_window = scenario.clock.unix_seconds_now
    require_that(now_after_the_window - record_after_removal["issued_at"] > 86400, "setup: the removal record must now be older than the window")
    verify_in_python(presentation_0, challenge_0, now_after_the_window, scenario.client.fetch_signed_root_records(list_name, 0), "root_too_old")
    scenario.publisher.reissue_current_signed_root(list_name)
    verify_in_python(presentation_0, challenge_0, now_after_the_window, scenario.client.fetch_signed_root_records(list_name, now_after_the_window - 86400), None)
    cache_clock.unix_seconds_now = now_after_the_window
    require_that(len(cache.get_trusted_signed_list_roots()) == 1 and cache.get_trusted_signed_list_roots()[0].issued_at == now_after_the_window, "the cache must hold exactly the re-issued root after the window")
    # (g) the whole log of this list audits
    last_hash = verify_public_log_entries_form_an_unbroken_chain_or_raise(scenario.client.fetch_public_log_entries(list_name), trusted_keys, list_name)
    print(f"      101 agents joined over HTTP in {seconds_to_enroll_101:.1f} s (agent 0 with the sealed vault); version 102 equals the independently built depth-20 root; the log of {len(scenario.client.fetch_public_log_entries(list_name))} entries audits")
    print(f"      the newest signed root and its list were fetched by the client; real R1 presentations: {seconds_1:.0f} s, {seconds_0:.0f} s to make; the Python AND the JavaScript verifier accepted agent 0's against roots from the cache (same nickname)")
    print("      removal of agent 1 (version 103): the prover refuses it against the newest root (entry_not_on_the_list); against the OLDER root it still proves while that root is inside the window (documented limit of rule 4)")
    print("      86400 s after the old root: refused (root_too_old for a verifier that keeps old roots, root_not_trusted for one whose cache dropped them); the honest agent still works; a re-issue keeps its old presentation valid past the window")
    evidence["check_13"] = {"agents": 101, "seconds_to_enroll_101": round(seconds_to_enroll_101, 1), "seconds_to_prove_agent_1": round(seconds_1, 1), "seconds_to_prove_agent_0": round(seconds_0, 1),
                           "last_log_hash": last_hash, "javascript_verifier_accepted": True}


CHECKS = [
  ("joining a list over HTTP: signed roots that cover everything, rebuildable versions", check_1_joining_over_http),
  ("qualification by the tier of the binding used", check_2_qualification_by_the_tier_of_the_binding_used),
  ("one live entry per identifier and per commitment, also under simultaneous requests", check_3_one_live_entry_per_identifier_and_commitment),
  ("the request must be authenticated (RFC 9421 under the token's key), and every defective request changes nothing", check_4_every_way_to_be_wrong_in_the_request_is_refused_and_changes_nothing),
  ("the access token must be valid, each defect with its own reason", check_5_every_defective_access_token_is_refused_for_its_own_reason),
  ("nothing private is public", check_6_nothing_private_is_public),
  ("the public log is an auditable hash chain", check_7_the_public_log_is_an_auditable_hash_chain),
  ("every version rebuilds exactly the root signed for it", check_8_every_version_rebuilds_exactly_the_root_that_was_signed_for_it),
  ("the HTTP interface is robust", check_9_the_http_interface_is_robust),
  ("removal when an identifier stops qualifying, and re-issue", check_10_removal_when_an_identifier_stops_qualifying_and_reissue),
  ("the clients refuse what they cannot trust; the roots cache", check_11_the_clients_refuse_what_they_cannot_trust),
  ("restart, key binding and files", check_12_restart_key_binding_and_files),
  ("END TO END with real proofs: join, fetch, prove, verify in both languages, removal window, re-issue", check_13_end_to_end_with_real_proofs),
]


def main():
  check_count = len(CHECKS)
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_6_the_list_publisher_enrollment_roots_log_removal_and_the_end_to_end_flow"}
  shutil.rmtree(SCRATCH_DIRECTORY, ignore_errors=True)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  for index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(index, check_count, description)
    started = time.monotonic()
    check(evidence)
    print(f"      PASS ({time.monotonic() - started:.0f} s)")
  artifact_path = toolchain.write_evidence_json("phase_c2_6_the_list_publisher", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 LIST PUBLISHER (C2.6) CHECKS PASS ===")


if __name__ == "__main__":
  main()
