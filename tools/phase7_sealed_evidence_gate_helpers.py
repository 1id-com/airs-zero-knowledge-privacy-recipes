"""Development tool (NOT released): what the Phase 7 gate of R14 (C7.6, sealed evidence) needs and the gate must not take from the library it tests.

1. THE ORACLES THE GATE WRITES ITSELF. The Merkle tree hash, the inclusion path and the consistency proof are written here as the RECURSIVE definitions of RFC 9162 Section 2.1 (MTH, PATH, SUBPROOF: they
   slice lists of leaf data and share no code with the library's bit-by-bit iterative algorithms), and the two proofs are checked by a recursive reconstruction that is also written from the definition.
   The disclosure text of RFC 9901 Section 4.2.1 is written with its own JSON string escaping (RFC 8259 Section 7), the digest of Section 4.2.3 with `hashlib`; the commitment of a record, the bundle
   digest, the log entry, the signed text of a tree head and the two challenges that cover a submission and a disclosure are written here from the definitions in the documents of the recipe (DECISIONS
   F57; the module text of the recipe says the same). Nothing of them is taken from the library. The Ed25519 signatures of the tree heads are checked by two standard verifiers that this repository did not
   write: the `cryptography` package and the `crypto.verify` of Node (tools/node_verify_ed25519_signatures_with_the_standard_crypto_module_of_node.mjs).
2. THE TWO LIBRARIES BEHIND ONE ADAPTER. `SealedEvidenceInPython` and `SealedEvidenceInJavascript` offer the same methods on the RFC 9162 core and on the recipe, with plain Python values (dicts, lists,
   integers, bytes); the JavaScript side is driven through the Node session (tools/phase7_node_session.py). A refusal of a library becomes `SealedEvidenceLibraryRefusal(reason_code, error_name)`.

No secret of a real person is involved: every secret here is TEST DATA derived from a public seed text, every salt that the gate gives a record is TEST DATA, and the log's signing seed is a test value.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import subprocess
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import dev_toolchain as toolchain
from airs_zero_knowledge_privacy_recipes.core import merkle_tree_hash_and_proofs_of_rfc_9162 as merkle_core_of_python
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

from phase7_gate_helpers import oracle_composition_challenge_wire_text
from phase7_node_session import AsBigInt, AsDoubleNumber, JavascriptCallRefused, LARGEST_INTEGER_THAT_A_JAVASCRIPT_NUMBER_HOLDS_EXACTLY, NodeSessionDrivingTheJavascriptRecipes

PROJECT_ROOT = toolchain.PROJECT_ROOT
NODE_PROGRAM_THAT_VERIFIES_ED25519_SIGNATURES = PROJECT_ROOT / "tools" / "node_verify_ed25519_signatures_with_the_standard_crypto_module_of_node.mjs"

MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R14 = {
  "r14": "recipes/r14-sealed-evidence/javascript/sealed_evidence.mjs",
  "merkle": "javascript/src/core/merkle_tree_hash_and_proofs_of_rfc_9162.mjs",
  "signed_roots": "javascript/src/core/signed_root_records.mjs",
  "registries": "javascript/src/core/single_use_challenge_registry.mjs"}

# ------------------------------------------------------------------------------------------------------------------------------------------ the oracles written here

LABEL_OF_A_LOG_ENTRY_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/sealed-evidence-entry"
LABEL_OF_A_TREE_HEAD_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/sealed-evidence-tree-head"
LABEL_OF_A_DISCLOSURE_BUNDLE_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/sealed-evidence-disclosure-bundle"


def oracle_largest_power_of_two_smaller_than(number_above_one: int) -> int:
  """RFC 9162 Section 2.1.1: the largest power of two smaller than n (n > 1)."""
  power = 1
  while power * 2 < number_above_one:
    power *= 2
  return power


def oracle_hash_of_a_leaf(leaf_data_octets: bytes) -> bytes:
  return hashlib.sha256(b"\x00" + bytes(leaf_data_octets)).digest()


def oracle_hash_of_two_children(left_hash: bytes, right_hash: bytes) -> bytes:
  return hashlib.sha256(b"\x01" + bytes(left_hash) + bytes(right_hash)).digest()


def oracle_merkle_tree_hash(leaf_data_list: Sequence[bytes]) -> bytes:
  """MTH(D[n]) of RFC 9162 Section 2.1.1 (the empty tree is the hash of the empty text)."""
  if len(leaf_data_list) == 0:
    return hashlib.sha256(b"").digest()
  if len(leaf_data_list) == 1:
    return oracle_hash_of_a_leaf(leaf_data_list[0])
  split = oracle_largest_power_of_two_smaller_than(len(leaf_data_list))
  return oracle_hash_of_two_children(oracle_merkle_tree_hash(leaf_data_list[:split]), oracle_merkle_tree_hash(leaf_data_list[split:]))


def oracle_inclusion_path(leaf_index: int, leaf_data_list: Sequence[bytes]) -> List[bytes]:
  """PATH(m, D[n]) of RFC 9162 Section 2.1.3.1."""
  if len(leaf_data_list) == 1:
    return []
  split = oracle_largest_power_of_two_smaller_than(len(leaf_data_list))
  if leaf_index < split:
    return oracle_inclusion_path(leaf_index, leaf_data_list[:split]) + [oracle_merkle_tree_hash(leaf_data_list[split:])]
  return oracle_inclusion_path(leaf_index - split, leaf_data_list[split:]) + [oracle_merkle_tree_hash(leaf_data_list[:split])]


def oracle_consistency_proof(first_tree_size: int, leaf_data_list: Sequence[bytes]) -> List[bytes]:
  """PROOF(m, D[n]) = SUBPROOF(m, D[n], true) of RFC 9162 Section 2.1.4.1 (1 <= m <= n)."""
  def subproof(first_size: int, data: Sequence[bytes], the_first_tree_is_a_complete_subtree: bool) -> List[bytes]:
    if first_size == len(data):
      return [] if the_first_tree_is_a_complete_subtree else [oracle_merkle_tree_hash(data)]
    split = oracle_largest_power_of_two_smaller_than(len(data))
    if first_size <= split:
      return subproof(first_size, data[:split], the_first_tree_is_a_complete_subtree) + [oracle_merkle_tree_hash(data[split:])]
    return subproof(first_size - split, data[split:], False) + [oracle_merkle_tree_hash(data[:split])]
  return subproof(first_tree_size, leaf_data_list, True)


def oracle_root_that_an_inclusion_path_implies(leaf_hash: bytes, leaf_index: int, tree_size: int, path: Sequence[bytes]) -> Optional[bytes]:
  """The root that the path leads to when it is read as PATH(m, D[n]) says (the last element is the sibling at the top), or None when the path has not the length or the index of such a proof.
  Recursive, written from the definition; it is the gate's own verifier of inclusion proofs."""
  if not (0 <= leaf_index < tree_size):
    return None
  if tree_size == 1:
    return bytes(leaf_hash) if len(path) == 0 else None
  if len(path) == 0:
    return None
  split = oracle_largest_power_of_two_smaller_than(tree_size)
  if leaf_index < split:
    inner = oracle_root_that_an_inclusion_path_implies(leaf_hash, leaf_index, split, path[:-1])
    return None if inner is None else oracle_hash_of_two_children(inner, path[-1])
  inner = oracle_root_that_an_inclusion_path_implies(leaf_hash, leaf_index - split, tree_size - split, path[:-1])
  return None if inner is None else oracle_hash_of_two_children(path[-1], inner)


def oracle_is_a_valid_consistency_proof(first_tree_size: int, second_tree_size: int, first_root: bytes, second_root: bytes, proof: Sequence[bytes], leaf_data_list_of_the_second_tree: Sequence[bytes]) -> bool:
  """The gate holds the leaves, so the verdict is exact: the proof is valid when both roots are the true roots of the two trees and the proof is THE proof of the definition (a consistency proof
  of RFC 9162 is unique for a pair of sizes: a verifier that accepted another list would accept a list that does not lead to both roots)."""
  if not (1 <= first_tree_size <= second_tree_size <= len(leaf_data_list_of_the_second_tree)):
    return False
  data = list(leaf_data_list_of_the_second_tree[:second_tree_size])
  if bytes(first_root) != oracle_merkle_tree_hash(data[:first_tree_size]) or bytes(second_root) != oracle_merkle_tree_hash(data):
    return False
  return [bytes(item) for item in proof] == ([] if first_tree_size == second_tree_size else oracle_consistency_proof(first_tree_size, data))


def oracle_roots_that_a_consistency_proof_implies(first_tree_size: int, second_tree_size: int, first_root: bytes, proof: Sequence[bytes]) -> Optional[Tuple[bytes, bytes]]:
  """The (first root, second root) that a list leads to when it is read as PROOF(m, D[n]) of RFC 9162 Section 2.1.4.1 says, starting from the known root of the first tree, or None when the list has not the
  length of such a proof for these sizes. Recursive, written from the definition, and WITHOUT any leaf: it holds the information that a verifier holds and no more, so it is the gate's own verifier of
  consistency proofs (a verifier cannot tell a tree of 3 leaves from a tree of 4 when the proof has the same shape: for m = 1 the last hash of the proof is the hash of a leaf in the one tree and of a
  node in the other, and nothing in the proof says which; the data-based `oracle_is_a_valid_consistency_proof` above cannot be the oracle of what a verifier does with a head that states a wrong size)."""
  if not (1 <= first_tree_size <= second_tree_size):
    return None
  remaining = [bytes(item) for item in proof]

  def reconstruct(first_size: int, size: int, the_first_tree_is_a_complete_subtree: bool) -> Optional[Tuple[bytes, bytes]]:
    # returns (hash of the first first_size leaves of the range, hash of the whole range); the list is read from its end, as SUBPROOF builds it (the sub-proof first, then one more hash)
    if first_size == size:
      if the_first_tree_is_a_complete_subtree:
        return bytes(first_root), bytes(first_root)
      if not remaining:
        return None
      one_hash = remaining.pop()
      return one_hash, one_hash
    if not remaining:
      return None
    split = oracle_largest_power_of_two_smaller_than(size)
    last_hash = remaining.pop()
    if first_size <= split:
      inner = reconstruct(first_size, split, the_first_tree_is_a_complete_subtree)
      return None if inner is None else (inner[0], oracle_hash_of_two_children(inner[1], last_hash))
    inner = reconstruct(first_size - split, size - split, False)
    return None if inner is None else (oracle_hash_of_two_children(last_hash, inner[0]), oracle_hash_of_two_children(last_hash, inner[1]))

  roots = reconstruct(first_tree_size, second_tree_size, True)
  return None if roots is None or remaining else roots


def encode_octets_as_base64url_text_without_padding_by_the_gate(octets: bytes) -> str:
  return base64.urlsafe_b64encode(bytes(octets)).decode("ascii").rstrip("=")


def oracle_json_string_text(text: str) -> str:
  """The JSON text of a string as RFC 8259 Section 7 says: quotation mark and reverse solidus escaped, the control characters U+0000 to U+001F escaped (\\b \\f \\n \\r \\t short, the others as
  lowercase \\u00xx), everything else, including DEL, U+2028 and every character above U+FFFF, written as it is."""
  short_forms = {0x08: "\\b", 0x0c: "\\f", 0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t", 0x22: "\\\"", 0x5c: "\\\\"}
  pieces = ['"']
  for character in text:
    code_point = ord(character)
    if code_point in short_forms:
      pieces.append(short_forms[code_point])
    elif code_point < 0x20:
      pieces.append("\\u%04x" % code_point)
    else:
      pieces.append(character)
  pieces.append('"')
  return "".join(pieces)


def oracle_disclosure_text(salt_text: str, claim_name: str, claim_value: str) -> str:
  """RFC 9901 Section 4.2.1: base64url (no padding) of the UTF-8 text of the JSON array [salt, name, value] written with ", " between the elements."""
  array_text = "[" + ", ".join(oracle_json_string_text(element) for element in (salt_text, claim_name, claim_value)) + "]"
  return encode_octets_as_base64url_text_without_padding_by_the_gate(array_text.encode("utf-8"))


def oracle_digest_octets_of_a_disclosure(disclosure_text: str) -> bytes:
  """RFC 9901 Section 4.2.3: SHA-256 of the US-ASCII octets of the disclosure text."""
  return hashlib.sha256(disclosure_text.encode("ascii")).digest()


def oracle_digest_text_of_a_disclosure(disclosure_text: str) -> str:
  return encode_octets_as_base64url_text_without_padding_by_the_gate(oracle_digest_octets_of_a_disclosure(disclosure_text))


def oracle_record_commitment(disclosure_texts: Sequence[str]) -> bytes:
  """The tree hash (RFC 9162) of the digests of the disclosures, sorted by digest (so that the order of the claims is not visible), each digest being the data of one leaf."""
  return oracle_merkle_tree_hash(sorted(oracle_digest_octets_of_a_disclosure(text) for text in disclosure_texts))


def oracle_digest_octets_of_a_disclosure_bundle(bundle: Dict[str, Any]) -> bytes:
  """SHA-256 over the label, 0x00, the claim count (4 octets, big-endian) and, for each item in the order given: the length of the disclosure text (4 octets), the text, the leaf index (4 octets),
  the number of path hashes (1 octet) and the hashes."""
  pieces = [LABEL_OF_A_DISCLOSURE_BUNDLE_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT, b"\x00", struct.pack(">I", bundle["claim_count"])]
  for item in bundle["items"]:
    disclosure_octets = item["disclosure"].encode("utf-8")
    pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]
    pieces += [bytes.fromhex(path_hash) for path_hash in item["inclusion_path"]]
  return hashlib.sha256(b"".join(pieces)).digest()


def oracle_log_entry_octets(committer_nickname_wire_text: str, record_commitment_octets: bytes, claim_count: int) -> bytes:
  """label || 0x00 || nickname (32 octets, big-endian) || record commitment (32 octets) || claim count (4 octets, big-endian)."""
  return LABEL_OF_A_LOG_ENTRY_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT + b"\x00" + int(committer_nickname_wire_text[2:], 16).to_bytes(32, "big") + bytes(record_commitment_octets) + struct.pack(">I", claim_count)


def oracle_signed_text_of_a_tree_head(log_identifier: str, tree_size: int, timestamp_unix_seconds: int, root_hash_octets: bytes) -> bytes:
  """label || 0x00 || length of the identifier (1 octet) || the identifier (ASCII) || tree size (8 octets, big-endian) || timestamp (8 octets, big-endian) || root hash (32 octets)."""
  identifier_octets = log_identifier.encode("ascii")
  return (LABEL_OF_A_TREE_HEAD_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT + b"\x00" + bytes([len(identifier_octets)]) + identifier_octets + struct.pack(">QQ", tree_size, timestamp_unix_seconds) +
          bytes(root_hash_octets))


def oracle_challenge_that_covers_a_submission(fresh_challenge_wire_text: str, record_commitment_octets: bytes, claim_count: int) -> str:
  return oracle_composition_challenge_wire_text("sealed-evidence", fresh_challenge_wire_text, b"submission\x00" + bytes(record_commitment_octets) + struct.pack(">I", claim_count))


def oracle_challenge_that_covers_a_disclosure(fresh_challenge_wire_text: str, entry_index: int, bundle: Dict[str, Any]) -> str:
  return oracle_composition_challenge_wire_text("sealed-evidence", fresh_challenge_wire_text, b"disclosure\x00" + struct.pack(">Q", entry_index) + oracle_digest_octets_of_a_disclosure_bundle(bundle))


def verify_an_ed25519_signature_with_the_cryptography_package(public_key_octets: bytes, message_octets: bytes, signature_octets: bytes) -> bool:
  """The first standard verifier: the `cryptography` package (OpenSSL)."""
  try:
    Ed25519PublicKey.from_public_bytes(bytes(public_key_octets)).verify(bytes(signature_octets), bytes(message_octets))
    return True
  except (InvalidSignature, ValueError):
    return False


def verify_ed25519_signatures_with_the_standard_crypto_module_of_node(cases: Sequence[Tuple[bytes, bytes, bytes]]) -> List[bool]:
  """The second standard verifier: `crypto.verify` of Node, run in a process of its own that uses nothing of this repository. cases: (public key, message, signature) of each case."""
  request = {"cases": [{"public_key_hex": bytes(public_key).hex(), "message_hex": bytes(message).hex(), "signature_hex": bytes(signature).hex()} for public_key, message, signature in cases]}
  finished = subprocess.run([toolchain.NODE_EXECUTABLE, str(NODE_PROGRAM_THAT_VERIFIES_ED25519_SIGNATURES)], input=json.dumps(request), capture_output=True, text=True, timeout=120, check=False)
  if finished.returncode != 0:
    raise AssertionError(f"the Node verifier of Ed25519 signatures failed with exit code {finished.returncode}: {finished.stderr[-400:]}")
  return list(json.loads(finished.stdout)["results"])


# ------------------------------------------------------------------------------------------------------------------------------------------ what both adapters return

class SealedEvidenceLibraryRefusal(Exception):
  """A library (the RFC 9162 core, the R14 recipe, or the R1 recipe under it) refused with a reason code, in either language."""

  def __init__(self, reason_code: str, error_name: str) -> None:
    super().__init__(f"{error_name}: {reason_code}")
    self.reason_code = reason_code
    self.error_name = error_name


class RecordHandleOfOneLanguage(NamedTuple):
  """The party's sealed record in one language: the library object (Python object or reference to a JavaScript object), its commitment and its claim count."""
  record: Any
  commitment_octets: bytes
  claim_count: int


class LogHandleOfOneLanguage(NamedTuple):
  """A log of one language: the library object, its identifier and its public key as lowercase hexadecimal."""
  log: Any
  log_identifier: str
  public_key_hexadecimal: str


class TreeHandleOfOneLanguage(NamedTuple):
  """An RFC 9162 tree of one language (the library object) with the number of leaves that were appended."""
  tree: Any
  number_of_leaves: int


class SubmissionVerdictOfOneLanguage(NamedTuple):
  is_accepted: bool
  reason_code: Optional[str]
  entry_index: Optional[int]


class DisclosureVerdictOfOneLanguage(NamedTuple):
  is_accepted: bool
  reason_code: Optional[str]
  disclosed_claims: Optional[Dict[str, str]]
  committer_nickname_wire_text: Optional[str]
  logged_no_later_than_unix_seconds: Optional[int]


# ------------------------------------------------------------------------------------------------------------------------------------------ the R14 recipe and the RFC 9162 core in Python

class SealedEvidenceInPython:
  language_name = "python"

  def __init__(self) -> None:
    self.recipe = load_recipe_module("r14-sealed-evidence", "sealed_evidence")
    self.merkle = merkle_core_of_python
    self._roots_by_world_name: Dict[str, Any] = {}

  def trusted_roots_of(self, world: Any) -> Any:
    if world.world_name not in self._roots_by_world_name:
      self._roots_by_world_name[world.world_name] = trust_signed_list_roots([world.signed_root_record], [world.publisher_public_key_hexadecimal])
    return self._roots_by_world_name[world.world_name]

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except (self.recipe.SealedEvidenceRefused, self.merkle.Rfc9162TreeRefused) as refusal:
      raise SealedEvidenceLibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal
    except PresentationCannotBeCreated as refusal:
      raise SealedEvidenceLibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal

  def make_a_challenge_registry(self) -> Any:
    return SingleUseChallengeRegistryHeldInProcessMemory()

  # ---- the RFC 9162 core

  def new_tree(self, leaf_data_list: Sequence[bytes]) -> TreeHandleOfOneLanguage:
    tree = self.merkle.AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash()
    for leaf_data in leaf_data_list:
      self._translating_refusals(tree.append_the_data_of_one_leaf_and_return_its_index, bytes(leaf_data))
    return TreeHandleOfOneLanguage(tree, len(leaf_data_list))

  def append_a_leaf(self, tree_handle: TreeHandleOfOneLanguage, leaf_data: bytes) -> int:
    return self._translating_refusals(tree_handle.tree.append_the_data_of_one_leaf_and_return_its_index, bytes(leaf_data))

  def tree_hash_of_the_first_leaves(self, tree_handle: TreeHandleOfOneLanguage, tree_size: int) -> bytes:
    return bytes(self._translating_refusals(tree_handle.tree.compute_the_tree_hash_of_the_first_leaves, tree_size))

  def leaf_hash_at(self, tree_handle: TreeHandleOfOneLanguage, leaf_index: int) -> bytes:
    return bytes(self._translating_refusals(tree_handle.tree.get_the_leaf_hash_at_an_index, leaf_index))

  def inclusion_proof_of_the_core(self, tree_handle: TreeHandleOfOneLanguage, leaf_index: int, tree_size: int) -> List[bytes]:
    return [bytes(item) for item in self._translating_refusals(tree_handle.tree.make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size, leaf_index, tree_size)]

  def consistency_proof_of_the_core(self, tree_handle: TreeHandleOfOneLanguage, first_tree_size: int, second_tree_size: int) -> List[bytes]:
    return [bytes(item) for item in self._translating_refusals(tree_handle.tree.make_a_consistency_proof_between_two_tree_sizes, first_tree_size, second_tree_size)]

  def verify_an_inclusion_proof_of_the_core(self, leaf_hash: bytes, leaf_index: int, tree_size: int, path: Sequence[bytes], root_hash: bytes) -> bool:
    return bool(self.merkle.verify_an_inclusion_proof_of_rfc_9162(leaf_hash, leaf_index, tree_size, list(path), root_hash))

  def verify_a_consistency_proof_of_the_core(self, first_tree_size: int, second_tree_size: int, first_root: bytes, second_root: bytes, path: Sequence[bytes]) -> bool:
    return bool(self.merkle.verify_a_consistency_proof_of_rfc_9162(first_tree_size, second_tree_size, first_root, second_root, list(path)))

  def hash_the_data_of_one_leaf(self, leaf_data: bytes) -> bytes:
    return bytes(self.merkle.hash_the_data_of_one_leaf_of_an_rfc_9162_tree(leaf_data))

  def hash_two_child_nodes(self, left_hash: bytes, right_hash: bytes) -> bytes:
    return bytes(self.merkle.hash_two_child_nodes_of_an_rfc_9162_tree(left_hash, right_hash))

  def hash_of_the_empty_tree(self) -> bytes:
    return bytes(self.merkle.compute_the_hash_of_the_empty_rfc_9162_tree())

  def largest_power_of_two_smaller_than(self, number_above_one: int) -> int:
    return int(self.merkle.find_the_largest_power_of_two_that_is_smaller_than(number_above_one))

  # ---- disclosures and records

  def make_the_disclosure_text_of_one_claim(self, claim_name: Any, claim_value: Any, salt_text: Optional[str] = None) -> str:
    return self._translating_refusals(self.recipe.make_the_disclosure_text_of_one_claim, claim_name, claim_value, salt_text)

  def compute_the_digest_text_of_a_disclosure(self, disclosure_text: Any) -> str:
    return self._translating_refusals(self.recipe.compute_the_digest_text_of_a_disclosure, disclosure_text)

  def parse_a_disclosure_text(self, disclosure_text: Any) -> Tuple[str, str, str]:
    return tuple(self._translating_refusals(self.recipe.parse_a_disclosure_text_or_refuse, disclosure_text))

  def seal_a_record_of_claims(self, claims: Any, salt_texts_by_claim_name: Optional[Dict[str, str]] = None) -> RecordHandleOfOneLanguage:
    record = self._translating_refusals(self.recipe.seal_a_record_of_claims, claims, salt_texts_by_claim_name)
    return RecordHandleOfOneLanguage(record, bytes(record.record_commitment_octets), int(record.claim_count))

  def make_a_disclosure_bundle(self, record_handle: RecordHandleOfOneLanguage, chosen_claim_names: Sequence[str]) -> Dict[str, Any]:
    return self._translating_refusals(record_handle.record.make_a_disclosure_bundle_for_chosen_claims, list(chosen_claim_names))

  def claim_names_of_a_record(self, record_handle: RecordHandleOfOneLanguage) -> List[str]:
    return list(record_handle.record.claim_names)

  def texts_that_a_record_shows_about_itself(self, record_handle: RecordHandleOfOneLanguage) -> List[str]:
    """What printing the record shows in this language (the text of `repr`): it must hold no salt and no value."""
    return [repr(record_handle.record), str(record_handle.record)]

  def validate_a_disclosure_bundle(self, bundle: Any) -> None:
    self._translating_refusals(self.recipe.validate_a_disclosure_bundle_or_refuse, bundle)

  def compute_the_digest_octets_of_a_disclosure_bundle(self, bundle: Any) -> bytes:
    return bytes(self._translating_refusals(self.recipe.compute_the_digest_octets_of_a_disclosure_bundle, bundle))

  def verify_the_disclosed_claims_against_a_record_commitment(self, bundle: Any, record_commitment_octets: bytes, claim_count: int) -> Dict[str, str]:
    return dict(self._translating_refusals(self.recipe.verify_the_disclosed_claims_against_a_record_commitment_or_refuse, bundle, record_commitment_octets, claim_count))

  # ---- the log

  def new_log(self, log_identifier: Any, signing_seed_octets: Any) -> LogHandleOfOneLanguage:
    log = self._translating_refusals(self.recipe.SealedEvidenceLog, log_identifier, signing_seed_octets)
    return LogHandleOfOneLanguage(log, log.log_identifier, log.log_public_key_hexadecimal)

  def texts_that_a_log_shows_about_itself(self, log_handle: LogHandleOfOneLanguage) -> List[str]:
    return [repr(log_handle.log), str(log_handle.log)]

  def append_an_entry(self, log_handle: LogHandleOfOneLanguage, committer_nickname_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> int:
    return self._translating_refusals(log_handle.log.append_the_entry_of_a_committer_and_return_its_index, committer_nickname_wire_text, record_commitment_octets, claim_count)

  def number_of_entries(self, log_handle: LogHandleOfOneLanguage) -> int:
    return int(log_handle.log.entry_count)

  def get_the_entry_octets(self, log_handle: LogHandleOfOneLanguage, entry_index: Any) -> bytes:
    return bytes(self._translating_refusals(log_handle.log.get_the_entry_octets, entry_index))

  def show_that_the_octets_of_an_entry_that_the_log_handed_out_cannot_change_what_the_log_holds(self, log_handle: LogHandleOfOneLanguage, entry_index: Any) -> bool:
    """The Python log hands out `bytes`, which nobody can change: the method says so by checking the type (a `bytearray` could be changed, and would be a defect) and that a second look gives the same octets.
    The JavaScript twin changes the octets that the log handed out, inside the Node process, and looks again."""
    octets_handed_out = log_handle.log.get_the_entry_octets(entry_index)
    return type(octets_handed_out) is bytes and log_handle.log.get_the_entry_octets(entry_index) == octets_handed_out

  def sign_a_tree_head(self, log_handle: LogHandleOfOneLanguage, timestamp_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
    return self._translating_refusals(log_handle.log.sign_a_tree_head_for_the_current_tree, timestamp_unix_seconds)

  def make_an_inclusion_proof(self, log_handle: LogHandleOfOneLanguage, entry_index: Any, tree_size: Any) -> List[str]:
    return list(self._translating_refusals(log_handle.log.make_an_inclusion_proof_as_hexadecimal_texts, entry_index, tree_size))

  def make_a_consistency_proof(self, log_handle: LogHandleOfOneLanguage, first_tree_size: Any, second_tree_size: Any) -> List[str]:
    return list(self._translating_refusals(log_handle.log.make_a_consistency_proof_as_hexadecimal_texts, first_tree_size, second_tree_size))

  # ---- the pure functions of the recipe (what both languages must define in the same way)

  def make_the_log_entry_octets(self, committer_nickname_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> bytes:
    return bytes(self._translating_refusals(self.recipe.make_the_log_entry_octets, committer_nickname_wire_text, record_commitment_octets, claim_count))

  def parse_the_log_entry_octets(self, entry_octets: Any) -> Tuple[str, bytes, int]:
    nickname, commitment, claim_count = self._translating_refusals(self.recipe.parse_the_log_entry_octets_or_refuse, entry_octets)
    return nickname, bytes(commitment), int(claim_count)

  def compute_the_signed_text_octets_of_a_tree_head(self, log_identifier: Any, tree_size: Any, timestamp_unix_seconds: Any, root_hash_octets: Any) -> bytes:
    return bytes(self._translating_refusals(self.recipe.compute_the_signed_text_octets_of_a_tree_head, log_identifier, tree_size, timestamp_unix_seconds, root_hash_octets))

  def make_the_challenge_that_covers_a_record_commitment(self, fresh_challenge_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_a_record_commitment, fresh_challenge_wire_text, record_commitment_octets, claim_count)

  def make_the_challenge_that_covers_a_disclosure(self, fresh_challenge_wire_text: Any, entry_index: Any, bundle: Any) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_a_disclosure, fresh_challenge_wire_text, entry_index, bundle)

  def verify_a_signed_tree_head(self, tree_head: Any, trusted_log_identifier: Any, trusted_log_public_key_hexadecimal: Any, now_unix_seconds: Optional[int]) -> Tuple[int, int, bytes]:
    tree_size, timestamp, root_hash = self._translating_refusals(self.recipe.verify_a_signed_tree_head_or_refuse, tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds)
    return int(tree_size), int(timestamp), bytes(root_hash)

  def verify_that_an_entry_is_in_a_signed_tree_head(self, entry_octets: Any, entry_index: Any, inclusion_path_hexadecimal_texts: Any, tree_size: Any, root_hash: Any) -> None:
    self._translating_refusals(self.recipe.verify_that_an_entry_is_in_a_signed_tree_head_or_refuse, entry_octets, entry_index, inclusion_path_hexadecimal_texts, tree_size, root_hash)

  def verify_that_a_later_tree_head_extends_an_earlier_one(self, earlier_tree_head: Any, later_tree_head: Any, consistency_path_hexadecimal_texts: Any, trusted_log_identifier: Any,
                                                          trusted_log_public_key_hexadecimal: Any, now_unix_seconds: Optional[int]) -> None:
    self._translating_refusals(self.recipe.verify_that_a_later_tree_head_extends_an_earlier_one_or_refuse, earlier_tree_head, later_tree_head, consistency_path_hexadecimal_texts, trusted_log_identifier,
                               trusted_log_public_key_hexadecimal, now_unix_seconds)

  # ---- the tie to R1: the presentations, the submission and the disclosure

  def create_the_presentation_that_goes_with_a_challenge(self, world: Any, secret_scalar: int, log_origin: str, challenge_wire_text: str, now_unix_seconds: int,
                                                        nickname_period: Optional[str] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    return self._translating_refusals(
      self.recipe.create_the_presentation_that_goes_with_a_challenge, secret_scalar=secret_scalar, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
      trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], log_origin=log_origin, challenge_wire_text=challenge_wire_text, now_unix_seconds=now_unix_seconds, **options)

  def verify_a_submission_and_append_it_to_the_log(self, log_handle: LogHandleOfOneLanguage, presentation: Any, record_commitment_octets: bytes, claim_count: int,
                                                  fresh_challenge_wire_text_of_the_log: str, log_origin: str, world_of_the_agents: Any, challenge_registry: Any, now_unix_seconds: int,
                                                  nickname_period: Optional[str] = None) -> SubmissionVerdictOfOneLanguage:
    options: Dict[str, Any] = {}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    verdict = self._translating_refusals(
      self.recipe.verify_a_submission_and_append_it_to_the_log, log=log_handle.log, presentation=presentation, record_commitment_octets=record_commitment_octets, claim_count=claim_count,
      fresh_challenge_wire_text_of_the_log=fresh_challenge_wire_text_of_the_log, log_origin=log_origin, trusted_signed_list_roots=self.trusted_roots_of(world_of_the_agents),
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, **options)
    return SubmissionVerdictOfOneLanguage(verdict.is_accepted, verdict.reason_code, verdict.entry_index)

  def verify_a_disclosure_of_sealed_evidence(self, *, disclosure_bundle: Any, disclosure_presentation: Any, entry_octets: Any, entry_index: Any, inclusion_path_hexadecimal_texts: Any,
                                             tree_head: Any, trusted_log_identifier: Any, trusted_log_public_key_hexadecimal: Any, fresh_challenge_wire_text_of_the_verifier: Any,
                                             log_origin: str, world_of_the_agents: Any, challenge_registry: Any, now_unix_seconds: int,
                                             must_have_been_logged_no_later_than_unix_seconds: Optional[int] = None, nickname_period: Optional[str] = None) -> DisclosureVerdictOfOneLanguage:
    options: Dict[str, Any] = {}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    verdict = self._translating_refusals(
      self.recipe.verify_a_disclosure_of_sealed_evidence, disclosure_bundle=disclosure_bundle, disclosure_presentation=disclosure_presentation, entry_octets=entry_octets, entry_index=entry_index,
      inclusion_path_hexadecimal_texts=inclusion_path_hexadecimal_texts, tree_head=tree_head, trusted_log_identifier=trusted_log_identifier,
      trusted_log_public_key_hexadecimal=trusted_log_public_key_hexadecimal, fresh_challenge_wire_text_of_the_verifier=fresh_challenge_wire_text_of_the_verifier, log_origin=log_origin,
      trusted_signed_list_roots=self.trusted_roots_of(world_of_the_agents), challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,
      must_have_been_logged_no_later_than_unix_seconds=must_have_been_logged_no_later_than_unix_seconds, **options)
    return DisclosureVerdictOfOneLanguage(verdict.is_accepted, verdict.reason_code, None if verdict.disclosed_claims is None else dict(verdict.disclosed_claims), verdict.committer_nickname_wire_text,
                                          verdict.logged_no_later_than_unix_seconds)


# ------------------------------------------------------------------------------------------------------------------------------------------ the R14 recipe and the RFC 9162 core in JavaScript

def convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(value: Any) -> Any:
  """The gate hands the same Python value to both languages. A Python int above 2**53 - 1 has no exact Number in JavaScript, and the session refuses it unless a wrapper says what JavaScript gets; here
  it is the Number that `JSON.parse` makes of the same digits, which is what a JavaScript program that reads a head from the network meets (the nearest double: `Number.isSafeInteger` is false for it).
  Wrappers (AsBigInt, AsMap, ...) are named tuples and stay as they are; everything else is returned unchanged."""
  if isinstance(value, bool) or value is None:
    return value
  if isinstance(value, int):
    return AsDoubleNumber(value) if abs(value) > LARGEST_INTEGER_THAT_A_JAVASCRIPT_NUMBER_HOLDS_EXACTLY else value
  if isinstance(value, dict):
    return {key: convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(item) for key, item in value.items()}
  if isinstance(value, list) or (isinstance(value, tuple) and not hasattr(value, "_fields")):
    return [convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(item) for item in value]
  return value


class SealedEvidenceInJavascript:
  language_name = "javascript"

  def __init__(self, session: NodeSessionDrivingTheJavascriptRecipes) -> None:
    """The session must have imported the aliases of MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R14."""
    self.session = session
    self._roots_by_world_name: Dict[str, Any] = {}

  def trusted_roots_of(self, world: Any) -> Any:
    if world.world_name not in self._roots_by_world_name:
      self._roots_by_world_name[world.world_name] = self.session.call("signed_roots", "trust_signed_list_roots", arguments=[[world.signed_root_record], [world.publisher_public_key_hexadecimal]])
    return self._roots_by_world_name[world.world_name]

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except JavascriptCallRefused as refusal:
      if refusal.reason_code is None:
        raise
      raise SealedEvidenceLibraryRefusal(refusal.reason_code, refusal.error_name) from refusal

  def _call(self, module_alias: str, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None, keep_as_reference: bool = False) -> Any:
    return self._translating_refusals(self.session.call, module_alias, function_name, options=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(options),
                                      arguments=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(arguments), keep_the_object_result_in_node_and_return_its_reference=keep_as_reference)

  def _method(self, reference: Any, method_name: str, options: Any = None, arguments: Optional[List[Any]] = None) -> Any:
    return self._translating_refusals(self.session.method, reference, method_name, options=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(options),
                                      arguments=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(arguments))

  def make_a_challenge_registry(self) -> Any:
    return self.session.new("registries", "SingleUseChallengeRegistryHeldInProcessMemory", arguments=[])

  # ---- the RFC 9162 core

  def new_tree(self, leaf_data_list: Sequence[bytes]) -> TreeHandleOfOneLanguage:
    tree = self._translating_refusals(self.session.new, "merkle", "AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash", arguments=[])
    for leaf_data in leaf_data_list:
      self._method(tree, "append_the_data_of_one_leaf_and_return_its_index", arguments=[bytes(leaf_data)])
    return TreeHandleOfOneLanguage(tree, len(leaf_data_list))

  def append_a_leaf(self, tree_handle: TreeHandleOfOneLanguage, leaf_data: bytes) -> int:
    return int(self._method(tree_handle.tree, "append_the_data_of_one_leaf_and_return_its_index", arguments=[bytes(leaf_data)]))

  def tree_hash_of_the_first_leaves(self, tree_handle: TreeHandleOfOneLanguage, tree_size: int) -> bytes:
    return bytes(self._method(tree_handle.tree, "compute_the_tree_hash_of_the_first_leaves", arguments=[tree_size]))

  def leaf_hash_at(self, tree_handle: TreeHandleOfOneLanguage, leaf_index: int) -> bytes:
    return bytes(self._method(tree_handle.tree, "get_the_leaf_hash_at_an_index", arguments=[leaf_index]))

  def inclusion_proof_of_the_core(self, tree_handle: TreeHandleOfOneLanguage, leaf_index: int, tree_size: int) -> List[bytes]:
    return [bytes(item) for item in self._method(tree_handle.tree, "make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size", arguments=[leaf_index, tree_size])]

  def consistency_proof_of_the_core(self, tree_handle: TreeHandleOfOneLanguage, first_tree_size: int, second_tree_size: int) -> List[bytes]:
    return [bytes(item) for item in self._method(tree_handle.tree, "make_a_consistency_proof_between_two_tree_sizes", arguments=[first_tree_size, second_tree_size])]

  def verify_an_inclusion_proof_of_the_core(self, leaf_hash: bytes, leaf_index: int, tree_size: int, path: Sequence[bytes], root_hash: bytes) -> bool:
    return bool(self._call("merkle", "verify_an_inclusion_proof_of_rfc_9162", arguments=[leaf_hash, leaf_index, tree_size, [bytes(item) for item in path], root_hash]))

  def verify_a_consistency_proof_of_the_core(self, first_tree_size: int, second_tree_size: int, first_root: bytes, second_root: bytes, path: Sequence[bytes]) -> bool:
    return bool(self._call("merkle", "verify_a_consistency_proof_of_rfc_9162", arguments=[first_tree_size, second_tree_size, first_root, second_root, [bytes(item) for item in path]]))

  def hash_the_data_of_one_leaf(self, leaf_data: bytes) -> bytes:
    return bytes(self._call("merkle", "hash_the_data_of_one_leaf_of_an_rfc_9162_tree", arguments=[leaf_data]))

  def hash_two_child_nodes(self, left_hash: bytes, right_hash: bytes) -> bytes:
    return bytes(self._call("merkle", "hash_two_child_nodes_of_an_rfc_9162_tree", arguments=[left_hash, right_hash]))

  def hash_of_the_empty_tree(self) -> bytes:
    return bytes(self._call("merkle", "compute_the_hash_of_the_empty_rfc_9162_tree", arguments=[]))

  def largest_power_of_two_smaller_than(self, number_above_one: int) -> int:
    return int(self._call("merkle", "find_the_largest_power_of_two_that_is_smaller_than", arguments=[number_above_one]))

  # ---- disclosures and records

  def make_the_disclosure_text_of_one_claim(self, claim_name: Any, claim_value: Any, salt_text: Optional[str] = None) -> str:
    return self._call("r14", "make_the_disclosure_text_of_one_claim", arguments=[claim_name, claim_value, salt_text])

  def compute_the_digest_text_of_a_disclosure(self, disclosure_text: Any) -> str:
    return self._call("r14", "compute_the_digest_text_of_a_disclosure", arguments=[disclosure_text])

  def parse_a_disclosure_text(self, disclosure_text: Any) -> Tuple[str, str, str]:
    return tuple(self._call("r14", "parse_a_disclosure_text_or_refuse", arguments=[disclosure_text]))

  def seal_a_record_of_claims(self, claims: Any, salt_texts_by_claim_name: Optional[Dict[str, str]] = None) -> RecordHandleOfOneLanguage:
    """`claims` is a dict (sent as a plain object: JavaScript reads claim names such as "__proto__" or "10" differently there) or an `AsMap` (sent as a Map: every name is kept as it is)."""
    record = self._call("r14", "seal_a_record_of_claims", arguments=[claims, salt_texts_by_claim_name], keep_as_reference=False)
    return RecordHandleOfOneLanguage(record, bytes(self.session.get(record, "record_commitment_octets")), int(self.session.get(record, "claim_count")))

  def make_a_disclosure_bundle(self, record_handle: RecordHandleOfOneLanguage, chosen_claim_names: Sequence[str]) -> Dict[str, Any]:
    return self._method(record_handle.record, "make_a_disclosure_bundle_for_chosen_claims", arguments=[list(chosen_claim_names)])

  def claim_names_of_a_record(self, record_handle: RecordHandleOfOneLanguage) -> List[str]:
    return list(self.session.get(record_handle.record, "claim_names"))

  def texts_that_a_record_shows_about_itself(self, record_handle: RecordHandleOfOneLanguage) -> List[str]:
    """What the record shows about itself in this language: the object that `JSON.stringify` writes (the record's `toJSON`). It must hold no salt and no value."""
    return [json.dumps(self._method(record_handle.record, "toJSON", arguments=[]), sort_keys=True)]

  def validate_a_disclosure_bundle(self, bundle: Any) -> None:
    self._call("r14", "validate_a_disclosure_bundle_or_refuse", arguments=[bundle])

  def compute_the_digest_octets_of_a_disclosure_bundle(self, bundle: Any) -> bytes:
    return bytes(self._call("r14", "compute_the_digest_octets_of_a_disclosure_bundle", arguments=[bundle]))

  def verify_the_disclosed_claims_against_a_record_commitment(self, bundle: Any, record_commitment_octets: bytes, claim_count: int) -> Dict[str, str]:
    return dict(self._call("r14", "verify_the_disclosed_claims_against_a_record_commitment_or_refuse", arguments=[bundle, record_commitment_octets, claim_count]))

  # ---- the log

  def new_log(self, log_identifier: Any, signing_seed_octets: Any) -> LogHandleOfOneLanguage:
    log = self._translating_refusals(self.session.new, "r14", "SealedEvidenceLog", arguments=[log_identifier, signing_seed_octets])
    return LogHandleOfOneLanguage(log, str(self.session.get(log, "log_identifier")), str(self.session.get(log, "log_public_key_hexadecimal")))

  def texts_that_a_log_shows_about_itself(self, log_handle: LogHandleOfOneLanguage) -> List[str]:
    """What the log shows about itself in this language: the object that `JSON.stringify` writes (the log's `toJSON`). It must hold no signing seed."""
    return [json.dumps(self._method(log_handle.log, "toJSON", arguments=[]), sort_keys=True)]

  def append_an_entry(self, log_handle: LogHandleOfOneLanguage, committer_nickname_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> int:
    return int(self._method(log_handle.log, "append_the_entry_of_a_committer_and_return_its_index", arguments=[committer_nickname_wire_text, record_commitment_octets, claim_count]))

  def number_of_entries(self, log_handle: LogHandleOfOneLanguage) -> int:
    return int(self.session.get(log_handle.log, "entry_count"))

  def get_the_entry_octets(self, log_handle: LogHandleOfOneLanguage, entry_index: Any) -> bytes:
    return bytes(self._method(log_handle.log, "get_the_entry_octets", arguments=[entry_index]))

  def show_that_the_octets_of_an_entry_that_the_log_handed_out_cannot_change_what_the_log_holds(self, log_handle: LogHandleOfOneLanguage, entry_index: Any) -> bool:
    """The log hands out a Buffer, which can be changed: the entry is requested as an object that STAYS in the Node process (a value that travels through the pipe is a copy and changing it would prove nothing),
    its first octet is changed there, and the log is asked again; the answer must be the octets that the log held at first."""
    octets_before = bytes(self._method(log_handle.log, "get_the_entry_octets", arguments=[entry_index]))
    octets_handed_out = self._translating_refusals(self.session.method, log_handle.log, "get_the_entry_octets", arguments=[entry_index], keep_the_object_result_in_node_and_return_its_reference=True)
    self.session.assign_a_property_of_an_object_kept_in_node(octets_handed_out, "0", (octets_before[0] + 1) % 256)
    return bytes(self._method(log_handle.log, "get_the_entry_octets", arguments=[entry_index])) == octets_before

  def sign_a_tree_head(self, log_handle: LogHandleOfOneLanguage, timestamp_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
    return self._method(log_handle.log, "sign_a_tree_head_for_the_current_tree", arguments=[timestamp_unix_seconds])

  def make_an_inclusion_proof(self, log_handle: LogHandleOfOneLanguage, entry_index: Any, tree_size: Any) -> List[str]:
    return list(self._method(log_handle.log, "make_an_inclusion_proof_as_hexadecimal_texts", arguments=[entry_index, tree_size]))

  def make_a_consistency_proof(self, log_handle: LogHandleOfOneLanguage, first_tree_size: Any, second_tree_size: Any) -> List[str]:
    return list(self._method(log_handle.log, "make_a_consistency_proof_as_hexadecimal_texts", arguments=[first_tree_size, second_tree_size]))

  # ---- the pure functions of the recipe

  def make_the_log_entry_octets(self, committer_nickname_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> bytes:
    return bytes(self._call("r14", "make_the_log_entry_octets", arguments=[committer_nickname_wire_text, record_commitment_octets, claim_count]))

  def parse_the_log_entry_octets(self, entry_octets: Any) -> Tuple[str, bytes, int]:
    parsed = self._call("r14", "parse_the_log_entry_octets_or_refuse", arguments=[entry_octets])
    return parsed["nickname_wire_text"], bytes(parsed["record_commitment_octets"]), int(parsed["claim_count"])

  def compute_the_signed_text_octets_of_a_tree_head(self, log_identifier: Any, tree_size: Any, timestamp_unix_seconds: Any, root_hash_octets: Any) -> bytes:
    return bytes(self._call("r14", "compute_the_signed_text_octets_of_a_tree_head", arguments=[log_identifier, tree_size, timestamp_unix_seconds, root_hash_octets]))

  def make_the_challenge_that_covers_a_record_commitment(self, fresh_challenge_wire_text: Any, record_commitment_octets: Any, claim_count: Any) -> str:
    return self._call("r14", "make_the_challenge_that_covers_a_record_commitment", arguments=[fresh_challenge_wire_text, record_commitment_octets, claim_count])

  def make_the_challenge_that_covers_a_disclosure(self, fresh_challenge_wire_text: Any, entry_index: Any, bundle: Any) -> str:
    return self._call("r14", "make_the_challenge_that_covers_a_disclosure", arguments=[fresh_challenge_wire_text, entry_index, bundle])

  def verify_a_signed_tree_head(self, tree_head: Any, trusted_log_identifier: Any, trusted_log_public_key_hexadecimal: Any, now_unix_seconds: Optional[int]) -> Tuple[int, int, bytes]:
    head = self._call("r14", "verify_a_signed_tree_head_or_refuse", arguments=[tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds])
    return int(head["tree_size"]), int(head["timestamp_unix_seconds"]), bytes(head["root_hash_octets"])

  def verify_that_an_entry_is_in_a_signed_tree_head(self, entry_octets: Any, entry_index: Any, inclusion_path_hexadecimal_texts: Any, tree_size: Any, root_hash: Any) -> None:
    self._call("r14", "verify_that_an_entry_is_in_a_signed_tree_head_or_refuse", arguments=[entry_octets, entry_index, inclusion_path_hexadecimal_texts, tree_size, root_hash])

  def verify_that_a_later_tree_head_extends_an_earlier_one(self, earlier_tree_head: Any, later_tree_head: Any, consistency_path_hexadecimal_texts: Any, trusted_log_identifier: Any,
                                                          trusted_log_public_key_hexadecimal: Any, now_unix_seconds: Optional[int]) -> None:
    self._call("r14", "verify_that_a_later_tree_head_extends_an_earlier_one_or_refuse", arguments=[
      earlier_tree_head, later_tree_head, consistency_path_hexadecimal_texts, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds])

  # ---- the tie to R1

  def create_the_presentation_that_goes_with_a_challenge(self, world: Any, secret_scalar: int, log_origin: str, challenge_wire_text: str, now_unix_seconds: int,
                                                        nickname_period: Optional[str] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {
      "secret_scalar": AsBigInt(secret_scalar), "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "log_origin": log_origin, "challenge_wire_text": challenge_wire_text, "now_unix_seconds": now_unix_seconds}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    return self._call("r14", "create_the_presentation_that_goes_with_a_challenge", options=options)

  def verify_a_submission_and_append_it_to_the_log(self, log_handle: LogHandleOfOneLanguage, presentation: Any, record_commitment_octets: bytes, claim_count: int,
                                                  fresh_challenge_wire_text_of_the_log: str, log_origin: str, world_of_the_agents: Any, challenge_registry: Any, now_unix_seconds: int,
                                                  nickname_period: Optional[str] = None) -> SubmissionVerdictOfOneLanguage:
    options: Dict[str, Any] = {
      "log": log_handle.log, "presentation": presentation, "record_commitment_octets": record_commitment_octets, "claim_count": claim_count,
      "fresh_challenge_wire_text_of_the_log": fresh_challenge_wire_text_of_the_log, "log_origin": log_origin, "trusted_signed_list_roots": self.trusted_roots_of(world_of_the_agents),
      "challenge_registry": challenge_registry, "now_unix_seconds": now_unix_seconds}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    verdict = self._call("r14", "verify_a_submission_and_append_it_to_the_log", options=options)
    return SubmissionVerdictOfOneLanguage(verdict["is_accepted"], verdict["reason_code"], verdict["entry_index"])

  def verify_a_disclosure_of_sealed_evidence(self, *, disclosure_bundle: Any, disclosure_presentation: Any, entry_octets: Any, entry_index: Any, inclusion_path_hexadecimal_texts: Any,
                                             tree_head: Any, trusted_log_identifier: Any, trusted_log_public_key_hexadecimal: Any, fresh_challenge_wire_text_of_the_verifier: Any,
                                             log_origin: str, world_of_the_agents: Any, challenge_registry: Any, now_unix_seconds: int,
                                             must_have_been_logged_no_later_than_unix_seconds: Optional[int] = None, nickname_period: Optional[str] = None) -> DisclosureVerdictOfOneLanguage:
    options: Dict[str, Any] = {
      "disclosure_bundle": disclosure_bundle, "disclosure_presentation": disclosure_presentation, "entry_octets": entry_octets, "entry_index": entry_index,
      "inclusion_path_hexadecimal_texts": inclusion_path_hexadecimal_texts, "tree_head": tree_head, "trusted_log_identifier": trusted_log_identifier,
      "trusted_log_public_key_hexadecimal": trusted_log_public_key_hexadecimal, "fresh_challenge_wire_text_of_the_verifier": fresh_challenge_wire_text_of_the_verifier, "log_origin": log_origin,
      "trusted_signed_list_roots": self.trusted_roots_of(world_of_the_agents), "challenge_registry": challenge_registry, "now_unix_seconds": now_unix_seconds,
      "must_have_been_logged_no_later_than_unix_seconds": must_have_been_logged_no_later_than_unix_seconds}
    if nickname_period is not None:
      options["nickname_period"] = nickname_period
    verdict = self._call("r14", "verify_a_disclosure_of_sealed_evidence", options=options)
    return DisclosureVerdictOfOneLanguage(verdict["is_accepted"], verdict["reason_code"], None if verdict["disclosed_claims"] is None else dict(verdict["disclosed_claims"]),
                                          verdict["committer_nickname_wire_text"], verdict["logged_no_later_than_unix_seconds"])
