"""R14 Sealed Evidence (draft Section 5.14): commit to a record without publishing it, have a public log witness the commitment, and later disclose chosen claims of the record.

THE FLOW
  1. COMMIT. The party writes a record of claims (name -> text value). Every claim gets its own fresh 32-octet salt and becomes a DISCLOSURE in the form of RFC 9901 Section 4.2.1:
     base64url(UTF-8 of the JSON array ["<salt>", "<claim name>", "<value>"]); its DIGEST is base64url(SHA-256(the ASCII text of the disclosure)) (Section 4.2.3). The record's
     commitment is the tree hash (RFC 9162) of the claims' digests, sorted so that the order of the claims is not visible. Nobody can test a guess at a claim against the commitment:
     every guess needs the claim's 32-octet salt.
  2. LOG. The party shows an R1 presentation (a real zero-knowledge proof of this repository: it belongs to one entry of the agents' list and shows the nickname at the log's scope)
     whose challenge covers the record commitment; the log checks it and appends the entry (nickname, commitment, claim count) to an append-only log in the form of RFC 9162: a
     Merkle tree with signed tree heads (Ed25519: a simplified format of this repository, NOT the wire format of RFC 9162 Section 4.10), inclusion proofs and consistency proofs.
  3. DISCLOSE. Later the party sends the disclosures of the claims it chooses (with their paths in the record's tree), the log entry with its inclusion proof and tree head, and a NEW
     R1 presentation (same nickname, because the nickname at the log's scope is a fixed function of the party's secret) whose challenge covers the disclosure. The verifier learns
     the chosen claims, that the record existed no later than the tree head's time, and that the party that logged it is the party that is disclosing it.

WHAT THIS COMPOSITION DOES NOT DO (draft Table 3; shown by tests in gate C7.6): it cannot prove a statement ABOUT a hidden value (a range, an order, "at least"): that needs a zero-knowledge
range-proof system (the draft names Longfellow ZK) and is not built; a claim is disclosed exactly or not at all. The number of claims of a record is visible (the tree size); there are no
decoy digests. The log's time is its own word (a signed timestamp), cross-checked by monitors that compare tree heads (consistency proofs): one log operator can lie about time to a
verifier that never compares tree heads. Claim values here are TEXT (a number is written as text by the caller).

A reason code names the FIRST check that failed (cheap checks first, the zero-knowledge proof last).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import struct
import threading
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.merkle_tree_hash_and_proofs_of_rfc_9162 import (
  AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash, Rfc9162TreeRefused, hash_the_data_of_one_leaf_of_an_rfc_9162_tree, verify_a_consistency_proof_of_rfc_9162,
  verify_an_inclusion_proof_of_rfc_9162)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import decode_lowercase_hexadecimal_text_of_exact_octet_count
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

SCOPED_NICKNAME_RECIPE = load_recipe_module("r1-scoped-nickname-presentation", "scoped_nickname_presentation")

COMPOSITION_NAME_FOR_CHALLENGES = "sealed-evidence"
LOG_ENTRY_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-entry"
TREE_HEAD_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-tree-head"
DISCLOSURE_BUNDLE_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-disclosure-bundle"
DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG = "sealed-evidence-log"
SALT_OCTET_COUNT_OF_A_CLAIM = 32
MAXIMUM_CLAIMS_IN_A_RECORD = 4096
MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE = 4096
MAXIMUM_CLOCK_SKEW_IN_SECONDS = 300
MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991
LOG_ENTRY_OCTET_COUNT = len(LOG_ENTRY_LABEL_TEXT) + 1 + 32 + 32 + 4
_LOG_IDENTIFIER_PATTERN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_BASE64_URL_TEXT_PATTERN = re.compile(r"[A-Za-z0-9_-]*\Z")
_NICKNAME_WIRE_TEXT_PATTERN = re.compile(r"0x[0-9a-f]{64}\Z")


class SealedEvidenceRefused(Exception):
  """An input of the composition is malformed or an operation was refused. `reason_code` is a short stable word; messages never contain a salt or a claim value."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class SealedEvidenceVerdict(NamedTuple):
  """is_accepted: True only when every check passed. reason_code: None when accepted, else the first failed check. disclosed_claims: the claims the party chose to show (only when
  accepted). committer_nickname_wire_text: the nickname that logged the record and has now proved it is the discloser. logged_no_later_than_unix_seconds: the timestamp of the tree head."""
  is_accepted: bool
  reason_code: Optional[str]
  disclosed_claims: Optional[Dict[str, str]]
  committer_nickname_wire_text: Optional[str]
  logged_no_later_than_unix_seconds: Optional[int]


def _refuse(reason_code: str, safe_message: str) -> SealedEvidenceRefused:
  return SealedEvidenceRefused(reason_code, safe_message)


# ------------------------------------------------------------------------------------------------------------------------------------------ disclosures (RFC 9901 Section 4.2)

def encode_octets_as_base64url_text_without_padding(octets: bytes) -> str:
  return base64.urlsafe_b64encode(bytes(octets)).decode("ascii").rstrip("=")


def decode_base64url_text_without_padding_or_refuse(text: Any) -> bytes:
  """Strict: only the characters of the base64url alphabet, no padding, and the canonical form (the text must be what encoding the decoded octets gives)."""
  if not isinstance(text, str) or _BASE64_URL_TEXT_PATTERN.match(text) is None or len(text) % 4 == 1:
    raise _refuse("disclosure_malformed", "the text is not base64url without padding")
  decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
  if encode_octets_as_base64url_text_without_padding(decoded) != text:
    raise _refuse("disclosure_malformed", "the base64url text is not in canonical form")
  return decoded


def _require_well_formed_text(text: Any, description: str) -> str:
  if not isinstance(text, str):
    raise _refuse("claim_malformed", f"{description} must be text")
  try:
    octets = text.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("claim_malformed", f"{description} is not well-formed Unicode") from problem
  if len(octets) > MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE:
    raise _refuse("claim_malformed", f"{description} is longer than {MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE} octets")
  return text


def make_the_disclosure_text_of_one_claim(claim_name: str, claim_value: str, salt_text: Optional[str] = None) -> str:
  """RFC 9901 Section 4.2.1: base64url(UTF-8 of the JSON array [salt, name, value]) written with ", " between the elements (the form of the RFC's own example). A fresh 32-octet salt is
  made when none is given (a given salt is for test vectors)."""
  name = _require_well_formed_text(claim_name, "the claim name")
  value = _require_well_formed_text(claim_value, "the claim value")
  salt = encode_octets_as_base64url_text_without_padding(secrets.token_bytes(SALT_OCTET_COUNT_OF_A_CLAIM)) if salt_text is None else _require_well_formed_text(salt_text, "the salt")
  array_text = "[" + ", ".join(json.dumps(element, ensure_ascii=False) for element in (salt, name, value)) + "]"
  return encode_octets_as_base64url_text_without_padding(array_text.encode("utf-8"))


def compute_the_digest_text_of_a_disclosure(disclosure_text: str) -> str:
  """RFC 9901 Section 4.2.3: base64url(SHA-256(the US-ASCII bytes of the base64url disclosure))."""
  return encode_octets_as_base64url_text_without_padding(compute_the_digest_octets_of_a_disclosure(disclosure_text))


def compute_the_digest_octets_of_a_disclosure(disclosure_text: str) -> bytes:
  if not isinstance(disclosure_text, str) or _BASE64_URL_TEXT_PATTERN.match(disclosure_text) is None:
    raise _refuse("disclosure_malformed", "a disclosure is base64url text")
  return hashlib.sha256(disclosure_text.encode("ascii")).digest()


def parse_a_disclosure_text_or_refuse(disclosure_text: Any) -> Tuple[str, str, str]:
  """Returns (salt, claim name, claim value). Refuses (disclosure_malformed) anything but a JSON array of exactly three texts."""
  decoded = decode_base64url_text_without_padding_or_refuse(disclosure_text)
  try:
    array = json.loads(decoded.decode("utf-8"))
  except (UnicodeDecodeError, ValueError) as problem:
    raise _refuse("disclosure_malformed", "the disclosure is not UTF-8 text of a JSON array") from problem
  if not (isinstance(array, list) and len(array) == 3 and all(isinstance(element, str) for element in array)):
    raise _refuse("disclosure_malformed", "the disclosure is not an array of a salt, a claim name and a claim value, all texts")
  try:
    for element in array:
      element.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("disclosure_malformed", "the disclosure holds a text that is not well-formed Unicode") from problem
  return array[0], array[1], array[2]


# ------------------------------------------------------------------------------------------------------------------------------------------ the record and its commitment

class SealedRecord:
  """The party's secret copy of a committed record: the disclosures (which hold the salts), kept in the order of the sorted digests, and the tree over the digests. Never print it or send
  it anywhere whole: `make_a_disclosure_bundle` makes what is shown for chosen claims. `repr` shows no salt and no value."""

  def __init__(self, disclosure_texts_in_the_order_of_their_sorted_digests: List[str], claim_names_in_the_same_order: List[str]) -> None:
    self._disclosure_texts = list(disclosure_texts_in_the_order_of_their_sorted_digests)
    self._claim_names = list(claim_names_in_the_same_order)
    self._tree = AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash()
    for disclosure_text in self._disclosure_texts:
      self._tree.append_the_data_of_one_leaf_and_return_its_index(compute_the_digest_octets_of_a_disclosure(disclosure_text))

  def __repr__(self) -> str:
    return f"SealedRecord(claim_count={len(self._disclosure_texts)}, commitment={self.record_commitment_octets.hex()})"

  @property
  def claim_count(self) -> int:
    return len(self._disclosure_texts)

  @property
  def record_commitment_octets(self) -> bytes:
    return self._tree.compute_the_tree_hash_of_the_first_leaves(len(self._disclosure_texts))

  @property
  def claim_names(self) -> List[str]:
    return list(self._claim_names)

  def make_a_disclosure_bundle_for_chosen_claims(self, chosen_claim_names: Sequence[str]) -> Dict[str, Any]:
    """The disclosures of the chosen claims, each with its position in the record's tree and the path to the record commitment. Refuses a name that is not in the record."""
    items = []
    for chosen_name in chosen_claim_names:
      if chosen_name not in self._claim_names:
        raise _refuse("claim_not_in_the_record", "the record has no claim of this name")
      position = self._claim_names.index(chosen_name)
      path = self._tree.make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(position, len(self._disclosure_texts))
      items.append({"disclosure": self._disclosure_texts[position], "leaf_index": position, "inclusion_path": [one_hash.hex() for one_hash in path]})
    return {"claim_count": len(self._disclosure_texts), "items": items}


def seal_a_record_of_claims(claims: Mapping[str, str], salt_texts_by_claim_name_for_test_vectors: Optional[Mapping[str, str]] = None) -> SealedRecord:
  """Makes the disclosure of every claim with its own fresh salt and the commitment over their sorted digests."""
  if not isinstance(claims, Mapping) or not (1 <= len(claims) <= MAXIMUM_CLAIMS_IN_A_RECORD):
    raise _refuse("record_malformed", f"a record has from 1 to {MAXIMUM_CLAIMS_IN_A_RECORD} claims")
  made = []
  for claim_name, claim_value in claims.items():
    salt_text = None if salt_texts_by_claim_name_for_test_vectors is None else salt_texts_by_claim_name_for_test_vectors.get(claim_name)
    disclosure_text = make_the_disclosure_text_of_one_claim(claim_name, claim_value, salt_text)
    made.append((compute_the_digest_octets_of_a_disclosure(disclosure_text), disclosure_text, claim_name))
  made.sort(key=lambda item: item[0])
  return SealedRecord([item[1] for item in made], [item[2] for item in made])


def validate_a_disclosure_bundle_or_refuse(bundle: Any) -> None:
  if not (isinstance(bundle, dict) and set(bundle.keys()) == {"claim_count", "items"}):
    raise _refuse("bundle_malformed", "a disclosure bundle has exactly the fields claim_count and items")
  claim_count = bundle["claim_count"]
  items = bundle["items"]
  if not (isinstance(claim_count, int) and not isinstance(claim_count, bool) and 1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):
    raise _refuse("bundle_malformed", "claim_count is a whole number from 1 to the maximum")
  if not (isinstance(items, list) and 1 <= len(items) <= claim_count):
    raise _refuse("bundle_malformed", "items is a list of from 1 to claim_count disclosures")
  for item in items:
    if not (isinstance(item, dict) and set(item.keys()) == {"disclosure", "leaf_index", "inclusion_path"}):
      raise _refuse("bundle_malformed", "an item has exactly the fields disclosure, leaf_index and inclusion_path")
    if not (isinstance(item["disclosure"], str) and len(item["disclosure"]) <= 4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE):
      raise _refuse("bundle_malformed", "a disclosure is a text of limited length")
    if not (isinstance(item["leaf_index"], int) and not isinstance(item["leaf_index"], bool) and 0 <= item["leaf_index"] < claim_count):
      raise _refuse("bundle_malformed", "leaf_index is a whole number below claim_count")
    path = item["inclusion_path"]
    if not (isinstance(path, list) and len(path) <= 32):
      raise _refuse("bundle_malformed", "inclusion_path is a list of at most 32 hashes")
    for path_hash in path:
      try:
        decode_lowercase_hexadecimal_text_of_exact_octet_count(path_hash, 32, "a path hash")
      except ValueError as problem:
        raise _refuse("bundle_malformed", "a path hash is 64 lowercase hexadecimal digits") from problem


def compute_the_digest_octets_of_a_disclosure_bundle(bundle: Any) -> bytes:
  """What the disclosure presentation's challenge covers: SHA-256 over the label, the claim count and, for each item in the order given, the disclosure text, the leaf index and the path."""
  validate_a_disclosure_bundle_or_refuse(bundle)
  pieces = [DISCLOSURE_BUNDLE_LABEL_TEXT.encode("ascii"), b"\x00", struct.pack(">I", bundle["claim_count"])]
  for item in bundle["items"]:
    disclosure_octets = item["disclosure"].encode("utf-8", "surrogatepass")  # the validation above made it a text; surrogatepass keeps an ill-formed text hashable (it is refused when parsed)
    pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]
    pieces += [bytes.fromhex(path_hash) for path_hash in item["inclusion_path"]]
  return hashlib.sha256(b"".join(pieces)).digest()


def verify_the_disclosed_claims_against_a_record_commitment_or_refuse(bundle: Any, record_commitment_octets: bytes, claim_count: int) -> Dict[str, str]:
  """For every item: the disclosure parses, its digest is a leaf of the tree whose root is the commitment (the path is checked with RFC 9162 Section 2.1.3.2), no name repeats. Returns
  the claims. Refuses with `bundle_malformed`, `disclosure_malformed`, `claim_not_in_the_record` (a claim that was not committed, a changed value or salt, a path of another tree, a wrong
  position) or `claim_name_repeated`."""
  validate_a_disclosure_bundle_or_refuse(bundle)
  if bundle["claim_count"] != claim_count:
    raise _refuse("claim_not_in_the_record", "the bundle describes a record of another size than the log entry")
  claims: Dict[str, str] = {}
  for item in bundle["items"]:
    _salt, claim_name, claim_value = parse_a_disclosure_text_or_refuse(item["disclosure"])
    leaf_hash = hash_the_data_of_one_leaf_of_an_rfc_9162_tree(compute_the_digest_octets_of_a_disclosure(item["disclosure"]))
    if not verify_an_inclusion_proof_of_rfc_9162(leaf_hash, item["leaf_index"], claim_count, [bytes.fromhex(path_hash) for path_hash in item["inclusion_path"]], record_commitment_octets):
      raise _refuse("claim_not_in_the_record", "the disclosure is not a leaf of the committed record")
    if claim_name in claims:
      raise _refuse("claim_name_repeated", "the same claim name is disclosed twice")
    claims[claim_name] = claim_value
  return claims


# ------------------------------------------------------------------------------------------------------------------------------------------ log entries and signed tree heads

def make_the_log_entry_octets(committer_nickname_wire_text: str, record_commitment_octets: bytes, claim_count: int) -> bytes:
  """label || 0x00 || nickname (32 octets, big-endian) || record commitment (32 octets) || claim count (4 octets, big-endian); LOG_ENTRY_OCTET_COUNT octets in all."""
  if not isinstance(committer_nickname_wire_text, str) or _NICKNAME_WIRE_TEXT_PATTERN.match(committer_nickname_wire_text) is None:
    raise _refuse("log_entry_malformed", "the nickname is a field element wire text")
  if not (isinstance(record_commitment_octets, (bytes, bytearray)) and len(record_commitment_octets) == 32):
    raise _refuse("log_entry_malformed", "a record commitment is 32 octets")
  if not (isinstance(claim_count, int) and not isinstance(claim_count, bool) and 1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):
    raise _refuse("log_entry_malformed", "the claim count is a whole number from 1 to the maximum")
  return LOG_ENTRY_LABEL_TEXT.encode("ascii") + b"\x00" + bytes.fromhex(committer_nickname_wire_text[2:]) + bytes(record_commitment_octets) + struct.pack(">I", claim_count)


def parse_the_log_entry_octets_or_refuse(entry_octets: Any) -> Tuple[str, bytes, int]:
  """Returns (nickname wire text, record commitment, claim count)."""
  label_octets = LOG_ENTRY_LABEL_TEXT.encode("ascii") + b"\x00"
  if not (isinstance(entry_octets, (bytes, bytearray)) and len(entry_octets) == LOG_ENTRY_OCTET_COUNT and bytes(entry_octets[:len(label_octets)]) == label_octets):
    raise _refuse("log_entry_malformed", "the entry is not a sealed-evidence log entry")
  position = len(label_octets)
  nickname = "0x" + bytes(entry_octets[position:position + 32]).hex()
  commitment = bytes(entry_octets[position + 32:position + 64])
  claim_count = struct.unpack(">I", bytes(entry_octets[position + 64:position + 68]))[0]
  if not (1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):
    raise _refuse("log_entry_malformed", "the claim count of the entry is out of range")
  return nickname, commitment, claim_count


def compute_the_signed_text_octets_of_a_tree_head(log_identifier: str, tree_size: int, timestamp_unix_seconds: int, root_hash_octets: bytes) -> bytes:
  """label || 0x00 || length of the identifier (1 octet) || the identifier (ASCII) || tree size (8 octets, big-endian) || timestamp in seconds (8 octets, big-endian) || root hash (32 octets)."""
  if not isinstance(log_identifier, str) or len(log_identifier) > 64 or _LOG_IDENTIFIER_PATTERN.match(log_identifier) is None:
    raise _refuse("tree_head_malformed", "the log identifier is lowercase words joined by hyphens, at most 64 characters")
  for number in (tree_size, timestamp_unix_seconds):
    if not (isinstance(number, int) and not isinstance(number, bool) and 0 <= number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):
      raise _refuse("tree_head_malformed", "the tree size and the timestamp are whole numbers up to 2^53 - 1 (the largest that JavaScript keeps exactly)")
  if not (isinstance(root_hash_octets, (bytes, bytearray)) and len(root_hash_octets) == 32):
    raise _refuse("tree_head_malformed", "a root hash is 32 octets")
  return (TREE_HEAD_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(log_identifier)) + log_identifier.encode("ascii") + struct.pack(">QQ", tree_size, timestamp_unix_seconds) +
          bytes(root_hash_octets))


TREE_HEAD_FIELD_NAMES = {"log_identifier", "tree_size", "timestamp_unix_seconds", "root_hash_hexadecimal", "signature_hexadecimal"}


def verify_a_signed_tree_head_or_refuse(tree_head: Any, trusted_log_identifier: str, trusted_log_public_key_hexadecimal: str, now_unix_seconds: Optional[int] = None) -> Tuple[int, int, bytes]:
  """Returns (tree size, timestamp, root hash). Refuses with `tree_head_malformed`, `tree_head_from_another_log`, `tree_head_signature_invalid` or `tree_head_from_the_future`."""
  if not (isinstance(tree_head, dict) and set(tree_head.keys()) == TREE_HEAD_FIELD_NAMES):
    raise _refuse("tree_head_malformed", "a tree head has exactly the fields of a signed tree head")
  try:
    root_hash = decode_lowercase_hexadecimal_text_of_exact_octet_count(tree_head["root_hash_hexadecimal"], 32, "the root hash")
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(tree_head["signature_hexadecimal"], 64, "the signature")
    public_key_octets = decode_lowercase_hexadecimal_text_of_exact_octet_count(trusted_log_public_key_hexadecimal, 32, "the trusted log key")
  except ValueError as problem:
    raise _refuse("tree_head_malformed", "a hash, a signature or a key is not lowercase hexadecimal of the right length") from problem
  signed_text = compute_the_signed_text_octets_of_a_tree_head(tree_head["log_identifier"], tree_head["tree_size"], tree_head["timestamp_unix_seconds"], root_hash)
  if tree_head["log_identifier"] != trusted_log_identifier:
    raise _refuse("tree_head_from_another_log", "the tree head names another log than the trusted one")
  try:
    Ed25519PublicKey.from_public_bytes(public_key_octets).verify(signature, signed_text)
  except (InvalidSignature, ValueError) as problem:
    raise _refuse("tree_head_signature_invalid", "the signature of the tree head does not verify under the trusted key") from problem
  current_time = int(time.time()) if now_unix_seconds is None else now_unix_seconds
  if tree_head["timestamp_unix_seconds"] > current_time + MAXIMUM_CLOCK_SKEW_IN_SECONDS:
    raise _refuse("tree_head_from_the_future", "the timestamp of the tree head is later than now plus the allowed clock skew")
  return tree_head["tree_size"], tree_head["timestamp_unix_seconds"], root_hash


class SealedEvidenceLog:
  """The log operator's side: an append-only RFC 9162 tree of entries, signed tree heads, proofs for any earlier size. Thread-safe (one lock). The signing seed is the operator's secret:
  it never appears in repr, in a tree head or in a message."""

  def __init__(self, log_identifier: str, signing_seed_octets: bytes) -> None:
    if not isinstance(log_identifier, str) or len(log_identifier) > 64 or _LOG_IDENTIFIER_PATTERN.match(log_identifier) is None:
      raise _refuse("log_malformed", "the log identifier is lowercase words joined by hyphens, at most 64 characters")
    if not (isinstance(signing_seed_octets, (bytes, bytearray)) and len(signing_seed_octets) == 32):
      raise _refuse("log_malformed", "the signing seed is 32 octets")
    self.log_identifier = log_identifier
    self._private_key = Ed25519PrivateKey.from_private_bytes(bytes(signing_seed_octets))
    self.log_public_key_hexadecimal = self._private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    self._tree = AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash()
    self._entries: List[bytes] = []
    self._lock = threading.Lock()

  def __repr__(self) -> str:
    return f"SealedEvidenceLog(log_identifier={self.log_identifier!r}, entry_count={len(self._entries)})"

  @property
  def entry_count(self) -> int:
    with self._lock:
      return len(self._entries)

  def append_the_entry_of_a_committer_and_return_its_index(self, committer_nickname_wire_text: str, record_commitment_octets: bytes, claim_count: int) -> int:
    entry_octets = make_the_log_entry_octets(committer_nickname_wire_text, record_commitment_octets, claim_count)
    with self._lock:
      self._entries.append(entry_octets)
      return self._tree.append_the_data_of_one_leaf_and_return_its_index(entry_octets)

  def get_the_entry_octets(self, entry_index: int) -> bytes:
    with self._lock:
      if not (isinstance(entry_index, int) and not isinstance(entry_index, bool) and 0 <= entry_index < len(self._entries)):
        raise _refuse("entry_not_in_the_log", "the log has no entry at this index")
      return self._entries[entry_index]

  def sign_a_tree_head_for_the_current_tree(self, timestamp_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
    with self._lock:
      tree_size = len(self._entries)
      root_hash = self._tree.compute_the_tree_hash_of_the_first_leaves(tree_size)
    timestamp = int(time.time()) if timestamp_unix_seconds is None else timestamp_unix_seconds
    signed_text = compute_the_signed_text_octets_of_a_tree_head(self.log_identifier, tree_size, timestamp, root_hash)
    return {"log_identifier": self.log_identifier, "tree_size": tree_size, "timestamp_unix_seconds": timestamp, "root_hash_hexadecimal": root_hash.hex(),
            "signature_hexadecimal": self._private_key.sign(signed_text).hex()}

  def make_an_inclusion_proof_as_hexadecimal_texts(self, entry_index: int, tree_size: int) -> List[str]:
    with self._lock:
      try:
        return [one_hash.hex() for one_hash in self._tree.make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(entry_index, tree_size)]
      except Rfc9162TreeRefused as problem:
        raise _refuse("entry_not_in_the_log", "the log cannot prove this entry for this tree size") from problem

  def make_a_consistency_proof_as_hexadecimal_texts(self, first_tree_size: int, second_tree_size: int) -> List[str]:
    with self._lock:
      try:
        return [one_hash.hex() for one_hash in self._tree.make_a_consistency_proof_between_two_tree_sizes(first_tree_size, second_tree_size)]
      except Rfc9162TreeRefused as problem:
        raise _refuse("tree_sizes_invalid", "the log cannot prove consistency between these sizes") from problem


def verify_that_an_entry_is_in_a_signed_tree_head_or_refuse(entry_octets: bytes, entry_index: int, inclusion_path_hexadecimal_texts: Sequence[str], tree_size: int, root_hash: bytes) -> None:
  """Refuses with `entry_not_in_the_log` unless the entry is leaf `entry_index` of the tree that the signed head describes (checked with RFC 9162 Section 2.1.3.2)."""
  try:
    path = [decode_lowercase_hexadecimal_text_of_exact_octet_count(path_hash, 32, "a path hash") for path_hash in inclusion_path_hexadecimal_texts]
  except (ValueError, TypeError) as problem:
    raise _refuse("entry_not_in_the_log", "an inclusion proof is a list of 64-digit lowercase hexadecimal hashes") from problem
  if not verify_an_inclusion_proof_of_rfc_9162(hash_the_data_of_one_leaf_of_an_rfc_9162_tree(entry_octets), entry_index, tree_size, path, root_hash):
    raise _refuse("entry_not_in_the_log", "the inclusion proof does not lead from this entry to the root of the tree head")


def verify_that_a_later_tree_head_extends_an_earlier_one_or_refuse(earlier_tree_head: Any, later_tree_head: Any, consistency_path_hexadecimal_texts: Sequence[str], trusted_log_identifier: str,
                                                                  trusted_log_public_key_hexadecimal: str, now_unix_seconds: Optional[int] = None) -> None:
  """What a monitor does: both heads verify under the trusted key and the later tree contains the earlier one (RFC 9162 Section 2.1.4.2). Refuses with the tree head reasons, or
  `log_is_not_append_only` when the proof fails (a log that forgot or changed an entry), or `tree_heads_out_of_order` when the later head is not later."""
  first_size, first_time, first_root = verify_a_signed_tree_head_or_refuse(earlier_tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds)
  second_size, second_time, second_root = verify_a_signed_tree_head_or_refuse(later_tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds)
  if second_size < first_size or second_time < first_time:
    raise _refuse("tree_heads_out_of_order", "the later tree head is smaller or older than the earlier one")
  try:
    path = [decode_lowercase_hexadecimal_text_of_exact_octet_count(path_hash, 32, "a path hash") for path_hash in consistency_path_hexadecimal_texts]
  except (ValueError, TypeError) as problem:
    raise _refuse("log_is_not_append_only", "a consistency proof is a list of 64-digit lowercase hexadecimal hashes") from problem
  if first_size == 0:  # the empty tree is a prefix of every tree (RFC 9162 defines no proof for it): the proof must be empty
    if len(path) != 0:
      raise _refuse("log_is_not_append_only", "a proof from the empty tree is empty")
    return
  if not verify_a_consistency_proof_of_rfc_9162(first_size, second_size, first_root, second_root, path):
    raise _refuse("log_is_not_append_only", "the consistency proof does not show that the later tree extends the earlier one")


# ------------------------------------------------------------------------------------------------------------------------------------------ the R1 tie

def make_the_challenge_that_covers_a_record_commitment(fresh_challenge_wire_text_of_the_log: str, record_commitment_octets: bytes, claim_count: int) -> str:
  """The challenge of the R1 presentation that goes with a submission to the log."""
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_log, b"submission\x00" + bytes(record_commitment_octets) + struct.pack(">I", claim_count))


def make_the_challenge_that_covers_a_disclosure(fresh_challenge_wire_text_of_the_verifier: str, entry_index: int, disclosure_bundle: Any) -> str:
  """The challenge of the R1 presentation that goes with a disclosure: it covers the bundle (every disclosure and path) and the log position of the entry."""
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_verifier, b"disclosure\x00" + struct.pack(">Q", entry_index) + compute_the_digest_octets_of_a_disclosure_bundle(disclosure_bundle))


def create_the_presentation_that_goes_with_a_challenge(*, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
                                                      log_origin: str, challenge_wire_text: str, nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG,
                                                      now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side: a real R1 presentation (nickname at the log's scope) that answers the given challenge."""
  return SCOPED_NICKNAME_RECIPE.create_scoped_nickname_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
    relying_party_origin=log_origin, nickname_period=nickname_period, challenge=challenge_wire_text, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def _verify_the_presentation_and_return_the_nickname_or_the_reason(presentation: Any, log_origin: str, nickname_period: str, challenge_wire_text: str, trusted_signed_list_roots: Any,
                                                                  challenge_registry: Any, now_unix_seconds: Optional[int], groth16_verification_engine: Any) -> Tuple[Optional[str], Optional[str]]:
  result = SCOPED_NICKNAME_RECIPE.verify_scoped_nickname_presentation(
    presentation=presentation, relying_party_origin=log_origin, nickname_period=nickname_period, expected_challenge=challenge_wire_text, trusted_signed_list_roots=trusted_signed_list_roots,
    challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  return (result.nickname, None) if result.is_valid else (None, result.reason_for_rejection)


class SubmissionVerdict(NamedTuple):
  """is_accepted: the record commitment is now in the log. reason_code: None, else the reason of the R1 verifier. entry_index: the position in the log (only when accepted)."""
  is_accepted: bool
  reason_code: Optional[str]
  entry_index: Optional[int]


def verify_a_submission_and_append_it_to_the_log(*, log: SealedEvidenceLog, presentation: Any, record_commitment_octets: bytes, claim_count: int, fresh_challenge_wire_text_of_the_log: str,
                                                 log_origin: str, trusted_signed_list_roots: Any, challenge_registry: Any = None,
                                                 nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG, now_unix_seconds: Optional[int] = None,
                                                 groth16_verification_engine: Any = None) -> SubmissionVerdict:
  """Log operator side: the R1 presentation must answer the challenge that covers THIS commitment and count; only then is the entry (nickname, commitment, count) appended."""
  expected_challenge = make_the_challenge_that_covers_a_record_commitment(fresh_challenge_wire_text_of_the_log, record_commitment_octets, claim_count)
  nickname, reason = _verify_the_presentation_and_return_the_nickname_or_the_reason(presentation, log_origin, nickname_period, expected_challenge, trusted_signed_list_roots, challenge_registry,
                                                                                  now_unix_seconds, groth16_verification_engine)
  if nickname is None:
    return SubmissionVerdict(False, reason, None)
  return SubmissionVerdict(True, None, log.append_the_entry_of_a_committer_and_return_its_index(nickname, record_commitment_octets, claim_count))


def verify_a_disclosure_of_sealed_evidence(*, disclosure_bundle: Any, disclosure_presentation: Any, entry_octets: bytes, entry_index: int, inclusion_path_hexadecimal_texts: Sequence[str],
                                           tree_head: Any, trusted_log_identifier: str, trusted_log_public_key_hexadecimal: str, fresh_challenge_wire_text_of_the_verifier: str,
                                           log_origin: str, trusted_signed_list_roots: Any, challenge_registry: Any = None,
                                           nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG, must_have_been_logged_no_later_than_unix_seconds: Optional[int] = None,
                                           now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> SealedEvidenceVerdict:
  """The verifier's side. Order of the checks (the first failure decides): the tree head (signature, log, time), the entry inside it, the time limit, the disclosed claims inside the
  record, and last the zero-knowledge presentation: it must answer the challenge that covers the bundle and the entry's position, and its nickname must be the entry's."""
  def refused(reason_code: str) -> SealedEvidenceVerdict:
    return SealedEvidenceVerdict(False, reason_code, None, None, None)
  try:
    tree_size, tree_timestamp, root_hash = verify_a_signed_tree_head_or_refuse(tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds)
    entry_nickname, record_commitment, claim_count = parse_the_log_entry_octets_or_refuse(entry_octets)
    verify_that_an_entry_is_in_a_signed_tree_head_or_refuse(entry_octets, entry_index, inclusion_path_hexadecimal_texts, tree_size, root_hash)
    if must_have_been_logged_no_later_than_unix_seconds is not None and tree_timestamp > must_have_been_logged_no_later_than_unix_seconds:
      return refused("logged_too_late")
    disclosed_claims = verify_the_disclosed_claims_against_a_record_commitment_or_refuse(disclosure_bundle, record_commitment, claim_count)
    expected_challenge = make_the_challenge_that_covers_a_disclosure(fresh_challenge_wire_text_of_the_verifier, entry_index, disclosure_bundle)
  except SealedEvidenceRefused as problem:
    return refused(problem.reason_code)
  nickname, reason = _verify_the_presentation_and_return_the_nickname_or_the_reason(disclosure_presentation, log_origin, nickname_period, expected_challenge, trusted_signed_list_roots,
                                                                                  challenge_registry, now_unix_seconds, groth16_verification_engine)
  if nickname is None:
    return refused(reason or "presentation_rejected")
  if nickname != entry_nickname:
    return refused("discloser_is_not_the_committer")
  return SealedEvidenceVerdict(True, None, disclosed_claims, nickname, tree_timestamp)
