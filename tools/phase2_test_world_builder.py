"""Builds a deterministic TEST WORLD for the Phase 2 gates: a published list of N members whose secrets are derived from a fixed seed text, a publisher signing key derived from the
same seed text, and a signed root record. Everything here is for tests only (the secrets and the key are not secret: anyone can recompute them).

The world is cached as JSON under build/test_worlds/ so that the Python gates and the JavaScript test drivers read the very same list, key and root (the JavaScript side never has
to re-implement this builder, so a bug here cannot hide a disagreement between the two languages: both libraries verify what this builder made with the Python library).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))

from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal  # noqa: E402

TEST_WORLD_CACHE_DIRECTORY = PROJECT_ROOT / "build" / "test_worlds"


class TestWorld(NamedTuple):
  """One list, its members' secrets, its publisher key and a signed root. `secrets_by_position[i]` is the secret whose entry is at position i."""
  world_name: str
  list_name: str
  list_version: int
  tree_depth: int
  issued_at: int
  secrets_by_position: Tuple[int, ...]
  published_list_text: str
  signed_root_record: Dict[str, Any]
  publisher_signing_seed_hexadecimal: str
  publisher_public_key_hexadecimal: str


def derive_test_secret_from_seed_text_and_index(seed_text: str, index: int) -> int:
  digest = hashlib.sha256(f"airs-zkpr-test-world/secret/{seed_text}/{index}".encode("utf-8")).digest()
  return (int.from_bytes(digest, "big") % (BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)) + 1


def derive_test_publisher_signing_seed_hexadecimal(seed_text: str) -> str:
  return hashlib.sha256(f"airs-zkpr-test-world/publisher-seed/{seed_text}".encode("utf-8")).hexdigest()


def build_test_world(world_name: str, number_of_members: int, list_name: str, list_version: int, issued_at: int, tree_depth: int = 20, seed_text: Optional[str] = None) -> TestWorld:
  """Always builds from scratch (see load_or_build_test_world for the cached form)."""
  seed = seed_text if seed_text is not None else world_name
  secrets_by_position = tuple(derive_test_secret_from_seed_text_and_index(seed, index) for index in range(number_of_members))
  entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret)) for secret in secrets_by_position]
  published_list = PublishedList(list_name, list_version, entries)
  tree = published_list.build_merkle_tree(tree_depth)
  signing_seed = derive_test_publisher_signing_seed_hexadecimal(seed)
  record = create_signed_root_record(signing_seed, list_name, list_version, published_list.number_of_live_entries, issued_at, tree_depth, tree.root)
  return TestWorld(world_name, list_name, list_version, tree_depth, issued_at, secrets_by_position, render_published_list_text(published_list), record, signing_seed,
                   derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed))


def test_world_to_json_object(world: TestWorld) -> Dict[str, Any]:
  return {"world_name": world.world_name, "list_name": world.list_name, "list_version": world.list_version, "tree_depth": world.tree_depth, "issued_at": world.issued_at,
          "secrets_by_position_as_decimal_text": [str(secret) for secret in world.secrets_by_position], "published_list_text": world.published_list_text,
          "signed_root_record": world.signed_root_record, "publisher_signing_seed_hexadecimal": world.publisher_signing_seed_hexadecimal,
          "publisher_public_key_hexadecimal": world.publisher_public_key_hexadecimal,
          "WARNING": "TEST DATA ONLY: every secret and the signing key of this world can be recomputed by anyone from the seed text; never use them for anything real."}


def test_world_from_json_object(document: Dict[str, Any]) -> TestWorld:
  return TestWorld(document["world_name"], document["list_name"], int(document["list_version"]), int(document["tree_depth"]), int(document["issued_at"]),
                   tuple(int(text) for text in document["secrets_by_position_as_decimal_text"]), document["published_list_text"], document["signed_root_record"],
                   document["publisher_signing_seed_hexadecimal"], document["publisher_public_key_hexadecimal"])


def load_or_build_test_world(world_name: str, number_of_members: int, list_name: str, list_version: int, issued_at: int, tree_depth: int = 20) -> TestWorld:
  """The cache file name contains every parameter, so a world is reused only when it is exactly the requested one."""
  TEST_WORLD_CACHE_DIRECTORY.mkdir(parents=True, exist_ok=True)
  cache_path = TEST_WORLD_CACHE_DIRECTORY / f"{world_name}__members_{number_of_members}__version_{list_version}__issued_{issued_at}__depth_{tree_depth}.json"
  if cache_path.is_file():
    world = test_world_from_json_object(json.loads(cache_path.read_text(encoding="utf-8")))
    if (world.world_name, world.list_name, world.list_version, world.issued_at, world.tree_depth, len(world.secrets_by_position)) == (
        world_name, list_name, list_version, issued_at, tree_depth, number_of_members):
      return world
  world = build_test_world(world_name, number_of_members, list_name, list_version, issued_at, tree_depth)
  temporary_path = cache_path.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(test_world_to_json_object(world), indent=1), encoding="utf-8")
  temporary_path.replace(cache_path)
  return world
