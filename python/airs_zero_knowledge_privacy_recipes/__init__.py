"""airs-zero-knowledge-privacy-recipes: reference implementations of the recipes of draft-drake-agent-identity-privacy.

The public functions of each recipe are loaded on first use from that recipe's directory under recipes/ (see recipe_modules_locator.py),
so importing this package is cheap and a recipe that is not used is never loaded.
"""
from __future__ import annotations

import importlib
from typing import Any, Dict, Tuple

from .recipe_modules_locator import load_recipe_module

__version__ = "0.1.0"

# public function name -> (recipe directory name, module file stem inside recipes/<directory>/python/)
_PUBLIC_FUNCTIONS_BY_NAME: Dict[str, Tuple[str, str]] = {
  "derive_rotating_presence_tag_octets": ("r6-rotating-presence-tags", "rotating_presence_tags"),
  "derive_rotating_presence_tag_hexadecimal": ("r6-rotating-presence-tags", "rotating_presence_tags"),
  "recognize_rotating_presence_tag_and_return_matching_period": ("r6-rotating-presence-tags", "rotating_presence_tags"),
  "compute_bound_fact_binding_octets": ("r7-person-fact-bound-to-agent-nickname", "bound_fact_binding"),
  "compute_bound_fact_binding_hexadecimal": ("r7-person-fact-bound-to-agent-nickname", "bound_fact_binding"),
  "is_bound_fact_binding_correct_for_challenge_and_nickname": ("r7-person-fact-bound-to-agent-nickname", "bound_fact_binding"),
  "create_scoped_nickname_presentation": ("r1-scoped-nickname-presentation", "scoped_nickname_presentation"),
  "verify_scoped_nickname_presentation": ("r1-scoped-nickname-presentation", "scoped_nickname_presentation"),
  "create_list_membership_property_presentation": ("r2-list-membership-property-proof", "list_membership_property_proof"),
  "verify_list_membership_property_presentation": ("r2-list-membership-property-proof", "list_membership_property_proof"),
  "create_one_participation_presentation": ("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit"),
  "verify_one_participation_presentation": ("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit"),
  "ParticipationRegistryHeldInProcessMemory": ("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit"),
  "create_speed_limit_presentation": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  "verify_speed_limit_presentation": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  "SeenTicketRegistryHeldInProcessMemory": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  "SeenTicketRegistryStoredInSqliteDatabase": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  "SpeedLimitTicketBookHeldInProcessMemory": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  "SpeedLimitTicketBookStoredInSqliteDatabase": ("r4-speed-limit-numbered-tickets", "speed_limit_numbered_tickets"),
  # R8 is registered together with its JavaScript mirror (gate C2.5 requires the two libraries to export the same create_/verify_ functions).
  "create_invisible_reputation_presentation": ("r8-invisible-reputation-presentation", "invisible_reputation_presentation"),
  "verify_invisible_reputation_presentation": ("r8-invisible-reputation-presentation", "invisible_reputation_presentation"),
  # R5 (EXPERIMENTAL) is registered together with its JavaScript mirror, for the same reason as R8 above.
  "create_sealed_identifier_presentation": ("r5-sealed-identifier-for-disclosure-agent", "sealed_identifier_for_disclosure_agent"),
  "verify_sealed_identifier_presentation": ("r5-sealed-identifier-for-disclosure-agent", "sealed_identifier_for_disclosure_agent"),
  # R1 with a hardware key (Level B, EXPERIMENTAL) is registered together with its JavaScript mirror, for the same reason as R8 and R5 above.
  "create_scoped_nickname_with_hardware_key_presentation": ("r1-level-b-hardware-key-for-the-scoped-nickname", "scoped_nickname_with_hardware_key_presentation"),
  "verify_scoped_nickname_with_hardware_key_presentation": ("r1-level-b-hardware-key-for-the-scoped-nickname", "scoped_nickname_with_hardware_key_presentation"),
}

# What every relying party and every agent needs around the recipes: roots that are trusted only after their signature was checked, challenges, the replay registry, the list file.
# public name -> module path below this package
_PUBLIC_NAMES_FROM_SHARED_MODULES: Dict[str, str] = {
  "PresentationCannotBeCreated": "presentations.list_membership_presentations",
  "trust_signed_list_root": "core.signed_root_records",
  "trust_signed_list_roots": "core.signed_root_records",
  "select_newest_signed_root_record_of_a_list": "core.signed_root_records",
  "SingleUseChallengeRegistryHeldInProcessMemory": "core.single_use_challenge_registry",
  "parse_published_list_text": "core.published_list_files",
  "generate_fresh_challenge_wire_text": "core.protocol_conventions_and_encodings",
  "PerListSecretVault": "agent.per_list_secret_vault",
  "SoftwareKeyFileSealingBackend": "agent.secret_sealing_backends",
  "SealedSecretCannotBeOpened": "agent.secret_sealing_backends",
  # recipe R8 (marks): what the agent, the issuers and the relying parties need around the two R8 functions
  "trust_signed_marks_root": "core.signed_marks_root_records",
  "trust_signed_marks_roots": "core.signed_marks_root_records",
  "select_newest_signed_marks_root_record_of_a_marks_list": "core.signed_marks_root_records",
  "parse_published_marks_list_text": "core.reputation_marks_and_published_marks_lists",
  "find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret": "core.reputation_marks_and_published_marks_lists",
  "sign_reputation_mark_of_one_visit_as_a_json_object": "core.mark_signatures_and_issuer_key_directories",
  "sign_withdrawal_of_one_mark_as_a_json_object": "core.mark_signatures_and_issuer_key_directories",
  "generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk": "core.mark_signatures_and_issuer_key_directories",
  "StaticIssuerKeyDirectory": "core.mark_signatures_and_issuer_key_directories",
  # Level B (hardware key): what an application needs to hand the library the public key of its device and to catch a refusal
  "HardwareKeyRefused": "core.hardware_key_arithmetic_for_level_b",
  "read_a_hardware_public_key_from_a_json_web_key_or_refuse": "core.hardware_key_arithmetic_for_level_b",
  "encode_a_hardware_public_key_as_a_json_web_key": "core.hardware_key_arithmetic_for_level_b",
  "make_a_p256_hardware_public_key_or_refuse": "core.hardware_key_arithmetic_for_level_b",
  "make_an_rsa_2048_hardware_public_key_or_refuse": "core.hardware_key_arithmetic_for_level_b",
  # Level B with the signer of the agent's 1id identity (DECISIONS F58): the one call that an agent needs, and the names around it (the JavaScript package has the same names except
  # `make_a_message_signer_that_uses_the_one_id_python_sdk`: the route through the `oneid` Python package exists in the Python package only)
  "make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine": "agent.level_b_signers_that_use_the_one_id_identity_signer",
  "make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer": "agent.level_b_signers_that_use_the_one_id_identity_signer",
  "read_the_level_b_public_key_of_the_one_id_identity_or_refuse": "agent.level_b_signers_that_use_the_one_id_identity_signer",
  "OneIdIdentitySignerRefused": "agent.one_id_identity_message_signers",
  "MessageSignatureOfTheOneIdIdentityKey": "agent.one_id_identity_message_signers",
  "read_the_public_identity_facts_from_the_one_id_credentials_file": "agent.one_id_identity_message_signers",
  "make_a_message_signer_that_uses_the_one_id_python_sdk": "agent.one_id_identity_message_signers",
  "make_a_message_signer_that_starts_the_one_id_helper_binary": "agent.one_id_identity_message_signers",
  # The agent's secret sealed to the key that signs its 1id identity (DECISIONS F63; the JavaScript package has the same three names)
  "OneIdIdentitySignatureSealingBackend": "agent.one_id_identity_signature_sealing_backend",
  "OneIdIdentitySealingRefused": "agent.one_id_identity_signature_sealing_backend",
  "make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine": "agent.one_id_identity_signature_sealing_backend",
}


def __getattr__(name: str) -> Any:
  if name in _PUBLIC_FUNCTIONS_BY_NAME:
    recipe_directory_name, module_file_stem = _PUBLIC_FUNCTIONS_BY_NAME[name]
    value = getattr(load_recipe_module(recipe_directory_name, module_file_stem), name)
    globals()[name] = value
    return value
  if name in _PUBLIC_NAMES_FROM_SHARED_MODULES:
    value = getattr(importlib.import_module("." + _PUBLIC_NAMES_FROM_SHARED_MODULES[name], __name__), name)
    globals()[name] = value
    return value
  raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
  return sorted(list(globals().keys()) + list(_PUBLIC_FUNCTIONS_BY_NAME.keys()) + list(_PUBLIC_NAMES_FROM_SHARED_MODULES.keys()))
