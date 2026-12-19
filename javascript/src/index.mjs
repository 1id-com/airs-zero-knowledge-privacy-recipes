// airs-zero-knowledge-privacy-recipes: reference implementations of the recipes of draft-drake-agent-identity-privacy.
// The function names are the same as in the Python package. Each recipe's code lives in its own directory under recipes/ (contract RC-02).
export {
  derive_rotating_presence_tag_octets, derive_rotating_presence_tag_hexadecimal, recognize_rotating_presence_tag_and_return_matching_period,
} from "../../recipes/r6-rotating-presence-tags/javascript/rotating_presence_tags.mjs";
export {
  compute_bound_fact_binding_octets, compute_bound_fact_binding_hexadecimal, is_bound_fact_binding_correct_for_challenge_and_nickname,
} from "../../recipes/r7-person-fact-bound-to-agent-nickname/javascript/bound_fact_binding.mjs";
export {
  create_scoped_nickname_presentation, verify_scoped_nickname_presentation,
} from "../../recipes/r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs";
export {
  create_list_membership_property_presentation, verify_list_membership_property_presentation,
} from "../../recipes/r2-list-membership-property-proof/javascript/list_membership_property_proof.mjs";
export {
  create_one_participation_presentation, verify_one_participation_presentation, ParticipationRegistryHeldInProcessMemory,
} from "../../recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";
export {
  create_speed_limit_presentation, verify_speed_limit_presentation, SeenTicketRegistryHeldInProcessMemory, SpeedLimitTicketBookHeldInProcessMemory,
} from "../../recipes/r4-speed-limit-numbered-tickets/javascript/speed_limit_numbered_tickets.mjs";
export {
  create_invisible_reputation_presentation, verify_invisible_reputation_presentation,
} from "../../recipes/r8-invisible-reputation-presentation/javascript/invisible_reputation_presentation.mjs";
// R5 (EXPERIMENTAL): registered in both libraries together (gate C2.5 requires the two to export the same create_/verify_ functions).
export {
  create_sealed_identifier_presentation, verify_sealed_identifier_presentation,
} from "../../recipes/r5-sealed-identifier-for-disclosure-agent/javascript/sealed_identifier_for_disclosure_agent.mjs";
// R1 with a hardware key (Level B, EXPERIMENTAL): registered in both libraries together, for the same reason. The second export is what an application needs to hand the library the
// public key of its device and to catch a refusal (the same names as in the Python package).
export {
  create_scoped_nickname_with_hardware_key_presentation, verify_scoped_nickname_with_hardware_key_presentation,
} from "../../recipes/r1-level-b-hardware-key-for-the-scoped-nickname/javascript/scoped_nickname_with_hardware_key_presentation.mjs";
export {
  HardwareKeyRefused, read_a_hardware_public_key_from_a_json_web_key_or_refuse, encode_a_hardware_public_key_as_a_json_web_key, make_a_p256_hardware_public_key_or_refuse,
  make_an_rsa_2048_hardware_public_key_or_refuse,
} from "./core/hardware_key_arithmetic_for_level_b.mjs";
// Level B with the signer of the agent's 1id identity (DECISIONS F58): the same names as in the Python package, except `make_a_message_signer_that_uses_the_one_id_python_sdk` (the route through the
// `oneid` Python package exists in the Python package only; here the signer is the helper program).
export {
  OneIdIdentitySignerRefused, MessageSignatureOfTheOneIdIdentityKey, read_the_public_identity_facts_from_the_one_id_credentials_file, make_a_message_signer_that_starts_the_one_id_helper_binary,
} from "./agent/one_id_identity_message_signers.mjs";
export {
  make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine, make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer,
  read_the_level_b_public_key_of_the_one_id_identity_or_refuse,
} from "./agent/level_b_signers_that_use_the_one_id_identity_signer.mjs";
// What every relying party and every agent needs around the recipes: roots that are trusted only after their signature was checked, challenges, the replay registry, the list file.
export { PresentationCannotBeCreated } from "./presentations/list_membership_presentations.mjs";
export { trust_signed_list_root, trust_signed_list_roots, select_newest_signed_root_record_of_a_list } from "./core/signed_root_records.mjs";
export { SingleUseChallengeRegistryHeldInProcessMemory } from "./core/single_use_challenge_registry.mjs";
export { parse_published_list_text } from "./core/published_list_files.mjs";
export { generate_fresh_challenge_wire_text } from "./core/protocol_conventions_and_encodings.mjs";
// The agent's secret store: one independent sealed secret per list (draft rules 5 and 7).
export { PerListSecretVault } from "./agent/per_list_secret_vault.mjs";
export { SoftwareKeyFileSealingBackend, SealedSecretCannotBeOpened } from "./agent/secret_sealing_backends.mjs";
// The agent's secret sealed to the key that signs its 1id identity (DECISIONS F63): the same names as in the Python package.
export {
  OneIdIdentitySignatureSealingBackend, OneIdIdentitySealingRefused, make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine,
} from "./agent/one_id_identity_signature_sealing_backend.mjs";
// Recipe R8 (marks): what the agent, the issuers and the relying parties need around the two R8 functions (the same names as in the Python package).
export { trust_signed_marks_root, trust_signed_marks_roots, select_newest_signed_marks_root_record_of_a_marks_list } from "./core/signed_marks_root_records.mjs";
export { parse_published_marks_list_text, find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret } from "./core/reputation_marks_and_published_marks_lists.mjs";
export {
  sign_reputation_mark_of_one_visit_as_a_json_object, sign_withdrawal_of_one_mark_as_a_json_object, generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk, StaticIssuerKeyDirectory,
} from "./core/mark_signatures_and_issuer_key_directories.mjs";
