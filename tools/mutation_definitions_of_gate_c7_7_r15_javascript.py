"""The defects planted in the JAVASCRIPT module of R15 (private delegation) to see whether gate C7.7 has teeth (the method and the machinery are described in tools/mutation_checks_of_the_phase_2_gates.py).

The definitions mirror tools/mutation_definitions_of_gate_c7_7_r15_python.py (read the docstring there for the eight checks of the gate and for how a definition is read). A replacement in the MIDDLE of a
line never ends with a comment (a `//` would hide the rest of the line); a replacement of whole lines may.

Equivalent mutants that were looked at and are NOT planted (so that nobody plants them again): the test `text.length % 4 !== 0` and the pattern STANDARD_BASE64_PATTERN in decode_canonical_standard_base64_or_null
(the comparison of the octets encoded again with the text refuses everything that they refuse: `Buffer.from(text, "base64")` ignores bad characters and the encoding of what it decoded then differs); the
JavaScript pattern for a coordinate allowing 44 characters (the length of the decoded octets, 33, is refused by the next test with the same reason code); the test
`octets.toString("base64url") !== text` in read_a_canonical_jwk_as_octets_or_refuse (calibration run 2026-12-17: SURVIVED, because load_public_key_from_jwk of the core, called a few lines later, makes the
same test and the library turns its refusal into the same reason code; the Python module has no such second test, so its twin, r15_python_a_coordinate_need_not_be_canonical, IS planted and is caught).

The copy `{ ...signed_root_record }` in get_the_capability_list IS planted (r15_javascript_the_registrar_hands_out_its_own_signed_root_record): the first version of this list called it equivalent
because "the gate reaches the JavaScript registrar through JSON, which copies by itself", which was a statement about the gate and not about the library; the gate now keeps the record in the Node process
and changes it there (session operations `set` and `push`, ENVIRONMENT T49 (ag)). The other copies of this module (`{ ...link.delegator_public_jwk }` and its like in the link normalizer, `{ ...delegate_public_jwk }`
of the link maker, `chain.map((link) => ({ ...link }))` of the request maker) are NOT planted and are OPEN: whether a caller could see their absence was not examined (each would need an object kept in
the Node process).
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

R15_JAVASCRIPT_FILE = "recipes/r15-private-delegation/javascript/private_delegation.mjs"

CHECK_ORACLES = 1
CHECK_HONEST_FLOW = 2
CHECK_CHAIN_REFUSALS = 3
CHECK_ENROLMENT_REQUEST = 4
CHECK_SERVICE_SIDE = 5
CHECK_REVOCATION_EXPIRY_AND_VERSIONS = 6
CHECK_WHAT_IT_DOES_NOT_DO = 7
CHECK_LIMITS_AND_NOTHING_PRIVATE = 8

DEFINITIONS_OF_R15_JAVASCRIPT: List[Mutation] = [
  # ----- the labels and the octets that are signed or hashed
  plant("r15_javascript_the_link_label_is_changed", "the label of a link signature is another text: links signed by another language or a standard tool no longer verify",
        R15_JAVASCRIPT_FILE, 'export const LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link";\n', 'export const LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link-two";\n', CHECK_ORACLES),
  plant("r15_javascript_the_enrolment_label_is_changed", "the label of an enrolment signature is another text",
        R15_JAVASCRIPT_FILE, 'export const ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment";\n', 'export const ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment-two";\n', CHECK_ORACLES),
  plant("r15_javascript_the_request_label_is_changed", "the label of the digest of a delegated request is another text",
        R15_JAVASCRIPT_FILE, 'export const REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request";\n', 'export const REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request-two";\n', CHECK_ORACLES),
  plant("r15_javascript_the_composition_name_is_changed", "the name of the composition in the covering challenge is another text",
        R15_JAVASCRIPT_FILE, 'export const COMPOSITION_NAME_FOR_CHALLENGES = "private-delegation";\n', 'export const COMPOSITION_NAME_FOR_CHALLENGES = "private-delegations";\n', CHECK_ORACLES),
  plant("r15_javascript_the_signed_octets_of_a_link_leave_out_the_serial", "a link signature that does not cover the serial",
        R15_JAVASCRIPT_FILE, 'Buffer.from([0]), Buffer.from(parsed.serial_hexadecimal, "hex"),', 'Buffer.from([0]),', CHECK_ORACLES),
  plant("r15_javascript_the_signed_octets_of_a_link_leave_out_the_delegate_key", "a link signature that does not cover the delegate",
        R15_JAVASCRIPT_FILE, 'read_a_canonical_jwk_as_octets_or_refuse(parsed.delegator_public_jwk, "link_malformed"), read_a_canonical_jwk_as_octets_or_refuse(parsed.delegate_public_jwk, "link_malformed"),',
        'read_a_canonical_jwk_as_octets_or_refuse(parsed.delegator_public_jwk, "link_malformed"),', CHECK_ORACLES),
  plant("r15_javascript_the_expiry_is_signed_little_endian", "the expiry is signed in the other byte order: links signed by the other language do not verify",
        R15_JAVASCRIPT_FILE, 'expiry_octets.writeBigUInt64BE(BigInt(parsed.not_after_unix_seconds));', 'expiry_octets.writeBigUInt64LE(BigInt(parsed.not_after_unix_seconds));', CHECK_ORACLES),
  plant("r15_javascript_the_pass_on_flag_is_not_signed", "a link signature that does not cover whether the delegate may pass the link on",
        R15_JAVASCRIPT_FILE, 'Buffer.from([parsed.may_be_passed_on ? 1 : 0])', 'Buffer.from([0])', CHECK_ORACLES),
  plant("r15_javascript_the_number_of_actions_is_not_signed", "a link signature without the count of actions",
        R15_JAVASCRIPT_FILE, ', Buffer.from([parsed.permitted_actions.length])];', '];', CHECK_ORACLES),
  plant("r15_javascript_the_actions_are_not_signed", "a link signature that does not cover the permitted actions",
        R15_JAVASCRIPT_FILE, '  for (const action_name of parsed.permitted_actions) { pieces.push(Buffer.from([action_name.length]), Buffer.from(action_name, "ascii")); }\n', '  // MUTATION\n', CHECK_ORACLES),
  plant("r15_javascript_a_new_link_keeps_the_actions_as_given", "a new link keeps unsorted or repeated actions: two spellings of one link",
        R15_JAVASCRIPT_FILE, 'permitted_actions: [...new Set(permitted_actions)].sort(), not_after_unix_seconds,', 'permitted_actions: [...permitted_actions], not_after_unix_seconds,',
        {CHECK_ORACLES, CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_the_enrolment_message_leaves_out_the_serial_of_the_last_link", "an enrolment signature that does not cover the last link",
        R15_JAVASCRIPT_FILE, 'Buffer.from(requested_action, "ascii"),\n    Buffer.from(serial_of_the_last_link_hexadecimal, "hex")]);', 'Buffer.from(requested_action, "ascii")]);', CHECK_ORACLES),
  plant("r15_javascript_the_enrolment_message_leaves_out_the_action", "an enrolment signature that does not cover the action",
        R15_JAVASCRIPT_FILE, 'entry_octets, Buffer.from([requested_action.length]), Buffer.from(requested_action, "ascii"),', 'entry_octets,', CHECK_ORACLES),
  plant("r15_javascript_the_enrolment_message_leaves_out_the_entry", "an enrolment signature that does not cover the list entry",
        R15_JAVASCRIPT_FILE, 'Buffer.from([0]), entry_octets, Buffer.from([requested_action.length])', 'Buffer.from([0]), Buffer.from([requested_action.length])', CHECK_ORACLES),
  plant("r15_javascript_the_digest_of_a_request_leaves_out_the_request_text", "the challenge covers the action but not the request",
        R15_JAVASCRIPT_FILE, 'Buffer.from(requested_action, "ascii"), request_octets])).digest();', 'Buffer.from(requested_action, "ascii")])).digest();', CHECK_ORACLES),
  plant("r15_javascript_the_digest_of_a_request_leaves_out_the_action", "the challenge covers the request but not the action",
        R15_JAVASCRIPT_FILE, 'Buffer.from([0]), Buffer.from([requested_action.length]), Buffer.from(requested_action, "ascii"), request_octets])', 'Buffer.from([0]), request_octets])', CHECK_ORACLES),

  # ----- the form of a link and of a key
  plant("r15_javascript_a_link_may_have_unsorted_or_repeated_actions", "a link whose actions are not sorted and distinct is accepted",
        R15_JAVASCRIPT_FILE,
        '  if (sorted_distinct_actions.length !== actions.length || sorted_distinct_actions.some((action_name, position) => action_name !== actions[position])) { throw new DelegationRefused("link_malformed", "the permitted actions are sorted and distinct"); }\n',
        '  // MUTATION: the actions need not be sorted or distinct\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_link_may_permit_33_actions", "the limit of 32 actions of one link is 33",
        R15_JAVASCRIPT_FILE, 'export const MAXIMUM_ACTIONS_OF_ONE_LINK = 32;\n', 'export const MAXIMUM_ACTIONS_OF_ONE_LINK = 33;\n', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_an_expiry_may_be_two_to_the_53_or_more", "an expiry that is not a safe integer is accepted",
        R15_JAVASCRIPT_FILE, 'Number.isSafeInteger(link.not_after_unix_seconds) && link.not_after_unix_seconds >= 0', 'Number.isInteger(link.not_after_unix_seconds) && link.not_after_unix_seconds >= 0', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_an_expiry_may_be_negative", "a negative expiry is accepted",
        R15_JAVASCRIPT_FILE, 'Number.isSafeInteger(link.not_after_unix_seconds) && link.not_after_unix_seconds >= 0', 'Number.isSafeInteger(link.not_after_unix_seconds)', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_a_pass_on_flag_may_be_a_number", "may_be_passed_on of 1 or 7 is accepted as true",
        R15_JAVASCRIPT_FILE, '  if (typeof link.may_be_passed_on !== "boolean") { throw new DelegationRefused("link_malformed", "may_be_passed_on is true or false"); }\n', '  // MUTATION\n',
        {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_a_signature_text_may_be_of_any_length", "the limit of 200 characters of a signature text is gone",
        R15_JAVASCRIPT_FILE, 'signature_text.length < 1 || signature_text.length > 200 ||', 'signature_text.length < 1 ||', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_a_signature_text_need_not_be_canonical_base64", "a signature spelled in a non-canonical way is accepted",
        R15_JAVASCRIPT_FILE, '  return octets.toString("base64") === text ? octets : null;\n', '  return octets;\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_key_off_the_curve_is_accepted", "a delegate key that is no point of P-256 is accepted (invalid-curve hazard)",
        R15_JAVASCRIPT_FILE,
        '  try {\n    load_public_key_from_jwk({ kty: "EC", crv: "P-256", x: public_jwk.x, y: public_jwk.y });\n  } catch (problem) {\n'
        '    if (problem instanceof IssuerSignatureError) { throw new DelegationRefused(reason_code_when_bad, "the public key is not a point on the curve P-256"); }\n    throw problem;\n  }\n', '  // MUTATION: the point is not checked to lie on the curve\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_key_may_have_extra_members", "a JWK with members beyond kty, crv, x and y is accepted",
        R15_JAVASCRIPT_FILE, ' || !has_exactly_these_member_names(public_jwk, JWK_MEMBER_NAMES)', '', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_curve_name_is_not_compared", "a JWK that names another curve but holds P-256 coordinates is accepted",
        R15_JAVASCRIPT_FILE, 'public_jwk.kty !== "EC" || public_jwk.crv !== "P-256"', 'public_jwk.kty !== "EC"', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_an_action_may_have_41_characters", "the limit of 40 characters of an action name is 41",
        R15_JAVASCRIPT_FILE, 'const ACTION_NAME_PATTERN = /^[a-z0-9-]{1,40}$/;\n', 'const ACTION_NAME_PATTERN = /^[a-z0-9-]{1,41}$/;\n', {CHECK_CHAIN_REFUSALS, CHECK_ENROLMENT_REQUEST, CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_an_action_may_have_capital_letters", "an action name may hold capital letters: two spellings of one action",
        R15_JAVASCRIPT_FILE, 'const ACTION_NAME_PATTERN = /^[a-z0-9-]{1,40}$/;\n', 'const ACTION_NAME_PATTERN = /^[a-zA-Z0-9-]{1,40}$/;\n', {CHECK_CHAIN_REFUSALS, CHECK_ENROLMENT_REQUEST, CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_a_serial_may_end_in_a_line_feed", "a serial of 32 digits and a line feed is accepted (the pattern matches line by line)",
        R15_JAVASCRIPT_FILE, 'const SERIAL_PATTERN = /^[0-9a-f]{32}$/;\n', 'const SERIAL_PATTERN = /^[0-9a-f]{32}$/m;\n', {CHECK_CHAIN_REFUSALS, CHECK_REVOCATION_EXPIRY_AND_VERSIONS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),

  # ----- the checks of a chain
  plant("r15_javascript_a_chain_of_any_depth_is_accepted", "the maximum depth of a chain is not enforced",
        R15_JAVASCRIPT_FILE, '    if (chain.length > this.maximum_chain_depth) { return "chain_too_deep"; }\n', '    // MUTATION: no limit of depth\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_depth_limit_is_one_too_small", "a chain of exactly the maximum depth is refused",
        R15_JAVASCRIPT_FILE, 'if (chain.length > this.maximum_chain_depth) {', 'if (chain.length >= this.maximum_chain_depth) {', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_chain_of_another_authority_is_accepted", "a chain that starts at a key that is not the authority's is accepted",
        R15_JAVASCRIPT_FILE, '    if (!delegator_key_octets[0].equals(this.#authority_key_octets)) { return "chain_of_another_authority"; }\n', '    // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_link_need_not_follow_the_previous_one", "a link whose delegator is not the delegate of the link before it is accepted",
        R15_JAVASCRIPT_FILE, '      if (!delegator_key_octets[position].equals(delegate_key_octets[position - 1])) { return "link_does_not_follow_the_previous_one"; }\n', '      // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_link_that_may_not_be_passed_on_is_passed_on", "a delegate that was not allowed to pass a link on can extend the chain",
        R15_JAVASCRIPT_FILE, '      if (!links[position].may_be_passed_on) { return "link_may_not_be_passed_on"; }\n', '      // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_last_link_must_also_be_passable", "the last link of a chain is also required to be passable: no honest chain can end",
        R15_JAVASCRIPT_FILE, 'for (let position = 0; position < links.length - 1; position += 1) {', 'for (let position = 0; position < links.length; position += 1) {', CHECK_HONEST_FLOW),
  plant("r15_javascript_a_link_signature_is_not_verified", "a link whose signature does not verify is accepted",
        R15_JAVASCRIPT_FILE, '      if (!signature_of_this_link_verifies(link)) { return "link_signature_invalid"; }\n', '      // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_only_the_first_signature_of_a_chain_is_verified", "the signatures of the links after the first are not verified",
        R15_JAVASCRIPT_FILE, '    for (const link of links) {\n      if (!signature_of_this_link_verifies(link)) { return "link_signature_invalid"; }\n',
        '    for (const link of links.slice(0, 1)) {\n      if (!signature_of_this_link_verifies(link)) { return "link_signature_invalid"; }\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_link_signature_is_verified_under_the_delegate_key", "the signature of a link is checked under the key of the delegate instead of the delegator: no honest link verifies",
        R15_JAVASCRIPT_FILE, '{ key: load_public_key_from_jwk(link.delegator_public_jwk), dsaEncoding: "der" }, signature_octets);', '{ key: load_public_key_from_jwk(link.delegate_public_jwk), dsaEncoding: "der" }, signature_octets);', CHECK_HONEST_FLOW),
  plant("r15_javascript_the_result_of_the_signature_check_is_ignored", "the verification of a link signature is made but its answer is not used",
        R15_JAVASCRIPT_FILE, '    return node_verify("sha256", compute_the_signed_octets_of_a_link(link), { key: load_public_key_from_jwk(link.delegator_public_jwk), dsaEncoding: "der" }, signature_octets);\n',
        '    node_verify("sha256", compute_the_signed_octets_of_a_link(link), { key: load_public_key_from_jwk(link.delegator_public_jwk), dsaEncoding: "der" }, signature_octets);\n    return true;\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_an_expired_link_is_accepted_on_its_last_second", "a link is refused as expired on the very second that it expires",
        R15_JAVASCRIPT_FILE, 'if (current_time > link.not_after_unix_seconds) { return "link_expired"; }', 'if (current_time >= link.not_after_unix_seconds) { return "link_expired"; }', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_expiry_comparison_is_the_wrong_way_round", "a link is refused as expired before its expiry",
        R15_JAVASCRIPT_FILE, 'if (current_time > link.not_after_unix_seconds) { return "link_expired"; }', 'if (current_time < link.not_after_unix_seconds) { return "link_expired"; }', CHECK_HONEST_FLOW),
  plant("r15_javascript_only_the_last_link_is_checked_for_expiry", "a chain whose middle link has expired is accepted",
        R15_JAVASCRIPT_FILE, '    for (const link of links) {\n      if (current_time > link.not_after_unix_seconds) { return "link_expired"; }\n',
        '    for (const link of links.slice(-1)) {\n      if (current_time > link.not_after_unix_seconds) { return "link_expired"; }\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_a_revoked_link_is_accepted", "a revoked link still opens a chain",
        R15_JAVASCRIPT_FILE, '      if (this.#revoked_serials_hexadecimal.has(link.serial_hexadecimal)) { return "link_revoked"; }\n', '      // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_actions_of_the_links_are_united_not_intersected", "a chain permits what ANY link permits instead of what EVERY link permits",
        R15_JAVASCRIPT_FILE, 'permitted_by_every_link = new Set([...permitted_by_every_link].filter((action_name) => these_actions.has(action_name)));', 'permitted_by_every_link = new Set([...permitted_by_every_link, ...these_actions]);', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_action_is_not_checked_against_the_links", "a chain is valid for any action",
        R15_JAVASCRIPT_FILE, '    if (!permitted_by_every_link.has(requested_action)) { return "action_not_permitted"; }\n', '    // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_an_empty_chain_is_not_refused", "a chain without a link is not refused with its own reason",
        R15_JAVASCRIPT_FILE, '    if (!Array.isArray(chain) || chain.length === 0) { return "chain_empty"; }\n', '    if (!Array.isArray(chain)) { return "chain_empty"; }\n', CHECK_CHAIN_REFUSALS),

  # ----- the enrolment
  plant("r15_javascript_the_signature_of_an_enrolment_is_not_verified", "a request that is not signed by the key of the last link enrols",
        R15_JAVASCRIPT_FILE, '        signature_verifies = node_verify("sha256", message_octets, { key: load_public_key_from_jwk(chain[chain.length - 1].delegate_public_jwk), dsaEncoding: "der" }, signature_octets);\n',
        '        signature_verifies = true;\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_javascript_the_signature_of_an_enrolment_is_checked_under_the_authority_key", "the request signature is checked under the first delegator instead of the last delegate: no honest request enrols",
        R15_JAVASCRIPT_FILE, 'load_public_key_from_jwk(chain[chain.length - 1].delegate_public_jwk)', 'load_public_key_from_jwk(chain[0].delegator_public_jwk)', CHECK_HONEST_FLOW),
  plant("r15_javascript_the_entry_zero_is_enrolled", "the value zero (which marks a removed position) can be enrolled as an entry",
        R15_JAVASCRIPT_FILE, '      if (entry === 0n) { return refused("enrolment_malformed"); }\n', '      // MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_javascript_an_entry_may_be_enrolled_twice", "the same entry occupies several positions of a list",
        R15_JAVASCRIPT_FILE, '    if (capability_list.positions.some((position) => position !== null && position.entry === entry)) { return refused("entry_already_on_the_list"); }\n', '    // MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_javascript_the_chain_of_an_enrolment_is_not_checked", "a request enrols without its chain being checked",
        R15_JAVASCRIPT_FILE, '    const reason_of_the_chain = this.check_a_chain(chain, enrolment_request.requested_action, current_time);\n    if (reason_of_the_chain !== null) { return refused(reason_of_the_chain); }\n', '    // MUTATION\n',
        CHECK_ENROLMENT_REQUEST),
  plant("r15_javascript_the_signature_of_an_enrolment_is_judged_before_the_chain", "a request with a bad chain and a bad signature is refused for its signature: the chain is not named",
        R15_JAVASCRIPT_FILE, '    const reason_of_the_chain = this.check_a_chain(chain, enrolment_request.requested_action, current_time);\n    if (reason_of_the_chain !== null) { return refused(reason_of_the_chain); }\n',
        '    // MUTATION: judged after the signature\n', CHECK_ENROLMENT_REQUEST,
        additional_replacements_in_the_same_file=(('    const action = enrolment_request.requested_action;\n',
                                                   '    const reason_of_the_chain = this.check_a_chain(chain, enrolment_request.requested_action, current_time);\n    if (reason_of_the_chain !== null) { return refused(reason_of_the_chain); }\n'
                                                   '    const action = enrolment_request.requested_action;\n'),)),
  plant("r15_javascript_the_entry_zero_is_judged_after_the_signature", "a request with the entry zero and a bad signature is refused for its signature",
        R15_JAVASCRIPT_FILE, '      if (entry === 0n) { return refused("enrolment_malformed"); }\n', '      // MUTATION: judged after the signature\n', CHECK_ENROLMENT_REQUEST,
        additional_replacements_in_the_same_file=(('      if (!signature_verifies) { return refused("enrolment_signature_invalid"); }\n',
                                                   '      if (!signature_verifies) { return refused("enrolment_signature_invalid"); }\n      if (entry === 0n) { return refused("enrolment_malformed"); }\n'),)),
  plant("r15_javascript_the_form_of_an_enrolment_request_is_not_checked", "a request with extra or missing members is not refused as malformed",
        R15_JAVASCRIPT_FILE, ' || !has_exactly_these_member_names(enrolment_request, ["chain", "list_entry_wire_text", "requested_action", "signature_der_base64"])', '', CHECK_ENROLMENT_REQUEST),
  plant("r15_javascript_a_request_without_a_chain_is_not_refused_by_the_delegate_side", "making a request with an empty chain is not refused (the delegate side)",
        R15_JAVASCRIPT_FILE, 'if (!Array.isArray(chain) || chain.length === 0) { throw new DelegationRefused("chain_empty", "a chain has at least one link"); }',
        'if (!Array.isArray(chain)) { throw new DelegationRefused("chain_empty", "a chain has at least one link"); }', CHECK_LIMITS_AND_NOTHING_PRIVATE),
  plant("r15_javascript_a_private_key_of_another_curve_is_accepted", "a delegate key of another curve (P-384) is accepted for signing a request",
        R15_JAVASCRIPT_FILE, ' || private_key.asymmetricKeyDetails.namedCurve !== "prime256v1"', '', CHECK_LIMITS_AND_NOTHING_PRIVATE),
  plant("r15_javascript_the_depth_of_a_registrar_may_be_zero_or_seventeen", "the limits of the maximum depth of a chain (1 to 16) are 0 to 17",
        R15_JAVASCRIPT_FILE, 'maximum_chain_depth >= 1 && maximum_chain_depth <= 16', 'maximum_chain_depth >= 0 && maximum_chain_depth <= 17', CHECK_LIMITS_AND_NOTHING_PRIVATE),

  # ----- the lists, the versions, the roots, revocation and the sweep
  plant("r15_javascript_the_list_name_is_not_the_one_of_the_action", "the capability list of an action has another name",
        R15_JAVASCRIPT_FILE, 'return `capability-${require_a_well_formed_action_name(action, "action_malformed")}`;', 'return `capabilities-${require_a_well_formed_action_name(action, "action_malformed")}`;', {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_javascript_a_new_version_does_not_count_up", "every published list has version 1",
        R15_JAVASCRIPT_FILE, '    capability_list.version += 1;\n', '    capability_list.version = 1;\n', {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_javascript_the_root_is_issued_at_the_wall_clock", "the time of a signed root is the machine's clock, not the registrar's time of the change",
        R15_JAVASCRIPT_FILE, 'published_list.number_of_live_entries, now_unix_seconds, CAPABILITY_LIST_TREE_DEPTH, tree.root);', 'published_list.number_of_live_entries, Math.floor(Date.now() / 1000), CAPABILITY_LIST_TREE_DEPTH, tree.root);',
        {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_javascript_the_entry_count_counts_removed_positions", "a signed root that counts removed positions as live entries",
        R15_JAVASCRIPT_FILE, 'published_list.list_version, published_list.number_of_live_entries, now_unix_seconds,', 'published_list.list_version, capability_list.positions.length, now_unix_seconds,', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_a_removed_position_is_dropped_not_zeroed", "a removal shifts every later entry to another position",
        R15_JAVASCRIPT_FILE, 'capability_list.positions.map((position) => (position === null ? 0n : position.entry))', 'capability_list.positions.filter((position) => position !== null).map((position) => position.entry)', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_the_registrar_hands_out_its_own_signed_root_record", "the signed root record that the registrar hands out is its own: a caller that changes it changes what the registrar publishes next",
        R15_JAVASCRIPT_FILE, 'signed_root_record: { ...capability_list.signed_root_record } };', 'signed_root_record: capability_list.signed_root_record }; // MUTATION', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_revoking_a_link_removes_nobody", "a revoked link keeps its delegates on the capability list",
        R15_JAVASCRIPT_FILE, 'return this.#remove_entries_where((held) => held.serials_of_the_chain_hexadecimal.includes(serial_hexadecimal), current_time);', 'return 0;', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_revoking_a_link_removes_only_the_entries_whose_last_link_it_is", "revoking a link in the middle of a chain keeps the delegate on the list",
        R15_JAVASCRIPT_FILE, 'held.serials_of_the_chain_hexadecimal.includes(serial_hexadecimal)', 'held.serials_of_the_chain_hexadecimal[held.serials_of_the_chain_hexadecimal.length - 1] === serial_hexadecimal', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_a_revoked_serial_is_not_remembered", "a revoked link is refused only for the delegates that were enrolled when it was revoked",
        R15_JAVASCRIPT_FILE, '    this.#revoked_serials_hexadecimal.add(serial_hexadecimal);\n', '    // MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_javascript_the_sweep_removes_a_delegate_on_the_last_second_of_its_link", "the sweep removes a delegate one second early",
        R15_JAVASCRIPT_FILE, '(held) => current_time > held.earliest_expiry_of_the_chain_unix_seconds', '(held) => current_time >= held.earliest_expiry_of_the_chain_unix_seconds', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_javascript_the_sweep_goes_by_the_latest_expiry_of_the_chain", "a delegate whose chain has an expired link stays on the list until the longest-lived link ends",
        R15_JAVASCRIPT_FILE, 'Math.min(...chain.map((link) => link.not_after_unix_seconds))', 'Math.max(...chain.map((link) => link.not_after_unix_seconds))', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_javascript_the_sweep_goes_by_the_first_link_of_the_chain", "a delegate whose later link has expired stays on the list while the first link lives",
        R15_JAVASCRIPT_FILE, 'Math.min(...chain.map((link) => link.not_after_unix_seconds))', 'chain[0].not_after_unix_seconds', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_javascript_the_sweep_goes_by_the_last_link_of_the_chain", "a delegate whose first link has expired stays on the list while the last link lives",
        R15_JAVASCRIPT_FILE, 'Math.min(...chain.map((link) => link.not_after_unix_seconds))', 'chain[chain.length - 1].not_after_unix_seconds', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_javascript_the_registrar_uses_the_machine_clock_when_it_is_given_a_time", "a time that the caller gives is ignored: every check and every signed root uses the machine's clock",
        R15_JAVASCRIPT_FILE, '#current_time(now_unix_seconds) { return now_unix_seconds === undefined ? Math.floor(this.#clock()) : now_unix_seconds; }', '#current_time(now_unix_seconds) { return Math.floor(this.#clock()); }', CHECK_HONEST_FLOW),
  plant("r15_javascript_the_description_of_the_registrar_shows_its_signing_seed", "the JSON form of the registrar shows the key that signs its lists",
        R15_JAVASCRIPT_FILE, 'revoked_links: this.#revoked_serials_hexadecimal.size }; }', 'revoked_links: this.#revoked_serials_hexadecimal.size, seed: this.#signing_seed_hexadecimal }; }', CHECK_LIMITS_AND_NOTHING_PRIVATE),

  # ----- the service's side
  plant("r15_javascript_the_service_does_not_filter_the_roots_by_the_action", "a service that offers several actions accepts a proof for the list of one action as a proof for another (cross-action escalation, found by gate C7.7)",
        R15_JAVASCRIPT_FILE,
        '  if (Array.isArray(trusted_signed_list_roots) && trusted_signed_list_roots.every((item) => item instanceof TrustedSignedListRoot)) {\n'
        '    // the requested action is well formed here (the challenge above was made); anything else that is passed in is left for the R2 check to refuse (roots_not_verified)\n'
        '    const list_name_of_the_requested_action = DelegationRegistrar.get_the_list_name_of_an_action(requested_action);\n'
        '    roots_of_the_capability_list_of_the_requested_action = trusted_signed_list_roots.filter((item) => item.list_name === list_name_of_the_requested_action);\n  }\n', '  // MUTATION\n', CHECK_SERVICE_SIDE),
  plant("r15_javascript_the_service_believes_the_challenge_of_the_presentation", "the service compares the proof with the challenge that the presentation names, not with the one it made",
        R15_JAVASCRIPT_FILE, 'presentation, expected_challenge, trusted_signed_list_roots: roots_of_the_capability_list_of_the_requested_action, minimum_list_size,',
        'presentation, expected_challenge: (is_a_plain_object(presentation) && typeof presentation.challenge === "string" ? presentation.challenge : expected_challenge),\n'
        '    trusted_signed_list_roots: roots_of_the_capability_list_of_the_requested_action, minimum_list_size,', CHECK_SERVICE_SIDE),
  plant("r15_javascript_the_minimum_list_size_is_not_passed_to_the_check", "the service's minimum list size is not enforced (the default of the recipe applies)",
        R15_JAVASCRIPT_FILE, 'trusted_signed_list_roots: roots_of_the_capability_list_of_the_requested_action, minimum_list_size, challenge_registry,', 'trusted_signed_list_roots: roots_of_the_capability_list_of_the_requested_action, challenge_registry,',
        {CHECK_SERVICE_SIDE, CHECK_WHAT_IT_DOES_NOT_DO}),
  plant("r15_javascript_the_challenge_registry_of_the_service_is_not_passed_to_the_check", "the service's own memory of used challenges is not used",
        R15_JAVASCRIPT_FILE, 'minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine });', 'minimum_list_size, now_unix_seconds, groth16_verification_engine });', CHECK_SERVICE_SIDE),
  plant("r15_javascript_the_clock_of_the_service_is_not_passed_to_the_check", "the service's clock is ignored: roots are judged by the machine's time",
        R15_JAVASCRIPT_FILE, 'challenge_registry, now_unix_seconds, groth16_verification_engine });', 'challenge_registry, groth16_verification_engine });', {CHECK_HONEST_FLOW, CHECK_SERVICE_SIDE}),
  plant("r15_javascript_a_proof_that_the_check_refused_is_accepted", "the service accepts what the membership check refused",
        R15_JAVASCRIPT_FILE, '  if (!result.is_valid) { return { is_accepted: false, reason_code: result.reason_for_rejection }; }\n', '  if (false) { return { is_accepted: false, reason_code: result.reason_for_rejection }; }\n', CHECK_SERVICE_SIDE),
  plant("r15_javascript_the_reason_of_a_refusal_is_not_passed_on", "every refusal of the service says the same word",
        R15_JAVASCRIPT_FILE, 'reason_code: result.reason_for_rejection }; }', 'reason_code: "refused" }; }', CHECK_SERVICE_SIDE),
  plant("r15_javascript_an_empty_request_is_accepted", "a request without any text is covered by a challenge",
        R15_JAVASCRIPT_FILE, 'if (typeof request_text !== "string" || request_text.length === 0) {', 'if (typeof request_text !== "string") {', CHECK_SERVICE_SIDE),
  plant("r15_javascript_the_limit_of_a_request_is_one_too_large", "a request of 4097 octets is accepted",
        R15_JAVASCRIPT_FILE, 'export const MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4096;\n', 'export const MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4097;\n', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_the_limit_of_a_request_counts_characters", "the limit of 4096 octets is applied to characters (UTF-16 units): a request of 1366 euro signs (4098 octets) is accepted",
        R15_JAVASCRIPT_FILE, 'if (request_octets.length > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT) {', 'if (request_text.length > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT) {', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_a_lone_surrogate_in_a_request_is_accepted", "a request that is not well-formed Unicode is encoded with a replacement character: the two languages sign different octets",
        R15_JAVASCRIPT_FILE, '  if (!request_text.isWellFormed()) { throw new DelegationRefused("request_malformed", "a request is well-formed Unicode"); }\n', '  // MUTATION\n', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_javascript_the_default_minimum_list_size_of_the_service_is_one", "a service that was not given a minimum accepts a list of any size",
        R15_JAVASCRIPT_FILE, 'trusted_signed_list_roots, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined,', 'trusted_signed_list_roots, minimum_list_size = 1, challenge_registry = undefined,', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_javascript_the_default_minimum_list_size_of_the_delegate_is_one", "a delegate that was not given a minimum proves membership of a list of any size",
        R15_JAVASCRIPT_FILE, 'minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {', 'minimum_list_size = 1, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {',
        CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_javascript_the_delegate_trusts_no_publisher_key", "the delegate side trusts no list publisher: no honest presentation can be made",
        R15_JAVASCRIPT_FILE, 'trusted_publisher_public_keys_hexadecimal: [list_publisher_public_key_hexadecimal],', 'trusted_publisher_public_keys_hexadecimal: [],', CHECK_HONEST_FLOW),
  plant("r15_javascript_the_delegate_ignores_the_minimum_list_size_it_is_given", "a delegate that was told to refuse small lists proves membership of one",
        R15_JAVASCRIPT_FILE, 'requested_action, request_text), minimum_list_size, now_unix_seconds, groth16_proof_generation_engine });', 'requested_action, request_text), now_unix_seconds, groth16_proof_generation_engine });', CHECK_WHAT_IT_DOES_NOT_DO),
]
