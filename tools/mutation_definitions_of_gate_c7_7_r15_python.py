"""The defects planted in the PYTHON module of R15 (private delegation) to see whether gate C7.7 has teeth (the method and the machinery are described in tools/mutation_checks_of_the_phase_2_gates.py).

Each definition names ONE real defect, the exact text that makes it (it must appear exactly once in the file, which `--check-the-mutation-texts-only` of tools/mutation_checks_of_the_phase_7_gates.py
verifies), the text that replaces it, and the check of the gate in which the gate must fail. The checks of gate C7.7 are:
  1 the oracles (the octets that are signed, the digests, the challenges) and the imports      5 the service's side (only an R2 proof; every refusal of the service)
  2 the honest flow (two registrars, equal lists, real proofs accepted by both services)       6 revocation, expiry, the sweep and the versions
  3 the refusals of a chain (named cases and 353 damaged chains against the oracle)           7 what it does not do (shown), the sweep by the earliest expiry
  4 the enrolment request (every damage, the order of the checks)                              8 the limits, nothing private in any text, the negative controls
The expectations were typed from the code before the first run; where a defect could be seen first by two checks (the second is reached only when the first passes) both are named.

Equivalent mutants that were looked at and are NOT planted (so that nobody plants them again): replacing `dict(link)` by `link` in make_an_enrolment_request (the gate never changes a request after making it, and
the registrar only reads it); removing the lock of the registrar (the gate is single threaded; the lock protects a deployment, and a race test needs threads, which the gate does not make: shown as a limit in
the docstring of the gate); the check `_ACTION_NAME_PATTERN` of `get_the_list_name_of_an_action` (every caller has already refused a malformed action).
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

R15_PYTHON_FILE = "recipes/r15-private-delegation/python/private_delegation.py"

CHECK_ORACLES = 1
CHECK_HONEST_FLOW = 2
CHECK_CHAIN_REFUSALS = 3
CHECK_ENROLMENT_REQUEST = 4
CHECK_SERVICE_SIDE = 5
CHECK_REVOCATION_EXPIRY_AND_VERSIONS = 6
CHECK_WHAT_IT_DOES_NOT_DO = 7
CHECK_LIMITS_AND_NOTHING_PRIVATE = 8

DEFINITIONS_OF_R15_PYTHON: List[Mutation] = [
  # ----- the labels and the octets that are signed or hashed: the oracle of the gate computes the same octets from the specification
  plant("r15_python_the_link_label_is_changed", "the label of a link signature is another text: links signed by another language or a standard tool no longer verify",
        R15_PYTHON_FILE, 'LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link"\n', 'LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_enrolment_label_is_changed", "the label of an enrolment signature is another text",
        R15_PYTHON_FILE, 'ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment"\n', 'ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_request_label_is_changed", "the label of the digest of a delegated request is another text",
        R15_PYTHON_FILE, 'REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request"\n', 'REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_composition_name_is_changed", "the name of the composition in the covering challenge is another text: a challenge made by another language or a standard tool no longer matches",
        R15_PYTHON_FILE, 'COMPOSITION_NAME_FOR_CHALLENGES = "private-delegation"\n', 'COMPOSITION_NAME_FOR_CHALLENGES = "private-delegations"  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_signed_octets_of_a_link_leave_out_the_serial", "a link signature that does not cover the serial: a revocation by serial could be dodged by re-serialising the link",
        R15_PYTHON_FILE, '  octets = LINK_LABEL_TEXT.encode("ascii") + b"\\x00" + bytes.fromhex(parsed["serial_hexadecimal"])\n', '  octets = LINK_LABEL_TEXT.encode("ascii") + b"\\x00"  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_signed_octets_of_a_link_leave_out_the_delegate_key", "a link signature that does not cover the delegate: the link could be handed to another key",
        R15_PYTHON_FILE,
        '  octets += _read_a_canonical_jwk_as_octets_or_refuse(parsed["delegator_public_jwk"], "link_malformed") + _read_a_canonical_jwk_as_octets_or_refuse(parsed["delegate_public_jwk"], "link_malformed")\n',
        '  octets += _read_a_canonical_jwk_as_octets_or_refuse(parsed["delegator_public_jwk"], "link_malformed")  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_expiry_is_signed_in_four_octets", "the expiry is signed as a 32-bit number: a different layout from the specification (and an expiry after 2106 would wrap)",
        R15_PYTHON_FILE, 'struct.pack(">Q", parsed["not_after_unix_seconds"])', 'struct.pack(">I", parsed["not_after_unix_seconds"] & 0xFFFFFFFF)', CHECK_ORACLES),
  plant("r15_python_the_pass_on_flag_is_not_signed", "a link signature that does not cover whether the delegate may pass the link on: a delegate could turn a final link into a passable one",
        R15_PYTHON_FILE, '(b"\\x01" if parsed["may_be_passed_on"] else b"\\x00")', 'b"\\x00"', CHECK_ORACLES),
  plant("r15_python_the_number_of_actions_is_not_signed", "a link signature without the count of actions: the action list is not delimited from what follows",
        R15_PYTHON_FILE, ' + struct.pack(">B", len(parsed["permitted_actions"]))', '  # MUTATION', CHECK_ORACLES),
  plant("r15_python_the_actions_are_not_signed", "a link signature that does not cover the permitted actions: a delegate could widen the actions of a link",
        R15_PYTHON_FILE, '    octets += struct.pack(">B", len(action_name)) + action_name.encode("ascii")\n', '    pass  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_a_new_link_keeps_the_actions_as_given", "a new link keeps unsorted or repeated actions: two spellings of one link, and the signed octets depend on the order given",
        R15_PYTHON_FILE, '"permitted_actions": sorted(set(permitted_actions)),', '"permitted_actions": list(permitted_actions),  # MUTATION', {CHECK_ORACLES, CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_the_enrolment_message_leaves_out_the_serial_of_the_last_link", "an enrolment signature that does not cover the last link: a request could be replayed under another chain of the same delegate",
        R15_PYTHON_FILE, '          bytes.fromhex(serial_of_the_last_link_hexadecimal))\n', '          b"")  # MUTATION\n', CHECK_ORACLES),
  plant("r15_python_the_enrolment_message_leaves_out_the_action", "an enrolment signature that does not cover the action: a request for one list could be replayed for another",
        R15_PYTHON_FILE, ' + struct.pack(">B", len(requested_action)) + requested_action.encode("ascii") +\n', ' +\n', CHECK_ORACLES),
  plant("r15_python_the_enrolment_message_leaves_out_the_entry", "an enrolment signature that does not cover the list entry: a request could be replayed with another entry",
        R15_PYTHON_FILE, 'b"\\x00" + entry_octets + struct.pack(">B", len(requested_action))', 'b"\\x00" + struct.pack(">B", len(requested_action))', CHECK_ORACLES),
  plant("r15_python_the_digest_of_a_request_leaves_out_the_request_text", "the challenge covers the action but not the request: a proof made for one request is accepted for any other",
        R15_PYTHON_FILE, 'requested_action.encode("ascii") + request_octets).digest()', 'requested_action.encode("ascii")).digest()  # MUTATION', CHECK_ORACLES),
  plant("r15_python_the_digest_of_a_request_leaves_out_the_action", "the challenge covers the request but not the action: a proof made for one action is accepted for another",
        R15_PYTHON_FILE, 'b"\\x00" + struct.pack(">B", len(requested_action)) + requested_action.encode("ascii") + request_octets).digest()', 'b"\\x00" + request_octets).digest()  # MUTATION', CHECK_ORACLES),

  # ----- the form of a link and of a key (check 3 compares both languages with the oracle on 353 damaged chains and the named cases)
  plant("r15_python_a_link_may_have_unsorted_or_repeated_actions", "a link whose actions are not sorted and distinct is accepted: two spellings of one link",
        R15_PYTHON_FILE, '  if actions != sorted(set(actions)):\n    raise _refuse("link_malformed", "the permitted actions are sorted and distinct")\n', '  # MUTATION: the actions need not be sorted or distinct\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_link_may_permit_33_actions", "the limit of 32 actions of one link is 33",
        R15_PYTHON_FILE, 'MAXIMUM_ACTIONS_OF_ONE_LINK = 32\n', 'MAXIMUM_ACTIONS_OF_ONE_LINK = 33  # MUTATION\n', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_an_expiry_may_be_two_to_the_53", "an expiry that JavaScript cannot represent exactly is accepted",
        R15_PYTHON_FILE, 'MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991\n', 'MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740992  # MUTATION\n', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_an_expiry_may_be_a_boolean", "an expiry of true is accepted as 1 (a boolean is an integer in Python, not in JSON)",
        R15_PYTHON_FILE, ' and not isinstance(not_after, bool)', '', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_a_pass_on_flag_may_be_a_number", "may_be_passed_on of 1 or 7 is accepted as true",
        R15_PYTHON_FILE, '  if not isinstance(link["may_be_passed_on"], bool):\n', '  if False:  # MUTATION\n', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_a_signature_text_may_be_of_any_length", "the limit of 200 characters of a signature text is gone",
        R15_PYTHON_FILE, 'not (1 <= len(signature_text) <= 200)', 'not (1 <= len(signature_text))', {CHECK_CHAIN_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_a_signature_text_need_not_be_canonical_base64", "a signature spelled in a non-canonical way is accepted: one signature with several spellings",
        R15_PYTHON_FILE, '  return octets if base64.b64encode(octets).decode("ascii") == text else None\n', '  return octets  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_key_off_the_curve_is_accepted", "a delegate key that is no point of P-256 is accepted (invalid-curve hazard)",
        R15_PYTHON_FILE,
        '  try:\n    load_public_key_from_jwk({"kty": "EC", "crv": "P-256", "x": public_jwk["x"], "y": public_jwk["y"]})\n  except IssuerSignatureError as problem:\n'
        '    raise _refuse(reason_code_when_bad, "the public key is not a point on the curve P-256") from problem\n', '  # MUTATION: the point is not checked to lie on the curve\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_key_may_have_extra_members", "a JWK with members beyond kty, crv, x and y (a private member d, for one) is accepted",
        R15_PYTHON_FILE, 'if not isinstance(public_jwk, Mapping) or set(public_jwk.keys()) != _JWK_MEMBER_NAMES:', 'if not isinstance(public_jwk, Mapping):  # MUTATION', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_curve_name_is_not_compared", "a JWK that names another curve but holds P-256 coordinates is accepted",
        R15_PYTHON_FILE, 'if public_jwk["kty"] != "EC" or public_jwk["crv"] != "P-256":', 'if public_jwk["kty"] != "EC":  # MUTATION', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_coordinate_need_not_be_canonical", "a coordinate with stray padding bits is accepted: one key with several spellings, so one party with several identities",
        R15_PYTHON_FILE,
        '    if base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=") != text:\n      raise _refuse(reason_code_when_bad, "a coordinate is not in canonical base64url form")\n', '    pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),

  # ----- the checks of a chain, one by one (the named cases and the damaged chains of check 3; the honest chain of check 2)
  plant("r15_python_a_chain_of_any_depth_is_accepted", "the maximum depth of a chain is not enforced",
        R15_PYTHON_FILE, '    if len(chain) > self.maximum_chain_depth:\n      return "chain_too_deep"\n', '    # MUTATION: no limit of depth\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_depth_limit_is_one_too_small", "a chain of exactly the maximum depth is refused",
        R15_PYTHON_FILE, 'if len(chain) > self.maximum_chain_depth:', 'if len(chain) >= self.maximum_chain_depth:  # MUTATION', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_chain_of_another_authority_is_accepted", "a chain that starts at a key that is not the authority's is accepted: anyone can create a delegation",
        R15_PYTHON_FILE, '    if delegator_key_octets[0] != self._authority_key_octets:\n      return "chain_of_another_authority"\n', '    # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_link_need_not_follow_the_previous_one", "a link whose delegator is not the delegate of the link before it is accepted: links of different chains can be spliced",
        R15_PYTHON_FILE, '      if delegator_key_octets[position] != delegate_key_octets[position - 1]:\n        return "link_does_not_follow_the_previous_one"\n', '      pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_link_that_may_not_be_passed_on_is_passed_on", "a delegate that was not allowed to pass a link on can extend the chain",
        R15_PYTHON_FILE, '      if not links[position]["may_be_passed_on"]:\n        return "link_may_not_be_passed_on"\n', '      pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_last_link_must_also_be_passable", "the last link of a chain is also required to be passable: no honest chain can end",
        R15_PYTHON_FILE, '    for position in range(len(links) - 1):\n', '    for position in range(len(links)):  # MUTATION\n', CHECK_HONEST_FLOW),
  plant("r15_python_a_link_signature_is_not_verified", "a link whose signature does not verify is accepted: anyone can write a delegation",
        R15_PYTHON_FILE, '      if not _signature_of_this_link_verifies(link):\n        return "link_signature_invalid"\n', '      pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_only_the_first_signature_of_a_chain_is_verified", "the signatures of the links after the first are not verified",
        R15_PYTHON_FILE, '    for link in links:\n      if not _signature_of_this_link_verifies(link):\n', '    for link in links[:1]:  # MUTATION\n      if not _signature_of_this_link_verifies(link):\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_link_signature_is_verified_under_the_delegate_key", "the signature of a link is checked under the key of the delegate instead of the delegator: no honest link verifies",
        R15_PYTHON_FILE, 'load_public_key_from_jwk(link["delegator_public_jwk"]).verify(signature_octets, compute_the_signed_octets_of_a_link(link), ec.ECDSA(hashes.SHA256()))',
        'load_public_key_from_jwk(link["delegate_public_jwk"]).verify(signature_octets, compute_the_signed_octets_of_a_link(link), ec.ECDSA(hashes.SHA256()))  # MUTATION', CHECK_HONEST_FLOW),
  plant("r15_python_a_signature_that_fails_is_taken_as_valid", "the verification of a link signature that fails is answered with true",
        R15_PYTHON_FILE, '  except (InvalidSignature, IssuerSignatureError, ValueError, TypeError, DelegationRefused):\n    return False\n', '  except (InvalidSignature, IssuerSignatureError, ValueError, TypeError, DelegationRefused):\n    return True  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_an_expired_link_is_accepted_on_its_last_second", "a link is refused as expired on the very second that it expires (off by one)",
        R15_PYTHON_FILE, '      if current_time > link["not_after_unix_seconds"]:\n', '      if current_time >= link["not_after_unix_seconds"]:  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_expiry_comparison_is_the_wrong_way_round", "a link is refused as expired before its expiry",
        R15_PYTHON_FILE, '      if current_time > link["not_after_unix_seconds"]:\n', '      if current_time < link["not_after_unix_seconds"]:  # MUTATION\n', CHECK_HONEST_FLOW),
  plant("r15_python_only_the_last_link_is_checked_for_expiry", "a chain whose middle link has expired is accepted",
        R15_PYTHON_FILE, '    for link in links:\n      if current_time > link["not_after_unix_seconds"]:\n', '    for link in links[-1:]:  # MUTATION\n      if current_time > link["not_after_unix_seconds"]:\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_a_revoked_link_is_accepted", "a revoked link still opens a chain",
        R15_PYTHON_FILE, '      if link["serial_hexadecimal"] in revoked_serials:\n        return "link_revoked"\n', '      pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_actions_of_the_links_are_united_not_intersected", "a chain permits what ANY link permits instead of what EVERY link permits: a delegate can widen its authority",
        R15_PYTHON_FILE, '      permitted_by_every_link &= set(link["permitted_actions"])\n', '      permitted_by_every_link |= set(link["permitted_actions"])  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_action_is_not_checked_against_the_links", "a chain is valid for any action",
        R15_PYTHON_FILE, '    if requested_action not in permitted_by_every_link:\n      return "action_not_permitted"\n', '    pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_an_empty_chain_is_not_refused", "a chain without a link is not refused with its own reason",
        R15_PYTHON_FILE, 'if not isinstance(chain, (list, tuple)) or len(chain) == 0:', 'if not isinstance(chain, (list, tuple)):  # MUTATION', CHECK_CHAIN_REFUSALS),

  # ----- the enrolment: the order of the checks, the signature of the request, the entry
  plant("r15_python_the_signature_of_an_enrolment_is_not_verified", "a request that is not signed by the key of the last link enrols: anyone who knows a chain can enrol an entry",
        R15_PYTHON_FILE, '      load_public_key_from_jwk(chain[-1]["delegate_public_jwk"]).verify(signature_octets, message_octets, ec.ECDSA(hashes.SHA256()))\n', '      pass  # MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_python_the_signature_of_an_enrolment_is_checked_under_the_authority_key", "the request signature is checked under the first delegator instead of the last delegate: no honest request enrols",
        R15_PYTHON_FILE, 'load_public_key_from_jwk(chain[-1]["delegate_public_jwk"]).verify(signature_octets, message_octets', 'load_public_key_from_jwk(chain[0]["delegator_public_jwk"]).verify(signature_octets, message_octets', CHECK_HONEST_FLOW),
  plant("r15_python_the_entry_zero_is_enrolled", "the value zero (which marks a removed position) can be enrolled as an entry",
        R15_PYTHON_FILE, '      if entry == 0:\n        return EnrolmentVerdict(False, "enrolment_malformed", None)\n', '      pass  # MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_python_an_entry_may_be_enrolled_twice", "the same entry occupies several positions of a list",
        R15_PYTHON_FILE,
        '      if any(position is not None and position.entry == entry for position in capability_list.positions):\n        return EnrolmentVerdict(False, "entry_already_on_the_list", None)\n', '      pass  # MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_python_the_chain_of_an_enrolment_is_not_checked", "a request enrols without its chain being checked",
        R15_PYTHON_FILE,
        '    reason_of_the_chain = self.check_a_chain(chain, enrolment_request["requested_action"], current_time)\n    if reason_of_the_chain is not None:\n      return EnrolmentVerdict(False, reason_of_the_chain, None)\n',
        '    pass  # MUTATION\n', CHECK_ENROLMENT_REQUEST),
  plant("r15_python_the_signature_of_an_enrolment_is_judged_before_the_chain", "a request with a bad chain and a bad signature is refused for its signature: the chain, the thing that matters, is not named",
        R15_PYTHON_FILE,
        '    reason_of_the_chain = self.check_a_chain(chain, enrolment_request["requested_action"], current_time)\n    if reason_of_the_chain is not None:\n      return EnrolmentVerdict(False, reason_of_the_chain, None)\n',
        '    pass  # MUTATION: judged after the signature\n', CHECK_ENROLMENT_REQUEST,
        additional_replacements_in_the_same_file=(('    action = enrolment_request["requested_action"]\n    with self._lock:\n',
                                                   '    reason_of_the_chain = self.check_a_chain(chain, enrolment_request["requested_action"], current_time)\n    if reason_of_the_chain is not None:\n'
                                                   '      return EnrolmentVerdict(False, reason_of_the_chain, None)\n    action = enrolment_request["requested_action"]\n    with self._lock:\n'),)),
  plant("r15_python_the_entry_zero_is_judged_after_the_signature", "a request with the entry zero and a bad signature is refused for its signature: the malformed request is not named",
        R15_PYTHON_FILE, '      if entry == 0:\n        return EnrolmentVerdict(False, "enrolment_malformed", None)\n', '      pass  # MUTATION: judged after the signature\n', CHECK_ENROLMENT_REQUEST,
        additional_replacements_in_the_same_file=(('      load_public_key_from_jwk(chain[-1]["delegate_public_jwk"]).verify(signature_octets, message_octets, ec.ECDSA(hashes.SHA256()))\n',
                                                   '      load_public_key_from_jwk(chain[-1]["delegate_public_jwk"]).verify(signature_octets, message_octets, ec.ECDSA(hashes.SHA256()))\n'
                                                   '      if entry == 0:\n        return EnrolmentVerdict(False, "enrolment_malformed", None)\n'),)),
  plant("r15_python_the_form_of_an_enrolment_request_is_not_checked", "a request with extra or missing members is not refused as malformed",
        R15_PYTHON_FILE, 'if not isinstance(enrolment_request, Mapping) or set(enrolment_request.keys()) != {"chain", "requested_action", "list_entry_wire_text", "signature_der_base64"}:',
        'if not isinstance(enrolment_request, Mapping):  # MUTATION', CHECK_ENROLMENT_REQUEST),
  plant("r15_python_a_request_without_a_chain_is_not_refused_by_the_delegate_side", "making a request with an empty chain is not refused (the delegate side)",
        R15_PYTHON_FILE, '  if not chain:\n    raise _refuse("chain_empty", "a chain has at least one link")\n', '  pass  # MUTATION\n', CHECK_LIMITS_AND_NOTHING_PRIVATE),
  plant("r15_python_a_private_key_of_another_curve_is_accepted", "a delegate key of another curve (P-384) is accepted for signing a request",
        R15_PYTHON_FILE, 'if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):', 'if not isinstance(private_key, ec.EllipticCurvePrivateKey):  # MUTATION', CHECK_LIMITS_AND_NOTHING_PRIVATE),
  plant("r15_python_the_depth_of_a_registrar_may_be_zero_or_seventeen", "the limits of the maximum depth of a chain (1 to 16) are 0 to 17",
        R15_PYTHON_FILE, '1 <= maximum_chain_depth <= 16', '0 <= maximum_chain_depth <= 17', CHECK_LIMITS_AND_NOTHING_PRIVATE),

  # ----- the lists, the versions, the roots, revocation and the sweep
  plant("r15_python_the_list_name_is_not_the_one_of_the_action", "the capability list of an action has another name: roots and lists of different actions are told apart by another rule than the one in the specification",
        R15_PYTHON_FILE, "    return f\"capability-{_require_a_well_formed_action_name(action, 'action_malformed')}\"\n", "    return f\"capabilities-{_require_a_well_formed_action_name(action, 'action_malformed')}\"  # MUTATION\n",
        {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_python_a_new_version_does_not_count_up", "every published list has version 1: an older list cannot be told from a newer one",
        R15_PYTHON_FILE, '    capability_list.version += 1\n', '    capability_list.version = 1  # MUTATION\n', {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_python_the_root_is_issued_at_the_wall_clock", "the time of a signed root is the machine's clock, not the registrar's time of the change",
        R15_PYTHON_FILE, 'published_list.number_of_live_entries, now_unix_seconds, CAPABILITY_LIST_TREE_DEPTH, tree.root)', 'published_list.number_of_live_entries, int(time.time()), CAPABILITY_LIST_TREE_DEPTH, tree.root)  # MUTATION',
        {CHECK_HONEST_FLOW, CHECK_ENROLMENT_REQUEST}),
  plant("r15_python_the_entry_count_counts_removed_positions", "a signed root that counts removed positions as live entries: the service's minimum list size is met by a list of mostly removed entries",
        R15_PYTHON_FILE, 'published_list.list_version, published_list.number_of_live_entries, now_unix_seconds,', 'published_list.list_version, len(capability_list.positions), now_unix_seconds,', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_a_removed_position_is_dropped_not_zeroed", "a removal shifts every later entry to another position: the paths of everyone else change",
        R15_PYTHON_FILE, '[0 if position is None else position.entry for position in capability_list.positions]', '[position.entry for position in capability_list.positions if position is not None]', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_the_registrar_hands_out_its_own_signed_root_record", "the signed root record that the registrar hands out is its own: a caller that changes it changes what the registrar publishes next",
        R15_PYTHON_FILE, 'return capability_list.published_list_text, dict(capability_list.signed_root_record)', 'return capability_list.published_list_text, capability_list.signed_root_record  # MUTATION', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_the_registrar_enrols_without_its_lock", "the registrar looks for the entry, appends it and publishes the next version without its lock: two enrolments that arrive together can both pass the test for a duplicate (an entry twice), or publish a list that lacks an entry that was enrolled",
        R15_PYTHON_FILE,
        '    with self._lock:\n'
        '      capability_list = self._capability_lists_by_action.setdefault(action, _CapabilityList())\n'
        '      if any(position is not None and position.entry == entry for position in capability_list.positions):\n'
        '        return EnrolmentVerdict(False, "entry_already_on_the_list", None)\n'
        '      capability_list.positions.append(_EntryOfACapabilityList(\n'
        '        entry, tuple(link["serial_hexadecimal"] for link in chain), min(link["not_after_unix_seconds"] for link in chain)))\n'
        '      self._publish_the_next_version_of_a_list(action, capability_list, current_time)\n'
        '      return EnrolmentVerdict(True, None, capability_list.version)\n',
        '    capability_list = self._capability_lists_by_action.setdefault(action, _CapabilityList())  # MUTATION: no lock\n'
        '    if any(position is not None and position.entry == entry for position in capability_list.positions):\n'
        '      return EnrolmentVerdict(False, "entry_already_on_the_list", None)\n'
        '    capability_list.positions.append(_EntryOfACapabilityList(\n'
        '      entry, tuple(link["serial_hexadecimal"] for link in chain), min(link["not_after_unix_seconds"] for link in chain)))\n'
        '    self._publish_the_next_version_of_a_list(action, capability_list, current_time)\n'
        '    return EnrolmentVerdict(True, None, capability_list.version)\n', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_revoking_a_link_removes_nobody", "a revoked link keeps its delegates on the capability list",
        R15_PYTHON_FILE, 'return self._remove_entries_where(lambda held: serial_hexadecimal in held.serials_of_the_chain_hexadecimal, current_time)', 'return 0  # MUTATION', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_revoking_a_link_removes_only_the_entries_whose_last_link_it_is", "revoking a link in the middle of a chain keeps the delegate on the list",
        R15_PYTHON_FILE, 'lambda held: serial_hexadecimal in held.serials_of_the_chain_hexadecimal, current_time)', 'lambda held: serial_hexadecimal == held.serials_of_the_chain_hexadecimal[-1], current_time)  # MUTATION', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_a_revoked_serial_is_not_remembered", "a revoked link is refused only for the delegates that were enrolled when it was revoked: a new chain with it is accepted",
        R15_PYTHON_FILE, '      self._revoked_serials_hexadecimal.add(serial_hexadecimal)\n', '      pass  # MUTATION\n', CHECK_CHAIN_REFUSALS),
  plant("r15_python_the_sweep_removes_a_delegate_on_the_last_second_of_its_link", "the sweep removes a delegate one second early",
        R15_PYTHON_FILE, 'lambda held: current_time > held.earliest_expiry_of_the_chain_unix_seconds', 'lambda held: current_time >= held.earliest_expiry_of_the_chain_unix_seconds', CHECK_REVOCATION_EXPIRY_AND_VERSIONS),
  plant("r15_python_the_sweep_goes_by_the_latest_expiry_of_the_chain", "a delegate whose chain has an expired link stays on the list until the longest-lived link ends",
        R15_PYTHON_FILE, 'min(link["not_after_unix_seconds"] for link in chain)', 'max(link["not_after_unix_seconds"] for link in chain)', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_python_the_sweep_goes_by_the_first_link_of_the_chain", "a delegate whose later link has expired stays on the list while the first link lives",
        R15_PYTHON_FILE, 'min(link["not_after_unix_seconds"] for link in chain)', 'chain[0]["not_after_unix_seconds"]', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_python_the_sweep_goes_by_the_last_link_of_the_chain", "a delegate whose first link has expired stays on the list while the last link lives",
        R15_PYTHON_FILE, 'min(link["not_after_unix_seconds"] for link in chain)', 'chain[-1]["not_after_unix_seconds"]', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_python_the_registrar_uses_the_machine_clock_when_it_is_given_a_time", "a time that the caller gives is ignored: every check and every signed root uses the machine's clock",
        R15_PYTHON_FILE, '    return int(self._clock()) if now_unix_seconds is None else now_unix_seconds\n', '    return int(self._clock())  # MUTATION\n', CHECK_HONEST_FLOW),
  plant("r15_python_the_description_of_the_registrar_shows_its_signing_seed", "the printed form of the registrar shows the key that signs its lists",
        R15_PYTHON_FILE, 'revoked_links={len(self._revoked_serials_hexadecimal)})"\n', 'revoked_links={len(self._revoked_serials_hexadecimal)}, seed={self._signing_seed_hexadecimal})"  # MUTATION\n', CHECK_LIMITS_AND_NOTHING_PRIVATE),

  # ----- the service's side
  plant("r15_python_the_service_does_not_filter_the_roots_by_the_action", "a service that offers several actions accepts a proof for the list of one action as a proof for another (cross-action escalation, found by gate C7.7)",
        R15_PYTHON_FILE,
        '  if isinstance(trusted_signed_list_roots, (list, tuple)) and all(isinstance(item, TrustedSignedListRoot) for item in trusted_signed_list_roots):\n'
        '    # the requested action is well formed here (the challenge above was made); anything else that is passed in is left for the R2 check to refuse (roots_not_verified)\n'
        '    list_name_of_the_requested_action = DelegationRegistrar.get_the_list_name_of_an_action(requested_action)\n'
        '    trusted_signed_list_roots = [item for item in trusted_signed_list_roots if item.list_name == list_name_of_the_requested_action]\n', '  pass  # MUTATION\n', CHECK_SERVICE_SIDE),
  plant("r15_python_the_service_believes_the_challenge_of_the_presentation", "the service compares the proof with the challenge that the presentation names, not with the one it made: a proof for any request is accepted",
        R15_PYTHON_FILE, '    presentation=presentation, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots, minimum_list_size=minimum_list_size,\n',
        '    presentation=presentation, expected_challenge=(presentation["challenge"] if isinstance(presentation, dict) and "challenge" in presentation else expected_challenge),\n'
        '    trusted_signed_list_roots=trusted_signed_list_roots, minimum_list_size=minimum_list_size,  # MUTATION\n', CHECK_SERVICE_SIDE),
  plant("r15_python_the_minimum_list_size_is_not_passed_to_the_check", "the service's minimum list size is not enforced (the default of the recipe applies)",
        R15_PYTHON_FILE, 'trusted_signed_list_roots=trusted_signed_list_roots, minimum_list_size=minimum_list_size,\n', 'trusted_signed_list_roots=trusted_signed_list_roots,  # MUTATION\n', {CHECK_SERVICE_SIDE, CHECK_WHAT_IT_DOES_NOT_DO}),
  plant("r15_python_the_challenge_registry_of_the_service_is_not_passed_to_the_check", "the service's own memory of used challenges is not used (a process-wide one applies): replays at one service are judged by another service's memory",
        R15_PYTHON_FILE, 'challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,', 'now_unix_seconds=now_unix_seconds,', CHECK_SERVICE_SIDE),
  plant("r15_python_the_clock_of_the_service_is_not_passed_to_the_check", "the service's clock is ignored: roots are judged by the machine's time",
        R15_PYTHON_FILE, 'now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)', 'groth16_verification_engine=groth16_verification_engine)  # MUTATION', {CHECK_HONEST_FLOW, CHECK_SERVICE_SIDE}),
  plant("r15_python_a_proof_that_the_check_refused_is_accepted", "the service accepts what the membership check refused",
        R15_PYTHON_FILE, '  if not result.is_valid:\n    return DelegatedRequestVerdict(False, result.reason_for_rejection)\n', '  if False:  # MUTATION\n    return DelegatedRequestVerdict(False, result.reason_for_rejection)\n', CHECK_SERVICE_SIDE),
  plant("r15_python_the_reason_of_a_refusal_is_not_passed_on", "every refusal of the service says the same word",
        R15_PYTHON_FILE, 'return DelegatedRequestVerdict(False, result.reason_for_rejection)', 'return DelegatedRequestVerdict(False, "refused")  # MUTATION', CHECK_SERVICE_SIDE),
  plant("r15_python_an_empty_request_is_accepted", "a request without any text is covered by a challenge",
        R15_PYTHON_FILE, 'if not isinstance(request_text, str) or not request_text:', 'if not isinstance(request_text, str):  # MUTATION', CHECK_SERVICE_SIDE),
  plant("r15_python_the_limit_of_a_request_is_one_too_large", "a request of 4097 octets is accepted",
        R15_PYTHON_FILE, 'MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4096\n', 'MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4097  # MUTATION\n', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_the_limit_of_a_request_counts_characters", "the limit of 4096 octets is applied to characters: a request of 1366 euro signs (4098 octets) is accepted",
        R15_PYTHON_FILE, 'if len(request_octets) > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT:', 'if len(request_text) > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT:  # MUTATION', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_a_lone_surrogate_in_a_request_is_accepted", "a request that is not well-formed Unicode is encoded with a private rule: the two languages sign different octets",
        R15_PYTHON_FILE, '    request_octets = request_text.encode("utf-8")\n', '    request_octets = request_text.encode("utf-8", errors="surrogatepass")  # MUTATION\n', {CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_the_default_minimum_list_size_of_the_service_is_one", "a service that was not given a minimum accepts a list of any size",
        R15_PYTHON_FILE, 'minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None', 'minimum_list_size: int = 1, challenge_registry: Any = None', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_python_the_default_minimum_list_size_of_the_delegate_is_one", "a delegate that was not given a minimum proves membership of a list of any size",
        R15_PYTHON_FILE, 'minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,\n                                                    now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:',
        'minimum_list_size: int = 1,\n                                                    now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:  # MUTATION', CHECK_WHAT_IT_DOES_NOT_DO),
  plant("r15_python_the_delegate_trusts_no_publisher_key", "the delegate side trusts no list publisher: no honest presentation can be made",
        R15_PYTHON_FILE, 'trusted_publisher_public_keys_hexadecimal=[list_publisher_public_key_hexadecimal],', 'trusted_publisher_public_keys_hexadecimal=[],  # MUTATION', CHECK_HONEST_FLOW),
  plant("r15_python_the_delegate_ignores_the_minimum_list_size_it_is_given", "a delegate that was told to refuse small lists proves membership of one",
        R15_PYTHON_FILE, 'challenge=make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text), minimum_list_size=minimum_list_size,\n',
        'challenge=make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text),  # MUTATION\n', CHECK_WHAT_IT_DOES_NOT_DO),

  # ----- the patterns of an action name and of a serial (the form of what the registrar and the service accept)
  plant("r15_python_an_action_may_have_41_characters", "the limit of 40 characters of an action name is 41",
        R15_PYTHON_FILE, '_ACTION_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,40}\\Z")\n', '_ACTION_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,41}\\Z")\n',
        {CHECK_CHAIN_REFUSALS, CHECK_ENROLMENT_REQUEST, CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_an_action_may_have_capital_letters", "an action name may hold capital letters: two spellings of one action",
        R15_PYTHON_FILE, '_ACTION_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,40}\\Z")\n', '_ACTION_NAME_PATTERN = re.compile(r"[a-zA-Z0-9-]{1,40}\\Z")\n',
        {CHECK_CHAIN_REFUSALS, CHECK_ENROLMENT_REQUEST, CHECK_SERVICE_SIDE, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r15_python_a_serial_may_end_in_a_line_feed", "a serial of 32 digits and a line feed is accepted (the pattern ends with $ instead of the end of the text)",
        R15_PYTHON_FILE, '_SERIAL_PATTERN = re.compile(r"[0-9a-f]{32}\\Z")\n', '_SERIAL_PATTERN = re.compile(r"[0-9a-f]{32}$")\n', {CHECK_CHAIN_REFUSALS, CHECK_REVOCATION_EXPIRY_AND_VERSIONS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
]
