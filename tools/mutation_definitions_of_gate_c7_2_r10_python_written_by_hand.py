"""The defects planted in the Python R10 recipe BY HAND, to see whether gate C7.2 has teeth (the method and the machinery are described in tools/mutation_checks_of_the_phase_2_gates.py).

The generated list of this gate (tools/mutation_definitions_of_gate_c7_2_r10_python.py) changes one operator of one line at a time. It cannot plant what is not an operator: a constant that is given another
value, a statement that is moved out of a lock, an argument that is replaced, a call that is dropped. Those are written here, one for each thing that the code of R10 decides and that no scan finds. The
number of the check in which the gate must fail is TYPED, from a reading of the code; a run that is caught in another check prints that check and the person decides which of the two is wrong.

The checks of gate C7.2: 1 the linked library is named; 2 the issuance bound to an AIRS presentation; 3 the issuance refusals; 4 one subject behind two credentials (honest, mixture, one slot);
5 nothing private; 6 the lender limit shown; 7 negative controls; 8 the refusals that the module passes on, the limits of the issuer, the race of two requests of one agent.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

R10_PYTHON_FILE = "recipes/r10-same-subject/python/same_subject.py"

THE_ISSUANCE_BLOCK_UNDER_THE_LOCK = (
  '    with self._lock:\n'
  '      if nickname in self._nicknames_that_received_a_credential:\n'
  '        return IssuanceVerdict(False, "credential_already_issued_to_this_agent", None, nickname)\n'
  '      try:\n'
  '        credential_text = self._issuer.issue_a_credential(credential_offer_text=offer_text, credential_request_text=credential_request_text, attribute_raw_values=dict(attribute_raw_values))\n'
  '      except CredentialLibraryRefused as problem:\n'
  '        return IssuanceVerdict(False, "credential_request_refused_by_the_library:" + problem.reason_code, None, nickname)\n'
  '      self._nicknames_that_received_a_credential.add(nickname)\n'
  '    return IssuanceVerdict(True, None, credential_text, nickname)\n')

MUTATIONS: List[Mutation] = [
  plant('r10_python_by_hand_the_issuance_is_made_outside_the_lock_so_that_two_requests_of_one_nickname_can_both_be_issued',
        'the check of the nickname, the issuance and the record of the nickname are three steps with the lock held only around the check and the record (two requests of one agent that arrive together are both issued)',
        R10_PYTHON_FILE, THE_ISSUANCE_BLOCK_UNDER_THE_LOCK,
        '    with self._lock:\n'
        '      if nickname in self._nicknames_that_received_a_credential:\n'
        '        return IssuanceVerdict(False, "credential_already_issued_to_this_agent", None, nickname)\n'
        '    try:\n'
        '      credential_text = self._issuer.issue_a_credential(credential_offer_text=offer_text, credential_request_text=credential_request_text, attribute_raw_values=dict(attribute_raw_values))\n'
        '    except CredentialLibraryRefused as problem:\n'
        '      return IssuanceVerdict(False, "credential_request_refused_by_the_library:" + problem.reason_code, None, nickname)\n'
        '    with self._lock:\n'
        '      self._nicknames_that_received_a_credential.add(nickname)\n'
        '    return IssuanceVerdict(True, None, credential_text, nickname)  # MUTATION\n', 8),
  plant('r10_python_by_hand_the_nickname_is_recorded_before_the_library_is_asked_to_issue',
        'the nickname is recorded before the library is asked to issue, so that a request that the library refuses uses up the right of the agent',
        R10_PYTHON_FILE, THE_ISSUANCE_BLOCK_UNDER_THE_LOCK,
        '    with self._lock:\n'
        '      if nickname in self._nicknames_that_received_a_credential:\n'
        '        return IssuanceVerdict(False, "credential_already_issued_to_this_agent", None, nickname)\n'
        '      self._nicknames_that_received_a_credential.add(nickname)  # MUTATION\n'
        '      try:\n'
        '        credential_text = self._issuer.issue_a_credential(credential_offer_text=offer_text, credential_request_text=credential_request_text, attribute_raw_values=dict(attribute_raw_values))\n'
        '      except CredentialLibraryRefused as problem:\n'
        '        return IssuanceVerdict(False, "credential_request_refused_by_the_library:" + problem.reason_code, None, nickname)\n'
        '    return IssuanceVerdict(True, None, credential_text, nickname)\n', 3),
  plant('r10_python_by_hand_an_offer_is_not_spent_by_its_first_use',
        'the issuer reads the unspent offer of a fresh challenge and does not remove it (`get` for `pop`): an offer can be used again and again',
        R10_PYTHON_FILE, 'offer_text = self._unspent_offers_by_fresh_challenge.pop(fresh_challenge_wire_text, None) if isinstance(fresh_challenge_wire_text, str) else None',
        'offer_text = self._unspent_offers_by_fresh_challenge.get(fresh_challenge_wire_text, None) if isinstance(fresh_challenge_wire_text, str) else None  # MUTATION', 3),
  plant('r10_python_by_hand_the_wallet_function_does_not_check_that_the_requirement_has_two_slots',
        'the call `_require_exactly_two_slots(requirement)` of the wallet function is dropped (a requirement of one or three credentials is made into a presentation)',
        R10_PYTHON_FILE, '  _require_exactly_two_slots(requirement)\n  try:\n    return HIDDEN_QUALIFICATION_RECIPE.create_a_hidden_qualification_presentation(', '  try:\n    return HIDDEN_QUALIFICATION_RECIPE.create_a_hidden_qualification_presentation(', 4),
  plant('r10_python_by_hand_the_verifier_function_does_not_check_that_the_requirement_has_two_slots',
        'the call `_require_exactly_two_slots(requirement)` of the verifier function is dropped (a presentation is verified against a requirement of one or three credentials)',
        R10_PYTHON_FILE, '  _require_exactly_two_slots(requirement)\n  return HIDDEN_QUALIFICATION_RECIPE.verify_a_hidden_qualification_presentation(', '  return HIDDEN_QUALIFICATION_RECIPE.verify_a_hidden_qualification_presentation(', 4),
  plant('r10_python_by_hand_the_requirement_of_two_credentials_is_not_checked_by_r9',
        'the call that makes R9 check the requirement is dropped (two slots that trust one credential definition, or a maximum age of zero, make a requirement)',
        R10_PYTHON_FILE, '  HIDDEN_QUALIFICATION_RECIPE.check_the_qualification_requirement_or_refuse(requirement)\n  return requirement\n', '  return requirement\n', 7),
  plant('r10_python_by_hand_the_origin_of_the_issuer_is_not_checked',
        'the call `canonicalize_origin_text(issuer_origin)` of the constructor of the issuer is dropped (an issuer is made for a text that is not an origin)',
        R10_PYTHON_FILE, '    canonicalize_origin_text(issuer_origin)\n    self._issuer = issuer\n', '    self._issuer = issuer\n', 8),
  plant('r10_python_by_hand_the_text_of_an_issuer_shows_the_issuer_object',
        'the text of the issuer gate shows the issuer object that it holds (an object that can hold keys and tails files)',
        R10_PYTHON_FILE, 'credentials_issued={len(self._nicknames_that_received_a_credential)})"', 'credentials_issued={len(self._nicknames_that_received_a_credential)}, issuer={self._issuer!r})"', 8),
  plant('r10_python_by_hand_the_wallet_function_loses_the_reason_code_of_r1',
        'the refusal of the wallet for a presentation of R1 that cannot be made does not carry the reason code of R1 (it carries a code of its own)',
        R10_PYTHON_FILE, 'raise _refuse(problem.reason_code, "the AIRS presentation cannot be made: " + problem.reason_code) from problem',
        'raise _refuse("presentation_cannot_be_made", "the AIRS presentation cannot be made: " + problem.reason_code) from problem', 3),
  plant('r10_python_by_hand_the_wallet_function_loses_the_message_of_r9',
        'the refusal of the wallet function that is made of a refusal of R9 does not carry the message of R9',
        R10_PYTHON_FILE, '  except HIDDEN_QUALIFICATION_RECIPE.HiddenQualificationRefused as problem:\n    raise _refuse(problem.reason_code, problem.safe_message) from problem\n',
        '  except HIDDEN_QUALIFICATION_RECIPE.HiddenQualificationRefused as problem:\n    raise _refuse(problem.reason_code, "the wallet refused") from problem  # MUTATION\n', 8),
  plant('r10_python_by_hand_the_challenge_covers_only_the_first_ten_octets_of_the_request',
        'the challenge of the R1 presentation covers the first ten octets of the request and not the whole request (a presentation covers every request that begins like it)',
        R10_PYTHON_FILE, 'hashlib.sha256(octets_of_the_request).digest())', 'hashlib.sha256(octets_of_the_request[:10]).digest())', 2),
  plant('r10_python_by_hand_the_challenge_does_not_cover_the_nonce_of_the_offer',
        'the challenge of the R1 presentation does not cover the nonce of the offer (a presentation made for one offer is good for every offer)',
        R10_PYTHON_FILE, 'hashlib.sha256(offer_nonce_text.encode("ascii")).digest()', 'hashlib.sha256(b"").digest()', 2),
  plant('r10_python_by_hand_the_label_of_the_message_of_an_issuance_is_changed',
        'the label that begins the message of an issuance is not the one of the specification of this repository',
        R10_PYTHON_FILE, 'MESSAGE_LABEL_OCTETS_OF_AN_ISSUANCE = b"issuance\\x00"', 'MESSAGE_LABEL_OCTETS_OF_AN_ISSUANCE = b"issuance"', 2),
  plant('r10_python_by_hand_the_name_of_the_composition_of_an_issuance_is_changed',
        'the name of the composition that is given to the derivation of the challenge is not `credential-issuance`',
        R10_PYTHON_FILE, 'COMPOSITION_NAME_FOR_CREDENTIAL_ISSUANCE = "credential-issuance"', 'COMPOSITION_NAME_FOR_CREDENTIAL_ISSUANCE = "credential-issuance-2"', 2),
  plant('r10_python_by_hand_the_period_of_the_nickname_of_an_issuance_is_changed',
        'the period that is given by default to the nickname of an issuance is another one (the nickname that an issuer records is not the nickname that a wallet of the specification makes)',
        R10_PYTHON_FILE, 'DEFAULT_NICKNAME_PERIOD_OF_AN_ISSUANCE = "credential-issuance"', 'DEFAULT_NICKNAME_PERIOD_OF_AN_ISSUANCE = "credential-issuance-2"', 3),
  plant('r10_python_by_hand_the_limit_of_a_request_is_one_octet_less',
        'the limit of the text of a credential request is 39999 octets and not 40000',
        R10_PYTHON_FILE, 'MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT = 40000', 'MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT = 39999', 8),
  plant('r10_python_by_hand_the_limit_of_a_request_is_one_octet_more',
        'the limit of the text of a credential request is 40001 octets and not 40000',
        R10_PYTHON_FILE, 'MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT = 40000', 'MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT = 40001', 8),
]
