"""The defects planted in the Python R9 recipe BY HAND, to see whether gate C7.1 has teeth (the method and the machinery are described in tools/mutation_checks_of_the_phase_2_gates.py).

The generated list of this gate (tools/mutation_definitions_of_gate_c7_1_r9_python.py) changes one operator of one line at a time. It cannot plant what is not an operator: a lock that is taken away, a copy
that is not made, a call that does nothing. Those are written here.

Why they were written (2026-12-17): the calibration of gate C7.3 showed that a gate which copies what a library hands out cannot see that the library keeps or hands out its own objects (ENVIRONMENT T49 (ag)),
and that a documented claim "Thread-safe" needs a row that holds one call inside the lock (T49 (ae)). Reading the module of R9 for both showed that gate C7.1 never called
`HiddenQualificationVerifier.replace_the_issuer_public_records` (a documented capability: "the issuer records can be replaced when an issuer publishes a new status list"), that no row changed a list
after a verifier had been given it, and that no row held a call inside the lock of the verifier. Rows were added to check 5 of the gate (the verifier object) and these mutants were planted against them.

The number of the check in which the gate must fail is TYPED (check 5 holds the new rows); a run that is caught in another check prints that check and the person decides which of the two is wrong.

Looked at and NOT planted (by reading the code; not measured): the locks of `issue_a_fresh_challenge_for_one_request` (one `set.add`), `replace_the_issuer_public_records` (one assignment) and
`get_the_issuer_public_records` (one read) each protect ONE operation on ONE attribute, which a thread cannot see half done in CPython, so taking them away changes nothing that a caller can see.
`entry["non_revoked"] = dict(non_revoked)` and `request = dict(body)` in the request builders: the request is written as a text (`_canonical_json_text`) before anything is returned to the caller of the
verifier, and `body` is a local of the function that is not used after the copy, so the copies cannot be told from the originals by a caller. NOT examined: the copies that the interface to the linked library makes
before a call (`dict(schemas_by_identifier_text)`, `list(revocation_status_list_texts)`, `dict(attribute_raw_values)`): whether the native library keeps or changes them was not read.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

R9_PYTHON_FILE = "recipes/r9-hidden-qualification/python/hidden_qualification.py"

CHECK_THE_VERIFIER_OBJECT = 5  # the checks of gate C7.1: 1 the linked library is named; 2 the honest cases; 3 the honest wallet refuses; 4 the cheating wallet; 5 the shape and the tie, and the verifier object

MUTATIONS: List[Mutation] = [
  plant('r9_python_by_hand_the_challenge_is_checked_and_spent_without_the_lock',
        'the verifier object looks up and removes the fresh challenge without its lock: two calls that arrive together with one challenge can both pass (a replayed challenge)',
        R9_PYTHON_FILE,
        '    with self._lock:\n'
        '      challenge_was_issued = isinstance(fresh_challenge_wire_text, str) and fresh_challenge_wire_text in self._outstanding_fresh_challenges\n'
        '      self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text)\n'
        '      records = self._issuer_public_records\n',
        '    challenge_was_issued = isinstance(fresh_challenge_wire_text, str) and fresh_challenge_wire_text in self._outstanding_fresh_challenges  # MUTATION: no lock\n'
        '    self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text)\n'
        '    records = self._issuer_public_records\n', CHECK_THE_VERIFIER_OBJECT),
  plant('r9_python_by_hand_the_verifier_keeps_the_list_of_records_that_it_was_given',
        'the constructor of the verifier holds the caller\'s own list of issuer records: a caller that changes the list afterwards changes what the verifier trusts',
        R9_PYTHON_FILE,
        '    self._issuer_public_records = tuple(issuer_public_records)\n'
        '    self._trusted_signed_list_roots = trusted_signed_list_roots\n',
        '    self._issuer_public_records = issuer_public_records  # MUTATION\n'
        '    self._trusted_signed_list_roots = trusted_signed_list_roots\n', CHECK_THE_VERIFIER_OBJECT),
  plant('r9_python_by_hand_the_replacement_keeps_the_list_of_records_that_it_was_given',
        'the replacement of the records holds the caller\'s own list: a caller that changes the list afterwards changes what the verifier trusts',
        R9_PYTHON_FILE,
        '    with self._lock:\n'
        '      self._issuer_public_records = tuple(issuer_public_records)\n',
        '    with self._lock:\n'
        '      self._issuer_public_records = issuer_public_records  # MUTATION\n', CHECK_THE_VERIFIER_OBJECT),
  plant('r9_python_by_hand_the_replacement_of_the_records_does_nothing',
        'the call that replaces the issuer records changes nothing: the verifier goes on judging with the status lists that it was built with',
        R9_PYTHON_FILE,
        '    with self._lock:\n'
        '      self._issuer_public_records = tuple(issuer_public_records)\n',
        '    with self._lock:\n'
        '      pass  # MUTATION\n', CHECK_THE_VERIFIER_OBJECT),
]
