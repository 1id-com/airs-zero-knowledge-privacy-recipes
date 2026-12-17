"""Meta-test of the Phase 3 gates C3.2, C3.3, C3.4 and C3.5 (recipe R4 "Speed Limit"): do they have teeth? (Methodology: a gate that has never been seen to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private
copy of the library and the checks of a gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation; a mutation that survives means the gate
cannot see that kind of defect and the gate must be strengthened (never the mutation weakened). The copy WITHOUT any mutation (the baseline) must pass first. The real project is never
touched. What is new here: a mutation may be two coordinated changes in one file (`additional_replacements_in_the_same_file`), and the mutations of the JavaScript library are included
(gate C3.4 compares the two languages, so a defect that lies in one language only is exactly what that gate exists to see).

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_3_gates.py --gate c3_2|c3_3|c3_4|c3_5 [--only NAME ...]
Writes evidence/phase_<gate>_gate_mutation_checks.json (only when every mutation of the gate was selected and all were caught as expected).
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Tuple

TOOLS_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
import mutation_checks_of_the_phase_2_gates as machinery  # noqa: E402  (the machinery of the phase 2 tool is reused as it is)

Mutation = machinery.Mutation
GateUnderMutationTesting = machinery.GateUnderMutationTesting

PYTHON_LIBRARY = "python/airs_zero_knowledge_privacy_recipes/"
JAVASCRIPT_LIBRARY = "javascript/src/"
PYTHON_TRIPWIRE_FILE = PYTHON_LIBRARY + "core/speed_limit_tickets_and_the_tripwire.py"
PYTHON_SEEN_TICKET_REGISTRY_FILE = PYTHON_LIBRARY + "core/speed_limit_seen_ticket_registries_of_the_relying_party.py"
PYTHON_HASH_USES_FILE = PYTHON_LIBRARY + "core/hash_uses_with_domain_separation_labels.py"
PYTHON_R4_PRESENTATIONS_FILE = PYTHON_LIBRARY + "presentations/speed_limit_presentations.py"
PYTHON_TICKET_BOOK_FILE = PYTHON_LIBRARY + "agent/speed_limit_ticket_books_that_reserve_each_place_before_proving.py"
PYTHON_PUBLISHER_CORE_FILE = PYTHON_LIBRARY + "publisher/list_publisher_core.py"
PYTHON_PUBLISHER_HTTP_FILE = PYTHON_LIBRARY + "publisher/list_publisher_wsgi_application.py"
JAVASCRIPT_TRIPWIRE_FILE = JAVASCRIPT_LIBRARY + "core/speed_limit_tickets_and_the_tripwire.mjs"
JAVASCRIPT_SEEN_TICKET_REGISTRY_FILE = JAVASCRIPT_LIBRARY + "core/speed_limit_seen_ticket_registries_of_the_relying_party.mjs"
JAVASCRIPT_CHALLENGE_REGISTRY_FILE = JAVASCRIPT_LIBRARY + "core/single_use_challenge_registry.mjs"
JAVASCRIPT_R4_PRESENTATIONS_FILE = JAVASCRIPT_LIBRARY + "presentations/speed_limit_presentations.mjs"
JAVASCRIPT_TICKET_BOOK_FILE = JAVASCRIPT_LIBRARY + "agent/speed_limit_ticket_books_that_reserve_each_place_before_proving.mjs"
PYTHON_COMMON_VERIFICATION_STEPS_FILE = PYTHON_LIBRARY + "presentations/common_presentation_verification_steps.py"
PYTHON_COMMON_OPTION_VALIDATION_FILE = PYTHON_LIBRARY + "presentations/list_membership_presentations.py"
JAVASCRIPT_COMMON_VERIFICATION_STEPS_FILE = JAVASCRIPT_LIBRARY + "presentations/common_presentation_verification_steps.mjs"
JAVASCRIPT_COMMON_OPTION_VALIDATION_FILE = JAVASCRIPT_LIBRARY + "presentations/list_membership_presentations.mjs"
PYTHON_R4_RECIPE_WRAPPER_FILE = "recipes/r4-speed-limit-numbered-tickets/python/speed_limit_numbered_tickets.py"
JAVASCRIPT_R4_RECIPE_WRAPPER_FILE = "recipes/r4-speed-limit-numbered-tickets/javascript/speed_limit_numbered_tickets.mjs"

# ------------------------------------------------------------------------------------------------------------------------------------------------ the exact texts that are broken

# Python, the tripwire arithmetic
PYTHON_KEY_FORMULA = "  return RecoveredAgentKey((first_line_value - slope * first_line_point) % prime, slope)\n"
PYTHON_KEY_FORMULA_WITH_THE_WRONG_SIGN = "  return RecoveredAgentKey((first_line_value + slope * first_line_point) % prime, slope)  # MUTATION: the sign\n"
PYTHON_TWO_POINTS_ON_ONE_LINE_OF_THE_TICKET_CHECK = (
  "  if compute_speed_limit_ticket_from_slope(slope) != ticket:\n"
  '    raise TwoPointsDoNotRevealTheKeyOfOneTicket("the two points do not lie on one line of this ticket")\n')
PYTHON_LINE_POINT_OF_ZERO_CHECK = (
  "  if line_point == 0:\n"
  '    raise SpeedLimitLinePointIsZero("the line point came out as 0: use another challenge")\n')
PYTHON_RATE_ENTRY_RETURN = "  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_ENTRY, enrollment_commitment, limit])\n"
PYTHON_LINE_POINT_RETURN = "  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_X, challenge_field_element, request_field_element])\n"

# Python, the seen-ticket registries
PYTHON_MEMORY_REGISTRY_FIRST_USE_RECORD = "      self._first_use_by_epoch_and_ticket[(epoch, ticket)] = (line_point, line_value)\n"
PYTHON_MEMORY_REGISTRY_ATOMIC_STEP = (
  "    with self._lock:\n"
  "      return self._record_while_holding_the_lock(epoch, ticket, line_point, line_value)\n")
PYTHON_MEMORY_REGISTRY_KEYS_OF_ONE_EPOCH = (
  "  def list_the_recovered_agent_keys_of_one_epoch(self, epoch: int) -> List[int]:\n"
  "    with self._lock:\n"
  "      return list(self._recovered_keys_by_epoch.get(epoch, []))\n")
PYTHON_MEMORY_REGISTRY_IMPORT_OF_SEEN_TICKETS = (
  "      for epoch, ticket, line_point, line_value in seen_tickets:\n"
  "        self._record_while_holding_the_lock(epoch, ticket, line_point, line_value)\n")
PYTHON_MEMORY_REGISTRY_IMPORT_OF_KEYS = (
  "      for epoch, agent_key in recovered_keys:\n"
  "        self._remember_the_recovered_key_while_holding_the_lock(epoch, agent_key)\n")
PYTHON_MEMORY_REGISTRY_FIRST_USE_LOOKUP = "ticket, line_point, line_value, self._first_use_by_epoch_and_ticket.get((epoch, ticket)))\n"
PYTHON_SQLITE_WRITE_TRANSACTION_START = '      connection.execute("BEGIN IMMEDIATE")\n'
PYTHON_SQLITE_WRITE_TRANSACTION_START_WITHOUT_THE_WRITE_LOCK = '      connection.execute("BEGIN")  # MUTATION: a deferred transaction does not take the write lock first\n'

# Python, the ticket book
PYTHON_MEMORY_BOOK_LINE_POINT_COMPARISON = (
  "      if line_points[ticket_place] != line_point:\n"
  '        raise TicketPlaceWasReservedForAnotherLinePoint("this place was reserved for a request with another line point")\n')
PYTHON_SQLITE_BOOK_COMMIT = '        connection.execute("COMMIT")\n'

# Python, the R4 creator and verifier
PYTHON_BOOK_IDENTITY_LINE = "  book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch.epoch_field_element)\n"
PYTHON_VERIFIER_SCOPE_AND_PERIOD_COMPARISONS = (
  '  if presentation["scope"] != expected_epoch.scope_text:\n'
  '    raise PresentationRejectedWithReasonCode("scope_mismatch")\n'
  '  if presentation["period"] != period_text:\n'
  '    raise PresentationRejectedWithReasonCode("speed_limit_period_mismatch")\n')
PYTHON_VERIFIER_PERIOD_AND_SCOPE_COMPARISONS_IN_THE_OTHER_ORDER = (
  '  if presentation["period"] != period_text:\n'
  '    raise PresentationRejectedWithReasonCode("speed_limit_period_mismatch")\n'
  '  if presentation["scope"] != expected_epoch.scope_text:\n'
  '    raise PresentationRejectedWithReasonCode("scope_mismatch")  # MUTATION: the order of the two comparisons\n')
PYTHON_VERIFIER_PERIOD_COMPARISON = (
  '  if presentation["period"] != period_text:\n'
  '    raise PresentationRejectedWithReasonCode("speed_limit_period_mismatch")\n')
PYTHON_VERIFIER_CHALLENGE_COMPARISON = (
  "  if presented_challenge != expected_challenge_field_element:\n"
  '    raise PresentationRejectedWithReasonCode("challenge_mismatch")\n')
PYTHON_VERIFIER_BAN = (
  "  if seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value):\n"
  '    raise PresentationRejectedWithReasonCode("speed_limit_agent_banned_for_this_period")\n')
PYTHON_VERIFIER_CHALLENGE_REGISTRY_BLOCK = (
  "  challenges = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry\n"
  "  if not challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
  '    raise PresentationRejectedWithReasonCode("challenge_already_used")\n')
PYTHON_VERIFIER_PROOF_DECODE = '  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])\n'

# Python, the publisher
PYTHON_PUBLISHER_LEAF_CHOICE = "      leaves.append(commitment if (commitment == 0 or ticket_limit_per_period is None)\n"
PYTHON_PUBLISHER_HTTP_LIMIT_MEMBER = (
  "    if summary.ticket_limit_per_period is not None:\n"
  '      public_object["ticket_limit_per_period"] = summary.ticket_limit_per_period')

# JavaScript
JAVASCRIPT_KEY_FORMULA = "  return Object.freeze({ agent_key: (((first_line_value - slope * first_line_point) % prime) + prime) % prime, slope_of_the_ticket: slope });\n"
JAVASCRIPT_KEY_FORMULA_WITH_THE_WRONG_SIGN = "  return Object.freeze({ agent_key: (((first_line_value + slope * first_line_point) % prime) + prime) % prime, slope_of_the_ticket: slope });  // MUTATION: the sign\n"
JAVASCRIPT_EPOCH_PERIOD_FIELD_ELEMENT = '  const period_field_element = convert_text_to_field_element_by_purpose("period", period_text);\n'
JAVASCRIPT_EPOCH_PERIOD_FIELD_ELEMENT_THAT_IGNORES_THE_PERIOD = '  const period_field_element = convert_text_to_field_element_by_purpose("period", "");  // MUTATION: the period text is not used\n'
JAVASCRIPT_REGISTRY_FIRST_USE_RECORD = "      this._first_use_by_epoch_and_ticket.set(map_key, [line_point, line_value]);\n"
JAVASCRIPT_REGISTRY_IMPORT_OF_SEEN_TICKETS = (
  "    for (const [epoch, ticket, line_point, line_value] of seen_tickets) { this.record_the_use_of_a_ticket_in_one_atomic_step(epoch, ticket, line_point, line_value); }\n")
JAVASCRIPT_VERIFIER_BAN = (
  "  if (await seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value)) {\n"
  '    throw new PresentationRejectedWithReasonCode("speed_limit_agent_banned_for_this_period");\n'
  "  }\n")
JAVASCRIPT_VERIFIER_SCOPE_AND_PERIOD_COMPARISONS = (
  '  if (presentation.scope !== expected_epoch.scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n'
  '  if (presentation.period !== period_text) { throw new PresentationRejectedWithReasonCode("speed_limit_period_mismatch"); }\n')
JAVASCRIPT_VERIFIER_PERIOD_AND_SCOPE_COMPARISONS_IN_THE_OTHER_ORDER = (
  '  if (presentation.period !== period_text) { throw new PresentationRejectedWithReasonCode("speed_limit_period_mismatch"); }\n'
  '  if (presentation.scope !== expected_epoch.scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }  // MUTATION: the order of the two comparisons\n')
JAVASCRIPT_VERIFIER_CHALLENGE_COMPARISON = '  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }\n'
JAVASCRIPT_VERIFIER_PROOF_DECODE = "  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);\n"
JAVASCRIPT_BOOK_LINE_POINT_COMPARISON = (
  '    if (line_points[ticket_place] !== line_point) { throw new TicketPlaceWasReservedForAnotherLinePoint("this place was reserved for a request with another line point"); }\n')
JAVASCRIPT_CHALLENGE_REGISTRY_LOOK_UP_AND_RECORD = (
  "    if (this._forget_at_unix_seconds_by_accepted_challenge.has(challenge_value)) { return false; }\n"
  "    this._forget_at_unix_seconds_by_accepted_challenge.set(challenge_value, now + this._remember_seconds);\n"
  "    return true;\n")
JAVASCRIPT_CHALLENGE_REGISTRY_LOOK_UP_AND_RECORD_WITH_A_PAUSE_BETWEEN_THEM = (
  "    // MUTATION: the look-up and the record are two steps with a long pause between them (the window in which a second caller with the same challenge also finds nothing)\n"
  "    const the_challenge_was_already_known_when_it_was_looked_up = this._forget_at_unix_seconds_by_accepted_challenge.has(challenge_value);\n"
  "    return new Promise((resolve) => {\n"
  "      setTimeout(() => {\n"
  "        if (!the_challenge_was_already_known_when_it_was_looked_up) { this._forget_at_unix_seconds_by_accepted_challenge.set(challenge_value, now + this._remember_seconds); }\n"
  "        resolve(!the_challenge_was_already_known_when_it_was_looked_up);\n"
  "      }, 4000);\n"
  "    });\n")

# ----------------------------------------------------------------------------------------------------------------------------------------------- the mutations shared by gates

PYTHON_RECOVERY_USES_THE_WRONG_SIGN = ("python_recovery_uses_the_wrong_sign", "the key formula k = y1 - a1 * x1 written with a plus: every key a relying party recovers is wrong",
                                       PYTHON_TRIPWIRE_FILE, PYTHON_KEY_FORMULA, PYTHON_KEY_FORMULA_WITH_THE_WRONG_SIGN)
PYTHON_REGISTRY_NEVER_REMEMBERS_A_FIRST_USE = (
  "python_registry_never_remembers_a_first_use", "a registry that forgets every ticket at once: a ticket can be used again and again and no key is ever recovered",
  PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_FIRST_USE_RECORD, "      pass  # MUTATION: the first use of a ticket is not remembered\n")
PYTHON_RATE_ENTRY_IGNORES_THE_LIMIT = ("python_rate_entry_ignores_the_limit", "the leaf of a rate list does not contain the limit, so a list does not commit to the limit it was made for",
                                       PYTHON_HASH_USES_FILE, PYTHON_RATE_ENTRY_RETURN, "  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_ENTRY, enrollment_commitment, 0])  # MUTATION: the limit is not hashed\n")
PYTHON_VERIFIER_DOES_NOT_APPLY_THE_BAN = ("python_verifier_does_not_apply_the_ban", "a caught agent's other tickets are accepted as if the key had never been recovered",
                                          PYTHON_R4_PRESENTATIONS_FILE, PYTHON_VERIFIER_BAN, "  # MUTATION: the ban is never applied\n")
PYTHON_MEMORY_REGISTRY_LOOKS_UP_AND_RECORDS_IN_TWO_STEPS = (
  "python_memory_registry_looks_up_and_records_in_two_steps", "a registry that is not atomic: two simultaneous uses of one ticket both find nothing and both are granted",
  PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_ATOMIC_STEP,
  "    first_use_that_was_looked_up_before_the_decision = self._first_use_by_epoch_and_ticket.get((epoch, ticket))  # MUTATION: look-up and record are two separate steps\n"
  "    threading.Event().wait(0.02)\n"
  "    with self._lock:\n"
  "      outcome = decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(ticket, line_point, line_value, first_use_that_was_looked_up_before_the_decision)\n"
  "      if outcome.outcome_name == OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED:\n"
  "        self._first_use_by_epoch_and_ticket[(epoch, ticket)] = (line_point, line_value)\n"
  "      elif outcome.recovered_agent_key is not None:\n"
  "        self._remember_the_recovered_key_while_holding_the_lock(epoch, outcome.recovered_agent_key)\n"
  "      return outcome\n")
PYTHON_SQLITE_REGISTRY_TAKES_NO_WRITE_LOCK_FIRST = (
  "python_sqlite_registry_takes_no_write_lock_first", "a database registry whose transaction does not take the write lock first: simultaneous processes decide on the same stale look-up",
  PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_SQLITE_WRITE_TRANSACTION_START, PYTHON_SQLITE_WRITE_TRANSACTION_START_WITHOUT_THE_WRITE_LOCK)
PYTHON_VERIFIER_JUDGES_THE_PERIOD_BEFORE_THE_SCOPE = (
  "python_verifier_judges_the_period_before_the_scope", "the Python verifier compares the two members in another order than spec/error_codes.json: the first reason differs when both are wrong",
  PYTHON_R4_PRESENTATIONS_FILE, PYTHON_VERIFIER_SCOPE_AND_PERIOD_COMPARISONS, PYTHON_VERIFIER_PERIOD_AND_SCOPE_COMPARISONS_IN_THE_OTHER_ORDER)


def make_a_mutation(definition: Tuple, checks_in_which_the_gate_must_fail: set, additional_replacements: Tuple[Tuple[str, str], ...] = ()) -> Mutation:
  name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text = definition
  return Mutation(name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text, checks_in_which_the_gate_must_fail, additional_replacements)


# -------------------------------------------------------------------------------------------------------------------------------------------------- gate C3.2 (7 checks)
# 1 the rate list of the real publisher, 2 the honest flow, 3 RC-25 test 1 (two shares reveal the key), 4 RC-25 test 2 (the key makes no valid proof),
# 5 RC-25 test 4 (an identical repeat gives no second point), 6 reserve before proving, 7 the order of the refusals.
MUTATIONS_OF_GATE_C3_2 = [
  make_a_mutation(PYTHON_RECOVERY_USES_THE_WRONG_SIGN, {3}),
  # A registry that remembers nothing is first seen in check 2 (the honest flow holds three tickets and asks the registry what it recorded), before check 3 can use it: expected {2}. That
  # is the first run's finding (CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK, check 2). The obligation of check 3 - a reuse of a ticket must be refused and the key recovered - is shown by the
  # next mutation, which remembers the tickets (so check 2 passes) but takes every use to be the first use of its ticket.
  make_a_mutation(PYTHON_REGISTRY_NEVER_REMEMBERS_A_FIRST_USE, {2}),
  make_a_mutation(("python_registry_always_calls_a_use_the_first_use", "a registry that records every ticket but never finds the earlier use of one: a ticket can be used again and again and no key is ever recovered",
                   PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_FIRST_USE_LOOKUP, "ticket, line_point, line_value, None)  # MUTATION: every use is taken to be the first use of its ticket\n"), {3}),
  make_a_mutation(("python_recovery_skips_the_check_that_both_points_lie_on_one_line_of_the_ticket",
                   "two points of two different tickets (or a forged point) would produce a 'key' that is not the agent's, and the registry would call the use a recovered key",
                   PYTHON_TRIPWIRE_FILE, PYTHON_TWO_POINTS_ON_ONE_LINE_OF_THE_TICKET_CHECK, "  pass  # MUTATION: the slope is not compared with the ticket\n"), {3}),
  make_a_mutation(("python_memory_book_does_not_compare_the_line_point", "an agent can use a reserved place again with another request: a second point of one ticket, which reveals its key",
                   PYTHON_TICKET_BOOK_FILE, PYTHON_MEMORY_BOOK_LINE_POINT_COMPARISON, "      pass  # MUTATION: the line point of the earlier attempt is not compared\n"), {5}),
  # First run: SURVIVED. The processes of check 6 started one after the other (Python needs a moment to start), so two of them hardly ever wrote at the same moment; the gate now holds
  # them back until all are ready and starts them together (an experiment showed that the deferred transaction then fails every time: 'database is locked').
  make_a_mutation(("python_sqlite_book_takes_no_write_lock_first", "two processes of one agent that reserve a place at the same moment: one of them fails with 'database is locked' instead of waiting its turn",
                   PYTHON_TICKET_BOOK_FILE, PYTHON_SQLITE_WRITE_TRANSACTION_START, PYTHON_SQLITE_WRITE_TRANSACTION_START_WITHOUT_THE_WRITE_LOCK), {6}),
  make_a_mutation(("python_sqlite_book_never_commits_a_reservation", "a reservation that is lost when the process stops: after a crash the place could be used again with another request",
                   PYTHON_TICKET_BOOK_FILE, PYTHON_SQLITE_BOOK_COMMIT, "        pass  # MUTATION: the transaction is never committed\n"), {6}),
  # First run: this mutant was seen in check 1, not in check 6: check 1 counts the places of the agent's real book after a refused attempt, and a book of another identity shows none. It
  # IS seen, only earlier: expected {1}. Check 6's own obligation (one book serves every list of the agent: place 2 goes to the second list) is shown by the next mutation, in which the
  # book of a list with the limit 3 (the lists of checks 1 to 5) keeps its true identity and only the book of a list with another limit differs.
  make_a_mutation(("python_book_identity_differs_for_each_limit", "an agent that joined two lists with the same secret gets one book for each: the same ticket number 0 is used twice with two points",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_BOOK_IDENTITY_LINE,
                   "  book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch.epoch_field_element) + ticket_limit_per_period  # MUTATION: a book for each limit\n"), {1}),
  make_a_mutation(("python_book_identity_differs_only_for_a_limit_other_than_three", "an agent that joined two lists with the same secret gets one book for each: the same ticket number 0 is used twice with two points",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_BOOK_IDENTITY_LINE,
                   "  book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch.epoch_field_element) + (ticket_limit_per_period if ticket_limit_per_period != 3 else 0)"
                   "  # MUTATION: another book for a list with another limit\n"), {6}),
  make_a_mutation(("python_verifier_spends_the_challenge_before_the_proof_is_checked", "a presentation that is refused for its proof still uses up the challenge, so one bad presentation locks the honest agent out",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_VERIFIER_PROOF_DECODE,
                   PYTHON_VERIFIER_PROOF_DECODE +
                   "  if not (DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry).try_to_record_this_challenge_as_accepted_exactly_once(\n"
                   "      encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
                   '    raise PresentationRejectedWithReasonCode("challenge_already_used")  # MUTATION: the challenge is spent before the proof is checked\n'),
                  {7}, additional_replacements=((PYTHON_VERIFIER_CHALLENGE_REGISTRY_BLOCK, "  pass  # MUTATION: moved above the proof check\n"),)),
  make_a_mutation(("python_line_point_of_zero_is_not_refused", "x = 0 would give the relying party y = k, the key itself, in one use",
                   PYTHON_TRIPWIRE_FILE, PYTHON_LINE_POINT_OF_ZERO_CHECK, "  pass  # MUTATION: a line point of 0 is not refused\n"), {7}),
  make_a_mutation(("python_verifier_does_not_compare_the_period_text", "a presentation for another period is not refused for that reason",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_VERIFIER_PERIOD_COMPARISON, "  pass  # MUTATION: the period member is not compared\n"), {7}),
  make_a_mutation(PYTHON_RATE_ENTRY_IGNORES_THE_LIMIT, {1}),
  make_a_mutation(("python_publisher_adds_a_limit_member_to_every_list", "the summary of an ordinary list changes (an unexpected member for the R1-R3 clients)",
                   PYTHON_PUBLISHER_HTTP_FILE, PYTHON_PUBLISHER_HTTP_LIMIT_MEMBER,
                   "    if True:  # MUTATION: every list gets the member\n"
                   '      public_object["ticket_limit_per_period"] = summary.ticket_limit_per_period'), {1}),
  make_a_mutation(("python_publisher_lists_plain_commitments_in_a_rate_list", "a rate list that does not commit to its limit: an agent could be given a limit that the list was not made for",
                   PYTHON_PUBLISHER_CORE_FILE, PYTHON_PUBLISHER_LEAF_CHOICE, "      leaves.append(commitment if (commitment == 0 or True)  # MUTATION: the limit is never hashed in\n"), {1}),
]

# -------------------------------------------------------------------------------------------------------------------------------------------------- gate C3.3 (4 checks)
# 1 the verifier chooses x, 2 a caught agent is refused everywhere that was told, 3 one ticket used at the same moment is granted once, 4 two servers that share nothing.
MUTATIONS_OF_GATE_C3_3 = [
  make_a_mutation(("python_verifier_does_not_compare_the_presented_challenge", "a presentation made for another challenge is not refused for that reason",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_VERIFIER_CHALLENGE_COMPARISON, "  pass  # MUTATION: the challenge member is not compared\n"), {1}),
  make_a_mutation(("python_line_point_ignores_the_challenge", "x worked out without the verifier's fresh challenge: the presenter's request alone decides x, so x repeats for a repeated request",
                   PYTHON_HASH_USES_FILE, PYTHON_LINE_POINT_RETURN,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_X, 1, request_field_element])  # MUTATION: the challenge is not hashed\n"), {1}),
  make_a_mutation(PYTHON_VERIFIER_DOES_NOT_APPLY_THE_BAN, {2}),
  make_a_mutation(("python_ban_covers_the_keys_of_every_period", "a key recovered in one period bans the agent for every other period too (and every other origin that shares the registry)",
                   PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_KEYS_OF_ONE_EPOCH,
                   "  def list_the_recovered_agent_keys_of_one_epoch(self, epoch: int) -> List[int]:\n"
                   "    with self._lock:\n"
                   "      return [key for keys in self._recovered_keys_by_epoch.values() for key in keys]  # MUTATION: the keys of every epoch\n"), {2}),
  make_a_mutation(PYTHON_REGISTRY_NEVER_REMEMBERS_A_FIRST_USE, {2}),
  make_a_mutation(("python_import_ignores_the_recovered_keys_of_the_other_registry", "a server that is told about a caught agent does not learn the key, and keeps accepting the agent",
                   PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_IMPORT_OF_KEYS, "      pass  # MUTATION: the keys of the other registry are not taken over\n"), {2}),
  make_a_mutation(PYTHON_MEMORY_REGISTRY_LOOKS_UP_AND_RECORDS_IN_TWO_STEPS, {3}),
  make_a_mutation(PYTHON_SQLITE_REGISTRY_TAKES_NO_WRITE_LOCK_FIRST, {3}),
  make_a_mutation(("python_import_ignores_the_seen_tickets_of_the_other_registry", "two servers that each saw one point of a ticket never find out that together they hold two points, and the agent is never caught",
                   PYTHON_SEEN_TICKET_REGISTRY_FILE, PYTHON_MEMORY_REGISTRY_IMPORT_OF_SEEN_TICKETS, "      pass  # MUTATION: the seen tickets of the other registry are not merged\n"), {4}),
]

# -------------------------------------------------------------------------------------------------------------------------------------------------- gate C3.4 (6 checks)
# 1 the arithmetic, 2 the registry sequences, 3 the ticket book and the ban, 4 the two languages judge each other's presentations... as the gate lists them; the expectations below
# were written from the gate's own list of checks (see its header) and are confirmed by the run (the report names the check that failed).
MUTATIONS_OF_GATE_C3_4 = [
  make_a_mutation(PYTHON_RECOVERY_USES_THE_WRONG_SIGN, {1}),
  make_a_mutation(("javascript_recovery_uses_the_wrong_sign", "the JavaScript library recovers another key than the Python library from the same two points",
                   JAVASCRIPT_TRIPWIRE_FILE, JAVASCRIPT_KEY_FORMULA, JAVASCRIPT_KEY_FORMULA_WITH_THE_WRONG_SIGN), {1}),
  make_a_mutation(("javascript_epoch_ignores_the_period_text", "the JavaScript library gives the same epoch to every period: tickets of one period would collide with those of the next",
                   JAVASCRIPT_TRIPWIRE_FILE, JAVASCRIPT_EPOCH_PERIOD_FIELD_ELEMENT, JAVASCRIPT_EPOCH_PERIOD_FIELD_ELEMENT_THAT_IGNORES_THE_PERIOD), {1}),
  make_a_mutation(PYTHON_RATE_ENTRY_IGNORES_THE_LIMIT, {1}),
  make_a_mutation(PYTHON_REGISTRY_NEVER_REMEMBERS_A_FIRST_USE, {2}),
  make_a_mutation(("javascript_registry_never_remembers_a_first_use", "the JavaScript registry forgets every ticket at once",
                   JAVASCRIPT_SEEN_TICKET_REGISTRY_FILE, JAVASCRIPT_REGISTRY_FIRST_USE_RECORD, "      // MUTATION: the first use of a ticket is not remembered\n"), {2}),
  make_a_mutation(("javascript_import_ignores_the_seen_tickets_of_the_other_registry", "a JavaScript server never finds out that two servers together hold two points of one ticket",
                   JAVASCRIPT_SEEN_TICKET_REGISTRY_FILE, JAVASCRIPT_REGISTRY_IMPORT_OF_SEEN_TICKETS, "    // MUTATION: the seen tickets of the other registry are not merged\n"), {2}),
  make_a_mutation(PYTHON_VERIFIER_DOES_NOT_APPLY_THE_BAN, {3}),
  make_a_mutation(("javascript_verifier_does_not_apply_the_ban", "a caught agent's other tickets are accepted by the JavaScript verifier",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_BAN, "  // MUTATION: the ban is never applied\n"), {3}),
  make_a_mutation(("javascript_book_does_not_compare_the_line_point", "a JavaScript agent can use a reserved place again with another request: a second point of one ticket",
                   JAVASCRIPT_TICKET_BOOK_FILE, JAVASCRIPT_BOOK_LINE_POINT_COMPARISON, "    // MUTATION: the line point of the earlier attempt is not compared\n"), {4}),
  make_a_mutation(PYTHON_VERIFIER_JUDGES_THE_PERIOD_BEFORE_THE_SCOPE, {5}),
  make_a_mutation(("javascript_verifier_judges_the_period_before_the_scope", "the JavaScript verifier compares the two members in another order than spec/error_codes.json",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_SCOPE_AND_PERIOD_COMPARISONS, JAVASCRIPT_VERIFIER_PERIOD_AND_SCOPE_COMPARISONS_IN_THE_OTHER_ORDER), {5}),
  make_a_mutation(("javascript_verifier_checks_the_challenge_after_the_roots", "the JavaScript verifier gives root_not_trusted where the Python verifier gives challenge_mismatch",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_CHALLENGE_COMPARISON, "",
                   ), {5}, additional_replacements=((JAVASCRIPT_VERIFIER_PROOF_DECODE, JAVASCRIPT_VERIFIER_CHALLENGE_COMPARISON + JAVASCRIPT_VERIFIER_PROOF_DECODE),)),
  make_a_mutation(("javascript_challenge_registry_looks_up_and_records_in_two_steps", "the JavaScript challenge registry is not atomic: one presentation judged several times at once is accepted by several of them",
                   JAVASCRIPT_CHALLENGE_REGISTRY_FILE, JAVASCRIPT_CHALLENGE_REGISTRY_LOOK_UP_AND_RECORD, JAVASCRIPT_CHALLENGE_REGISTRY_LOOK_UP_AND_RECORD_WITH_A_PAUSE_BETWEEN_THEM), {6}),
]


# -------------------------------------------------------------------------------------------------------------------------------------------------- gate C3.5 (4 checks)
# 1 rule 3 (enough company), 2 rule 4 (a short window for the signed root), 3 rule 6 (what the relying party keeps), 4 rule 7 (protect the secret).
# Two mutations (the debugging leftovers) leave a file behind in /tmp that holds test secrets: remove it after a run (tools do not clean up after a mutation run).
LEFTOVER_DEBUG_FILE_PATH = "/tmp/airs_zkpr_phase3_mutation_leftover_debug_file.json"
PYTHON_R4_ENTRY_NOT_ON_THE_LIST_REFUSAL = (
  '    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret\'s entry for this limit is not on the list (the agent is not on it, or the list was made for another limit)")\n')
JAVASCRIPT_R4_ENTRY_NOT_ON_THE_LIST_REFUSAL = (
  '    throw new PresentationCannotBeCreated("entry_not_on_the_list", "this secret\'s entry for this limit is not on the list (the agent is not on it, or the list was made for another limit)");\n')
PYTHON_R4_ENGINE_CALL = "  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)\n"
JAVASCRIPT_R4_ENGINE_CALL = "  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);\n"

MUTATIONS_OF_GATE_C3_5 = [
  # ---- rule 3: the default minimum list size (100), its comparison, and the rule that it cannot be switched off by an option, in the four functions
  make_a_mutation(("python_prover_default_minimum_list_size_is_ten", "a prover that is content with 10 members when nothing is configured: not the draft's default of 100",
                   PYTHON_R4_RECIPE_WRAPPER_FILE, "Optional[int] = None, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,\n",
                   "Optional[int] = None, minimum_list_size: int = 10,  # MUTATION: the default minimum list size\n"), {1}),
  make_a_mutation(("python_verifier_default_minimum_list_size_is_ten", "a verifier that accepts a list of 10 members when nothing is configured: not the draft's default of 100",
                   PYTHON_R4_RECIPE_WRAPPER_FILE, "minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None,", "minimum_list_size: int = 10, challenge_registry: Any = None,"), {1}),
  make_a_mutation(("javascript_prover_default_minimum_list_size_is_ten", "the JavaScript prover is content with 10 members when nothing is configured",
                   JAVASCRIPT_R4_RECIPE_WRAPPER_FILE, "= undefined, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE,", "= undefined, minimum_list_size = 10,"), {1}),
  make_a_mutation(("javascript_verifier_default_minimum_list_size_is_ten", "the JavaScript verifier accepts a list of 10 members when nothing is configured",
                   JAVASCRIPT_R4_RECIPE_WRAPPER_FILE, "minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined", "minimum_list_size = 10, challenge_registry = undefined"), {1}),
  make_a_mutation(("python_prover_refuses_a_list_that_has_exactly_the_minimum_size", "a prover that wants one member more than the minimum: a list of exactly the minimum size is refused",
                   PYTHON_R4_PRESENTATIONS_FILE, "  if trusted_root.entry_count < minimum_list_size:\n",
                   "  if trusted_root.entry_count <= minimum_list_size:  # MUTATION: one member more than the minimum is demanded\n"), {1}),
  make_a_mutation(("python_verifier_refuses_a_list_that_has_exactly_the_minimum_size", "a verifier that wants one member more than the minimum: a list of exactly the minimum size is refused",
                   PYTHON_COMMON_VERIFICATION_STEPS_FILE, "  if newest_matching_root.entry_count < minimum_list_size:\n",
                   "  if newest_matching_root.entry_count <= minimum_list_size:  # MUTATION: one member more than the minimum is demanded\n"), {1}),
  make_a_mutation(("javascript_prover_refuses_a_list_that_has_exactly_the_minimum_size", "the JavaScript prover wants one member more than the minimum",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, "  if (trusted_root.entry_count < minimum_list_size) {", "  if (trusted_root.entry_count <= minimum_list_size) {"), {1}),
  make_a_mutation(("javascript_verifier_refuses_a_list_that_has_exactly_the_minimum_size", "the JavaScript verifier wants one member more than the minimum",
                   JAVASCRIPT_COMMON_VERIFICATION_STEPS_FILE, "  if (newest_matching_root.entry_count < minimum_list_size) {", "  if (newest_matching_root.entry_count <= minimum_list_size) {"), {1}),
  make_a_mutation(("python_option_validation_accepts_one_below_the_minimum", "a minimum list size of 0 (no company needed at all) is accepted as an option: the rule is switched off by one configuration mistake",
                   PYTHON_COMMON_OPTION_VALIDATION_FILE, "  if option_value < minimum_allowed:\n", "  if option_value < minimum_allowed - 1:  # MUTATION: one below the minimum is accepted\n"), {1}),
  make_a_mutation(("javascript_option_validation_accepts_one_below_the_minimum", "the JavaScript functions accept a minimum list size of 0: the rule is switched off by one configuration mistake",
                   JAVASCRIPT_COMMON_OPTION_VALIDATION_FILE, "  if (option_value < minimum_allowed) {", "  if (option_value < minimum_allowed - 1) {"), {1}),
  # ---- rule 4: the default maximum age of a signed root (86400 s), its comparison, and the rule that a negative age is an error, in the four functions
  make_a_mutation(("python_prover_default_maximum_root_age_is_ten_days", "a prover that accepts a signed root of up to ten days when nothing is configured: not the draft's default of one day",
                   PYTHON_R4_RECIPE_WRAPPER_FILE, "maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds", "maximum_root_age_in_seconds: int = 864000, now_unix_seconds"), {2}),
  make_a_mutation(("python_verifier_default_maximum_root_age_is_ten_days", "a verifier that accepts a signed root of up to ten days when nothing is configured: a stale list of members is trusted",
                   PYTHON_R4_RECIPE_WRAPPER_FILE, "maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size", "maximum_root_age_in_seconds: int = 864000, minimum_list_size"), {2}),
  make_a_mutation(("javascript_prover_default_maximum_root_age_is_ten_days", "the JavaScript prover accepts a signed root of up to ten days when nothing is configured",
                   JAVASCRIPT_R4_RECIPE_WRAPPER_FILE, "maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,\n  now_unix_seconds", "maximum_root_age_in_seconds = 864000,\n  now_unix_seconds"), {2}),
  make_a_mutation(("javascript_verifier_default_maximum_root_age_is_ten_days", "the JavaScript verifier accepts a signed root of up to ten days when nothing is configured",
                   JAVASCRIPT_R4_RECIPE_WRAPPER_FILE, "maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size", "maximum_root_age_in_seconds = 864000, minimum_list_size"), {2}),
  make_a_mutation(("python_prover_refuses_a_root_that_is_exactly_as_old_as_the_maximum", "a prover that is stricter than the draft by one second: a root of exactly the maximum age is refused",
                   PYTHON_R4_PRESENTATIONS_FILE, "  if now - trusted_root.issued_at > maximum_root_age_in_seconds:\n",
                   "  if now - trusted_root.issued_at >= maximum_root_age_in_seconds:  # MUTATION: a root of exactly the maximum age is refused\n"), {2}),
  make_a_mutation(("python_verifier_refuses_a_root_that_is_exactly_as_old_as_the_maximum", "a verifier that is stricter than the draft by one second: a root of exactly the maximum age is refused",
                   PYTHON_COMMON_VERIFICATION_STEPS_FILE, "  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:\n",
                   "  if now_unix_seconds - newest_matching_root.issued_at >= maximum_root_age_in_seconds:  # MUTATION: a root of exactly the maximum age is refused\n"), {2}),
  make_a_mutation(("javascript_prover_refuses_a_root_that_is_exactly_as_old_as_the_maximum", "the JavaScript prover refuses a root of exactly the maximum age",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, "  if (now - trusted_root.issued_at > maximum_root_age_in_seconds) {", "  if (now - trusted_root.issued_at >= maximum_root_age_in_seconds) {"), {2}),
  make_a_mutation(("javascript_verifier_refuses_a_root_that_is_exactly_as_old_as_the_maximum", "the JavaScript verifier refuses a root of exactly the maximum age",
                   JAVASCRIPT_COMMON_VERIFICATION_STEPS_FILE, "  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) {",
                   "  if (now_unix_seconds - newest_matching_root.issued_at >= maximum_root_age_in_seconds) {"), {2}),
  make_a_mutation(("python_option_validation_accepts_any_maximum_root_age", "a negative maximum root age is accepted as an option: every root, even one from the future, passes the age test",
                   PYTHON_COMMON_OPTION_VALIDATION_FILE, "  if option_value < minimum_allowed:\n",
                   '  if option_value < minimum_allowed and option_name != "maximum_root_age_in_seconds":  # MUTATION: any root age is accepted\n'), {2}),
  make_a_mutation(("javascript_option_validation_accepts_any_maximum_root_age", "the JavaScript functions accept a negative maximum root age",
                   JAVASCRIPT_COMMON_OPTION_VALIDATION_FILE, "  if (option_value < minimum_allowed) {", '  if (option_value < minimum_allowed && option_name !== "maximum_root_age_in_seconds") {'), {2}),
  # ---- rule 6: what the relying party keeps
  make_a_mutation(("python_memory_registry_keeps_one_more_member_of_every_seen_ticket", "a registry that keeps more than the four public numbers of a ticket (here a member for the challenge of the use): more is kept than a relying party needs",
                   PYTHON_SEEN_TICKET_REGISTRY_FILE,
                   '"line_value": encode_field_element_as_wire_text(value)} for (epoch, ticket), (point, value) in self._first_use_by_epoch_and_ticket.items()],',
                   '"line_value": encode_field_element_as_wire_text(value), "challenge_of_the_use": "0x00"} for (epoch, ticket), (point, value) in self._first_use_by_epoch_and_ticket.items()],'), {3}),
  make_a_mutation(("javascript_registry_keeps_one_more_member_of_every_seen_ticket", "the JavaScript registry keeps more than the four public numbers of a ticket",
                   JAVASCRIPT_SEEN_TICKET_REGISTRY_FILE, "line_point: encode_field_element_as_wire_text(line_point), line_value: encode_field_element_as_wire_text(line_value) });",
                   'line_point: encode_field_element_as_wire_text(line_point), line_value: encode_field_element_as_wire_text(line_value), challenge_of_the_use: "0x00" });'), {3}),
  # ---- rule 7: protect the secret
  make_a_mutation(("python_prover_names_the_secret_in_the_refusal_for_an_unlisted_agent", "an error message that carries the secret ends up in logs, bug reports and chat windows",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_R4_ENTRY_NOT_ON_THE_LIST_REFUSAL,
                   '    raise PresentationCannotBeCreated("entry_not_on_the_list", f"this secret\'s entry for this limit is not on the list: the secret {secret_scalar} is not enrolled")  # MUTATION: the message names the secret\n'), {4}),
  make_a_mutation(("javascript_prover_names_the_secret_in_the_refusal_for_an_unlisted_agent", "an error message of the JavaScript prover that carries the secret",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, JAVASCRIPT_R4_ENTRY_NOT_ON_THE_LIST_REFUSAL,
                   '    throw new PresentationCannotBeCreated("entry_not_on_the_list", `this secret\'s entry for this limit is not on the list: the secret ${secret_scalar} is not enrolled`); // MUTATION: the message names the secret\n'), {4}),
  make_a_mutation(("python_prover_leaves_a_debugging_file_with_the_circuit_input", "a debugging leftover that writes the circuit input, which holds the secret, to a file in /tmp",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_R4_ENGINE_CALL,
                   f'  open("{LEFTOVER_DEBUG_FILE_PATH}", "w").write(str(circuit_input))  # MUTATION: a debugging leftover writes the circuit input, which holds the secret, to a file\n' + PYTHON_R4_ENGINE_CALL), {4}),
  make_a_mutation(("javascript_prover_leaves_a_debugging_file_with_the_circuit_input", "a debugging leftover of the JavaScript prover that writes the circuit input, which holds the secret, to a file in /tmp",
                   JAVASCRIPT_R4_PRESENTATIONS_FILE, JAVASCRIPT_R4_ENGINE_CALL,
                   f'  (await import("node:fs")).writeFileSync("{LEFTOVER_DEBUG_FILE_PATH}", JSON.stringify(circuit_input)); // MUTATION: a debugging leftover writes the circuit input, which holds the secret, to a file\n'
                   + JAVASCRIPT_R4_ENGINE_CALL), {4}),
  make_a_mutation(("python_ticket_book_is_kept_under_the_secret_itself", "the durable ticket book is keyed by the secret instead of by a hash of it: whoever reads the book file holds the agent's secret",
                   PYTHON_R4_PRESENTATIONS_FILE, PYTHON_BOOK_IDENTITY_LINE, "  book_identity = secret_scalar  # MUTATION: the ticket book is kept under the secret itself\n"), {4}),
]


def find_the_gate_file_name_that_starts_with(prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with {prefix}, found {matches}")
  return matches[0]


machinery.GATES.clear()  # the phase 2 gates have their own tool; this tool offers the phase 3 gates only
machinery.GATES.update({
  "c3_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c3_2_"), 7, "phase_c3_2_gate_mutation_checks", MUTATIONS_OF_GATE_C3_2),
  "c3_3": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c3_3_"), 4, "phase_c3_3_gate_mutation_checks", MUTATIONS_OF_GATE_C3_3),
  "c3_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c3_4_"), 6, "phase_c3_4_gate_mutation_checks", MUTATIONS_OF_GATE_C3_4),
  "c3_5": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c3_5_"), 4, "phase_c3_5_gate_mutation_checks", MUTATIONS_OF_GATE_C3_5)})
machinery.__doc__ = __doc__  # the command line description

if __name__ == "__main__":
  machinery.main()
