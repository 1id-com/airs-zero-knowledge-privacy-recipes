"""Meta-test of the Phase 4 gates C4.2 (the seven named tests of RC-23, with real proofs), C4.3 (the Mark Publisher), C4.4 (the Python and JavaScript libraries agree on marks, lists, roots,
presentations and the order of refusals) and C4.5 (the demonstration of Appendix A, run for real and judged by others): do they have teeth? (Methodology: a gate that has never been seen
to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private
copy of the library and the checks of a gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation; a mutation that survives means the gate
cannot see that kind of defect and the gate must be strengthened (never the mutation weakened). The copy WITHOUT any mutation (the baseline) must pass first. The real project is never
touched. A mutation may be several coordinated changes in one file (`additional_replacements_in_the_same_file`); the mutations of the JavaScript library are included for the gate that
compares both languages' verdicts (C4.2).

The circuit itself (gate C4.1) has its own mutation tool: tools/mutation_checks_of_the_r8_circuit_for_gate_c4_1.py.

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_4_gates.py --gate c4_0|c4_2|c4_3|c4_4|c4_5|c4_6 [--only NAME ...]
Gate C4.6 (the reference service, run as a real process from its deployment package under Python 3.9): its mutants break the service's runner, its limits, its composite application, the sandbox's
issuer directory and the builder of the deployment files; every mutant starts the gate's real service processes, so a run needs /usr/bin/python3.9 (or AIRS_ZKPR_SERVICE_PYTHON; since DECISIONS F78 also a Python 3.9 on the path, from which the gate makes an interpreter of its own).
Gate C4.0 (the specification files, the frozen snapshot, the parameters of both capacity classes, the parameter verification tool): checks 1-3 are tested by mutants of the specification files, of the
library's recipe loader and of the snapshot tool; check 5 (the parameter verification tool reports damage) is tested by mutants of tools/verify_circuit_parameters.py itself, each switching off ONE of
its steps. Checks 4 and 5 run that tool on the real parameter sets and on damaged scratch copies, so a run of this gate takes about ten minutes for the baseline and up to ten more for each mutant
of the tool that is caught in check 5. DO NOT run this gate's mutation run at the same time as another run of gate C4.0, of tools/verify_circuit_parameters.py or of gate C2.10: they share
build/circuits_for_parameter_verification.
Writes evidence/phase_<gate>_gate_mutation_checks.json (only when every mutation of the gate was selected and all were caught as expected).
The gates may be run at the same time in separate processes (C4.3 takes about ten minutes, C4.2 and C4.4 about half an hour each: every mutant makes real proofs up to the check that fails;
C4.5 runs the demonstration, about a minute per mutant; C4.6 starts real service processes, about half a minute per mutant).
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
MARK_PUBLISHER_CORE_FILE = PYTHON_LIBRARY + "publisher/mark_publisher_core.py"
MARK_PUBLISHER_HTTP_FILE = PYTHON_LIBRARY + "publisher/mark_publisher_wsgi_application.py"
MARKS_LIST_AUDIT_FILE = PYTHON_LIBRARY + "publisher/marks_list_audit.py"
MARK_PUBLISHER_CLIENT_FILE = PYTHON_LIBRARY + "clients/mark_publisher_http_client.py"
MARK_SIGNATURES_FILE = PYTHON_LIBRARY + "core/mark_signatures_and_issuer_key_directories.py"
MARKS_CORE_FILE = PYTHON_LIBRARY + "core/reputation_marks_and_published_marks_lists.py"
SIGNED_MARKS_ROOT_FILE = PYTHON_LIBRARY + "core/signed_marks_root_records.py"
PYTHON_R8_PRESENTATIONS_FILE = PYTHON_LIBRARY + "presentations/invisible_reputation_presentations.py"
JAVASCRIPT_R8_PRESENTATIONS_FILE = JAVASCRIPT_LIBRARY + "presentations/invisible_reputation_presentations.mjs"
JAVASCRIPT_MARKS_CORE_FILE = JAVASCRIPT_LIBRARY + "core/reputation_marks_and_published_marks_lists.mjs"
DEMONSTRATION_PROGRAM_FILE = "tools/demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py"


def make_a_mutation(definition: Tuple, checks_in_which_the_gate_must_fail: set, additional_replacements: Tuple[Tuple[str, str], ...] = ()) -> Mutation:
  name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text = definition
  return Mutation(name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text, checks_in_which_the_gate_must_fail, additional_replacements)


def split_the_indentation_off_the_first_line(text: str) -> Tuple[str, str]:
  first_line = text.split("\n", 1)[0]
  stripped_first_line = first_line.lstrip(" ")
  return first_line[:len(first_line) - len(stripped_first_line)], stripped_first_line


def a_python_condition_that_is_never_true(old_condition_line_with_line_feed: str) -> str:
  """The line `if <condition>:` (or `elif`) becomes `if False:`; the block under it stays, and never runs."""
  indentation, stripped_line = split_the_indentation_off_the_first_line(old_condition_line_with_line_feed)
  keyword = "elif" if stripped_line.startswith("elif ") else "if"
  return f"{indentation}{keyword} False:  # MUTATION: this condition is never true, so what it guards never happens\n"


def a_python_block_that_does_nothing(old_block_text: str) -> str:
  indentation, _stripped_line = split_the_indentation_off_the_first_line(old_block_text)
  return f"{indentation}pass  # MUTATION: the lines that were here are not run\n"


def a_javascript_line_that_is_removed(_old_text: str) -> str:
  return "  // MUTATION: the lines that were here are removed\n"


# ================================================================================================================================================ the exact texts of the Mark Publisher
# (every old text must appear exactly once in its file: the machinery refuses a mutation otherwise; a scratch script looks at all of them, and at whether the mutated file still compiles, before a run)

# ---- intake (mark_publisher_core.py)
PUBLISHER_SIGNATURE_RULE = (
  "      if not mark_is_signed_by_one_of_the_issuers_public_keys(mark, issuer_public_jwks):\n"
  '        raise MarkRefused("signature_invalid", "the signature does not verify under any key of the issuer")\n')
PUBLISHER_UNKNOWN_ISSUER_RULE = (
  "      if not issuer_public_jwks:\n"
  '        raise MarkRefused("issuer_unknown", "the publisher holds no key for this issuer")\n')
PUBLISHER_ISSUER_KEY_LOOKUP = "      issuer_public_jwks = list(self._issuer_key_directory.public_keys_of_this_issuer(mark.issuer_text))\n"
PUBLISHER_WEIGHT_RULE_LINE = "      if not (1 <= mark.weight <= definition.maximum_weight_of_one_mark):\n"
PUBLISHER_SCOPE_RULE_LINE = "      if check_that_text_is_a_canonical_scope_string_and_return_its_origin(mark.scope_text) != mark.issuer_text:\n"
PUBLISHER_REASON_KIND_RULE_LINE = "      if reason_belongs_to != definition.list_kind:\n"
PUBLISHER_ALREADY_EXPIRED_RULE_LINE = "      if expires_at <= now:\n"
PUBLISHER_LIFETIME_RULE_LINE = "      if expires_at - now > definition.maximum_mark_lifetime_in_days * SECONDS_PER_DAY:\n"
PUBLISHER_IDENTICAL_MARK_RULE_LINE = '      if same_digest_row is not None and same_digest_row["status"] == _STATUS_ACTIVE:\n'
PUBLISHER_WITHDRAWN_MARK_RULE = (
  "      if same_digest_row is not None:\n"
  '        raise MarkRefused("mark_was_withdrawn", "this exact mark was withdrawn, and is not taken again; an issuer that corrects a mark sends a new one")\n')
PUBLISHER_SWEEP_AT_INTAKE_AND_THE_START_OF_THE_TICKET_RULE = (
  "      self._end_the_marks_that_have_expired(connection, definition, new_version, now)\n"
  '      if connection.execute("SELECT 1 FROM marks WHERE list_name = ? AND ticket = ? AND status = ?"')
PUBLISHER_TICKET_RULE = (
  '      if connection.execute("SELECT 1 FROM marks WHERE list_name = ? AND ticket = ? AND status = ?", (definition.list_name, encode_field_element_as_wire_text(mark.ticket), _STATUS_ACTIVE)).fetchone() is not None:\n'
  '        raise MarkRefused("mark_ticket_already_has_an_active_mark", "this ticket already has an active mark: one misdeed counts once; withdraw it first to correct it")\n')
PUBLISHER_TICKET_RULE_FIRST_LINE = PUBLISHER_TICKET_RULE.split("\n", 1)[0] + "\n"
PUBLISHER_QUOTA_RULE = (
  "      quota = definition.maximum_active_marks_per_issuer\n"
  '      if quota is not None and connection.execute("SELECT COUNT(*) FROM marks WHERE list_name = ? AND issuer = ? AND status = ?", (definition.list_name, mark.issuer_text, _STATUS_ACTIVE)).fetchone()[0] >= quota:\n'
  '        raise MarkRefused("issuer_quota_reached", "this issuer already has as many active marks on the list as it may have")\n')
PUBLISHER_QUOTA_CONDITION_START = "      if quota is not None and connection.execute("
PUBLISHER_QUOTA_COUNT_OF_ONE_ISSUER = '"SELECT COUNT(*) FROM marks WHERE list_name = ? AND issuer = ? AND status = ?", (definition.list_name, mark.issuer_text, _STATUS_ACTIVE)'
PUBLISHER_QUOTA_COUNT_OF_EVERY_ISSUER = '"SELECT COUNT(*) FROM marks WHERE list_name = ? AND status = ?", (definition.list_name, _STATUS_ACTIVE)'
PUBLISHER_CAPACITY_RULE = (
  '      if connection.execute("SELECT COUNT(*) FROM marks WHERE list_name = ? AND status = ?", (definition.list_name, _STATUS_ACTIVE)).fetchone()[0] >= (1 << definition.marks_tree_depth):\n'
  '        raise MarkRefused("marks_list_is_full", "the list has no free place until a mark expires or is withdrawn")\n')
PUBLISHER_CAPACITY_COMPARISON = ".fetchone()[0] >= (1 << definition.marks_tree_depth):\n"
PUBLISHER_CAPACITY_COMPARISON_ONE_PLACE_TOO_MANY = ".fetchone()[0] > (1 << definition.marks_tree_depth):\n"

# ---- withdrawal
PUBLISHER_WITHDRAWAL_TIME_RULE_LINE = "      if withdrawal.withdrawn_at_unix_seconds - now > ALLOWED_CLOCK_SKEW_IN_SECONDS:\n"
PUBLISHER_WITHDRAWAL_ROW_LOOKUP = ('      row = connection.execute("SELECT status, issuer FROM marks WHERE list_name = ? AND mark_digest = ?", '
                                   "(definition.list_name, withdrawal.mark_digest_hexadecimal)).fetchone()\n")
PUBLISHER_WITHDRAWAL_ROW_LOOKUP_IN_ANY_LIST = ('      row = connection.execute("SELECT status, issuer FROM marks WHERE mark_digest = ?", '
                                               "(withdrawal.mark_digest_hexadecimal,)).fetchone()  # MUTATION: the list is not part of the look-up\n")
PUBLISHER_WITHDRAWAL_ISSUER_RULE_LINE = '      if row is None or row["issuer"] != withdrawal.issuer_text:\n'
PUBLISHER_WITHDRAWAL_SIGNATURE_RULE_LINE = "      if not withdrawal_is_signed_by_one_of_the_issuers_public_keys(withdrawal, issuer_public_jwks):\n"
PUBLISHER_WITHDRAWAL_UPDATE = (
  '      connection.execute("UPDATE marks SET status = ?, ended_in_version = ? WHERE list_name = ? AND mark_digest = ?", '
  "(_STATUS_WITHDRAWN, new_version, definition.list_name, withdrawal.mark_digest_hexadecimal))\n")

# ---- storage, versions, the log
PUBLISHER_WRITE_TRANSACTION_START = '    with self._write_lock, self._connection() as connection:\n      connection.execute("BEGIN IMMEDIATE")\n'
PUBLISHER_WRITE_TRANSACTION_WITHOUT_LOCK_AND_WRITE_LOCK = (
  "    with self._connection() as connection:\n"
  '      connection.execute("BEGIN")  # MUTATION: no serialisation lock and a deferred transaction: two requests can both pass the checks\n')
PUBLISHER_ROLLBACK = '      except BaseException:\n        connection.execute("ROLLBACK")\n'
PUBLISHER_COMMIT_INSTEAD_OF_ROLLBACK = '      except BaseException:\n        connection.execute("COMMIT")  # MUTATION: a refusal keeps what was done before it\n'
PUBLISHER_LOG_PREVIOUS_HASH = '    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL if last is None else last["entry_hash"]\n'
PUBLISHER_SIGNED_ROOT_ISSUE_TIME_AND_DEPTH = "len(marks), int(self._clock()), definition.marks_tree_depth,\n"
PUBLISHER_REISSUE_VERSION = 'definition.list_name, current_version, latest_record["mark_count"], now, definition.marks_tree_depth,\n'
PUBLISHER_REQUESTED_VERSION = '      requested_version = row["current_version"] if list_version is None else list_version\n'
PUBLISHER_SWEEP_COMPARISON_LINE = '      if convert_expires_date_text_to_unix_seconds_of_midnight_utc(row["expires"]) <= now:\n'
PUBLISHER_UPKEEP_CONDITION_LINE = "      if self._end_the_marks_that_have_expired(connection, definition, new_version, now) > 0:\n"
PUBLISHER_PUBLISH_ORDER = ('    rows = connection.execute("SELECT * FROM marks WHERE list_name = ? AND status = ? ORDER BY accepted_sequence", '
                           "(definition.list_name, _STATUS_ACTIVE)).fetchall()\n")
PUBLISHER_PUBLISH_ORDER_NEWEST_FIRST = PUBLISHER_PUBLISH_ORDER.replace("ORDER BY accepted_sequence", "ORDER BY accepted_sequence DESC")
PUBLISHER_MARKS_TABLE_END = "          accepted_in_version INTEGER NOT NULL, ended_in_version INTEGER,\n          PRIMARY KEY (list_name, mark_digest));\n"
PUBLISHER_UNIQUE_INDEX = "        CREATE UNIQUE INDEX IF NOT EXISTS one_active_mark_per_ticket ON marks (list_name, ticket) WHERE status = 'active';\n"

# ---- the marks and signatures
SIGNATURES_DIRECTORY_LOOK_UP = "    return [dict(public_jwk) for public_jwk in self._public_jwks_by_issuer_origin_text.get(issuer_origin_text, [])]\n"
SIGNATURES_DIRECTORY_LOOK_UP_THAT_RETURNS_EVERY_KEY = (
  "    return [dict(public_jwk) for public_jwks in self._public_jwks_by_issuer_origin_text.values() for public_jwk in public_jwks]  # MUTATION: every issuer's keys, for any issuer\n")
MARKS_STRICT_MEMBERS_LINE = "  if not isinstance(json_value, dict) or set(json_value.keys()) != set(MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER):\n"
MARKS_STRICT_MEMBERS_LINE_THAT_ALLOWS_EXTRA_MEMBERS = (
  "  if not isinstance(json_value, dict) or not (set(MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER) <= set(json_value.keys())):  # MUTATION: members beyond the eight are allowed\n")
MARKS_ZERO_TICKET_LINE = "  if ticket == 0 or challenge == 0:\n"
MARKS_SIGNED_TEXT_LINES = '  lines = [MARK_SIGNED_TEXT_FORMAT_TEXT] + [f"{name}={member_values[name]}" for name in MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER]\n'
MARKS_SIGNED_TEXT_LINES_WITHOUT_THE_EXPIRY = (
  '  lines = [MARK_SIGNED_TEXT_FORMAT_TEXT] + [f"{name}={member_values[name]}" for name in MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER if name != "expires"]  # MUTATION: expires is not signed\n')
MARKS_IDENTITY_RETURN = "  return hashlib.sha256(signed_text_of_a_mark(mark)).hexdigest()\n"
MARKS_IDENTITY_RETURN_THAT_COVERS_THE_SIGNATURE = (
  '  return hashlib.sha256(signed_text_of_a_mark(mark) + mark.signature_base64_text.encode("ascii")).hexdigest()  # MUTATION: the identity covers the (replaceable) signature bytes\n')
MARKS_WEIGHT_READER_LINE = '  weight = _require_whole_number_member(json_value["weight"], "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK)\n'
MARKS_WEIGHT_READER_LINE_THAT_ALLOWS_256 = '  weight = _require_whole_number_member(json_value["weight"], "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK + 1)  # MUTATION: 256 is allowed\n'
MARKS_COUNTING_RETURN = "  return (numbers.issuer_field_element != 0 and numbers.issuer_field_element in padded_issuer_numbers and mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar))\n"
MARKS_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS = (
  "  return (numbers.issuer_field_element != 0 and mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar))  # MUTATION: the marks of issuers that are not trusted count\n")
SIGNED_MARKS_ROOT_TEXT_LINE = (
  '    f"{field_name}={integer_values[field_name] if field_name in integer_values else record[field_name]}" for field_name in SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER]\n')


def the_signed_marks_root_text_line_without_the_member(member_name: str) -> str:
  return SIGNED_MARKS_ROOT_TEXT_LINE.replace("SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER]\n",
                                             f'SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER if field_name != "{member_name}"]  # MUTATION: {member_name} is not signed\n')


# ---- the HTTP face
HTTP_NEW_MARK_STATUS = "201 if outcome.mark_was_new else 200,"
HTTP_NEW_MARK_STATUS_ALWAYS_200 = "200,  # MUTATION: a new mark is answered like a repeat"
HTTP_STATUS_CODES_OF_THE_MARK_REFUSALS_PART = '"signature_invalid": 401, "mark_was_withdrawn": 409, "mark_ticket_already_has_an_active_mark": 409,'
HTTP_STATUS_CODES_OF_THE_MARK_REFUSALS_PART_WITH_A_WRONG_CODE = '"signature_invalid": 401, "mark_was_withdrawn": 400, "mark_ticket_already_has_an_active_mark": 409,'
HTTP_STATUS_CODES_OF_THE_WITHDRAWAL_REFUSALS_PART = '"withdrawal_time_invalid": 400, "mark_unknown": 404, "issuer_unknown": 403,'
HTTP_STATUS_CODES_OF_THE_WITHDRAWAL_REFUSALS_PART_WITH_A_WRONG_CODE = '"withdrawal_time_invalid": 400, "mark_unknown": 400, "issuer_unknown": 403,'
HTTP_PUBLIC_READ_HEADERS = '    extra = [("Access-Control-Allow-Origin", "*"), ("Cache-Control", "public, max-age=30")] if is_public_read else [("Cache-Control", "no-store")]\n'
HTTP_PUBLIC_READ_HEADERS_WITHOUT_CORS = '    extra = [("Cache-Control", "public, max-age=30")] if is_public_read else [("Cache-Control", "no-store")]  # MUTATION: no CORS header on public reads\n'
HTTP_POST_ANSWER_CACHE_HEADER = 'if is_public_read else [("Cache-Control", "no-store")]\n'
HTTP_POST_ANSWER_WITHOUT_CACHE_HEADER = "if is_public_read else []  # MUTATION: a POST answer may be cached\n"
HTTP_BODY_SIZE_LINE = "    if declared_content_length > MAXIMUM_REQUEST_BODY_OCTETS:\n"
HTTP_CONTENT_TYPE_LINE = '    if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/json":\n'
HTTP_QUERY_ON_POST_LINE = "    if query_string:\n"
HTTP_QUERY_NAME_LINE = "      if name not in allowed_names or len(value_list) != 1:\n"
HTTP_QUERY_NAME_LINE_THAT_ACCEPTS_ANY_NAME = "      if len(value_list) != 1:  # MUTATION: a parameter that the path does not know is accepted\n"
HTTP_METHOD_LINE = "    if method != required_method:\n"
HTTP_OPTIONS_LINE = '    if method == "OPTIONS" and path in MARKS_PATHS and path not in (API_PATH_PREFIX + "/marks", API_PATH_PREFIX + "/mark-withdrawals"):\n'
HTTP_OPTIONS_LINE_THAT_ALSO_ALLOWS_THE_POST_PATHS = '    if method == "OPTIONS" and path in MARKS_PATHS:  # MUTATION: the paths that take a POST answer a pre-flight request too\n'
HTTP_LENGTH_REQUIRED_LINE = "    if declared_content_length is None:\n"
HTTP_LENGTH_MALFORMED_LINE = "    if declared_content_length == -1:\n"
HTTP_BODY_MEMBERS_LINE = '    if not isinstance(document, dict) or set(document.keys()) != {"list", member_name} or not isinstance(document["list"], str):\n'
HTTP_BODY_MEMBERS_LINE_THAT_ALLOWS_EXTRA_MEMBERS = (
  '    if not isinstance(document, dict) or not ({"list", member_name} <= set(document.keys())) or not isinstance(document["list"], str):  # MUTATION: members beyond list and the item are allowed\n')
HTTP_LISTING_DESCRIPTION = '"description": summary.description_text,'
HTTP_LISTING_DESCRIPTION_THAT_NAMES_AN_AGENT = '"description": summary.description_text + " (kept for the agent)",'
CLIENT_VERIFY_LINE = "      verify_signed_marks_root_record_against_trusted_publisher_keys(record, self._trusted_publisher_public_keys_hexadecimal)\n"
CLIENT_LIST_NAME_LINE = '    if record.get("list_name") != expected_list_name:\n'

# ---- the relying party's cache of signed marks roots (clients/mark_publisher_http_client.py, class TrustedMarksRootsCache; gate check 10)
CACHE_LISTS_LINE = "    for list_name in self._list_names:\n"
CACHE_LISTS_LINE_THAT_ASKS_ABOUT_THE_FIRST_LIST_ONLY = "    for list_name in self._list_names[:1]:  # MUTATION: only the first of the lists is asked about\n"
CACHE_WINDOW_FRAGMENT = "fetch_signed_marks_root_records(list_name, now - self._maximum_root_age_in_seconds)"
CACHE_WINDOW_FRAGMENT_THAT_ASKS_FOR_EVERY_ROOT_EVER_SIGNED = "fetch_signed_marks_root_records(list_name, 0)"
CACHE_NEWEST_RECORD_LINE = "        if key not in fetched or fetched[key].issued_at < trusted.issued_at:\n"
CACHE_NEWEST_RECORD_LINE_THAT_KEEPS_THE_FIRST_RECORD_OF_A_VERSION = "        if key not in fetched:  # MUTATION: of two records of one version the OLDER one (the first fetched) is kept\n"
CACHE_REPLACES_WHAT_IT_HOLDS_LINE = "    self._trusted_roots_by_list_name_and_version = fetched\n"
CACHE_ADDS_TO_WHAT_IT_HOLDS_LINE = "    self._trusted_roots_by_list_name_and_version.update(fetched)  # MUTATION: a root that has aged out of the window is never dropped\n"
CACHE_REFRESH_IS_DUE_LINE = "    if self._last_refresh_at is None or self._clock() - self._last_refresh_at >= self._minimum_seconds_between_refreshes:\n"
CACHE_REFRESH_IS_DUE_ONLY_BEFORE_THE_FIRST_FETCH_LINE = "    if self._last_refresh_at is None:  # MUTATION: after the first fetch the publisher is never asked again\n"
CACHE_REFRESH_IS_DUE_ALWAYS_LINE = "    if True:  # MUTATION: the publisher is asked on every call, whatever the minimum time between refreshes\n"
CACHE_FAILURE_RAISES_ONLY_BEFORE_THE_FIRST_FETCH_LINE = "        if self._last_refresh_at is None:\n"
CACHE_FAILURE_ALWAYS_RAISES_LINE = "        if True:  # MUTATION: a failure always raises, even when older roots could still be served\n"
CACHE_WAITS_AFTER_A_FAILURE_LINE = "        self._last_refresh_at = self._clock()  # do not hammer a publisher that is down\n"
CACHE_DOES_NOT_WAIT_AFTER_A_FAILURE_LINE = "        pass  # MUTATION: a publisher that is down is asked again on the very next call\n"
CACHE_CLEARS_THE_FAILURE_TEXT_LINE = ("    self.last_refresh_failure_text = None  # the publisher answered and every record was trusted: an earlier failure no longer describes this cache "
                                      "(gate C4.3 check 10 asserts it)\n")
CACHE_NEVER_CLEARS_THE_FAILURE_TEXT_LINE = "    pass  # MUTATION: a failure that was recorded once is reported for ever, even after the publisher has answered again\n"

# ---- the audit (marks_list_audit.py)
AUDIT_UNREADABLE_RETURN = '    return [f"the marks list cannot be read: {problem}"]\n'
AUDIT_ROOT_VERIFICATION = "    verify_signed_marks_root_record_against_trusted_publisher_keys(signed_marks_root_record, list(trusted_mark_publisher_public_keys_hexadecimal))\n"
AUDIT_RULES_SWITCHED_OFF_BY_NAME = {
  "the_audit_does_not_compare_the_list_name_and_version_with_the_signed_root": (
    "a published list that is signed for another list or version passes", '  if signed_marks_root_record["list_name"] != published_marks_list.list_name or signed_marks_root_record["list_version"] != published_marks_list.list_version:\n'),
  "the_audit_does_not_compare_the_tree_depth": ("a signed root for a tree of another depth passes", '  if signed_marks_root_record["tree_depth"] != expected_marks_tree_depth:\n'),
  "the_audit_does_not_compare_the_mark_count": ("a signed root that counts other marks than the list holds passes", '  if signed_marks_root_record["mark_count"] != len(published_marks_list.marks):\n'),
  "the_audit_does_not_notice_too_many_marks": ("a list that holds more marks than the tree has places passes", "  if len(published_marks_list.marks) > (1 << expected_marks_tree_depth):\n"),
  "the_audit_does_not_recompute_the_root": (
    "a list whose marks do not make the signed root passes",
    '      if compute_root_of_the_marks_tree_of_marks(published_marks_list.marks, expected_marks_tree_depth) != decode_field_element_from_wire_text(signed_marks_root_record["root"], "root"):\n'),
  "the_audit_does_not_notice_the_same_mark_twice": ("one signed mark published twice passes", "    if digest in digests_seen:\n"),
  "the_audit_does_not_notice_two_marks_for_one_ticket": ("two active marks for one ticket pass", "    if mark.ticket in tickets_seen:\n"),
  "the_audit_does_not_notice_a_reason_of_the_other_kind": ("a good mark on a bad list passes", "      if decide_which_list_a_reason_belongs_to(mark.reason) != expected_list_kind:\n"),
  "the_audit_does_not_notice_another_issuers_scope": ("a mark for a visit to somebody else passes", "      if check_that_text_is_a_canonical_scope_string_and_return_its_origin(mark.scope_text) != mark.issuer_text:\n"),
  "the_audit_does_not_notice_a_weight_out_of_range": ("a mark of weight 0 or more than the maximum passes", "    if not (1 <= mark.weight <= maximum_weight_of_one_mark):\n"),
  "the_audit_does_not_notice_an_expired_mark": ("an expired mark that still counts passes", "    if convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text) <= now_unix_seconds:\n"),
  "the_audit_does_not_notice_an_issuer_without_a_key": ("a mark of an issuer whose key nobody knows passes", "    if not issuer_public_jwks:\n"),
  "the_audit_does_not_check_the_signature_of_a_mark": ("a mark with a signature that does not verify passes", "    elif not mark_is_signed_by_one_of_the_issuers_public_keys(mark, issuer_public_jwks):\n"),
  "the_log_audit_does_not_check_the_members_of_an_entry": ("a log entry of the wrong shape passes", "    if not isinstance(entry, dict) or set(entry.keys()) != _LOG_ENTRY_MEMBER_NAMES:\n"),
  "the_log_audit_does_not_check_the_sequence_numbers": (
    "a dropped, repeated or reordered log entry passes", '    if isinstance(entry["sequence_number"], bool) or entry["sequence_number"] != expected_sequence_number:\n'),
  "the_log_audit_does_not_check_the_previous_hash": ("a log entry that does not follow the one before it passes", '    if entry["previous_entry_hash"] != previous_hash:\n'),
  "the_log_audit_does_not_check_the_list_name_of_a_record": ("a log that holds a record of another list passes", '    if record["list_name"] != expected_list_name:\n'),
  "the_log_audit_does_not_recompute_the_entry_hash": ("a log entry whose content was changed passes", '    if entry["entry_hash"] != recomputed:\n'),
  "the_log_audit_does_not_check_the_version_steps": (
    "a log whose list version jumps passes", '      if record["list_version"] not in (previous_record["list_version"], previous_record["list_version"] + 1):\n'),
  "the_log_audit_does_not_check_a_reissued_record": (
    "a re-issued record that changes the root of its version passes",
    '      if record["list_version"] == previous_record["list_version"] and (record["root"] != previous_record["root"] or record["mark_count"] != previous_record["mark_count"]):\n'),
  "the_log_audit_does_not_check_the_issue_times": ("a log whose issue time goes backwards passes", '      if record["issued_at"] < previous_record["issued_at"]:\n')}

# ================================================================================================================================================ the texts of recipe R8 (C4.2)
PYTHON_PROVER_REFUSAL_LINE = "  if total_weight_that_counts >= refuse_at:\n"
PYTHON_PROVER_REFUSAL_LINE_THAT_ALLOWS_THE_TOTAL_TO_EQUAL_REFUSE_AT = "  if total_weight_that_counts > refuse_at:  # MUTATION: a total that equals refuse_at is allowed\n"
PYTHON_PROVER_REFUSAL_LINE_THAT_REFUSES_ONE_EARLY = "  if total_weight_that_counts >= refuse_at - 1:  # MUTATION: refuses one weight before the limit\n"
PYTHON_PROVER_MARKS_ROOT_COMPARISON_LINE = "  if computed_marks_root != trusted_marks_root.root:\n"
PYTHON_PROVER_TRUST_STEP_FOR_THE_MARKS_ROOT = "    trusted_marks_root = trust_signed_marks_root(dict(signed_marks_root_record), trusted_mark_publisher_public_keys_hexadecimal)\n"
PYTHON_PROVER_TRUST_STEP_FOR_THE_MARKS_ROOT_THAT_TRUSTS_ANY_SIGNER = (
  '    trusted_marks_root = trust_signed_marks_root(dict(signed_marks_root_record), [signed_marks_root_record["publisher_public_key"]])  # MUTATION: the root is trusted for whoever signed it\n')
PYTHON_PROVER_REFUSE_AT_RANGE_LINE = "  if isinstance(refuse_at, bool) or not isinstance(refuse_at, int) or not (1 <= refuse_at <= largest_refuse_at):\n"
PYTHON_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ONE_TOO_MANY = (
  "  if isinstance(refuse_at, bool) or not isinstance(refuse_at, int) or not (1 <= refuse_at <= largest_refuse_at + 1):  # MUTATION: one above the largest refuse_at is allowed\n")
PYTHON_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ZERO = (
  "  if isinstance(refuse_at, bool) or not isinstance(refuse_at, int) or not (0 <= refuse_at <= largest_refuse_at):  # MUTATION: refuse_at 0 is allowed\n")
PYTHON_VERIFIER_SCOPE_LINE = '  if presentation["scope"] != expected_scope_text:\n'
PYTHON_VERIFIER_CHALLENGE_LINE = "  if presented_challenge != expected_challenge_field_element:\n"
PYTHON_VERIFIER_ISSUERS_LINE = "  if presented_trusted_issuers != list(trusted_issuers):\n"
PYTHON_VERIFIER_REFUSE_AT_LINE = "  if presented_refuse_at != refuse_at:\n"
PYTHON_VERIFIER_MARKS_LIST_LINE = "  if presented_marks_list_name != marks_list_name:\n"
PYTHON_VERIFIER_PROOF_CALL = (
  "  reject_unless_groth16_proof_verifies(\n"
  "    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))\n")
PYTHON_VERIFIER_CHALLENGE_REGISTRY_LINE = "  if not challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
PYTHON_VERIFIER_MARKS_ROOT_MATCH_LINE = "  matching_roots = [item for item in trusted_signed_marks_roots if item.list_name == presented_marks_list_name and item.root == presented_marks_root]\n"
PYTHON_VERIFIER_MARKS_ROOT_MATCH_LINE_THAT_IGNORES_THE_LIST_NAME = (
  "  matching_roots = [item for item in trusted_signed_marks_roots if item.root == presented_marks_root]  # MUTATION: a root counts for any list\n")

JAVASCRIPT_PROVER_REFUSAL_LINE = "  if (total_weight_that_counts >= BigInt(refuse_at)) {\n"
JAVASCRIPT_PROVER_REFUSAL_LINE_THAT_ALLOWS_THE_TOTAL_TO_EQUAL_REFUSE_AT = "  if (total_weight_that_counts > BigInt(refuse_at)) {  // MUTATION: a total that equals refuse_at is allowed\n"
JAVASCRIPT_PROVER_MARKS_ROOT_COMPARISON = (
  "  if (computed_marks_root !== trusted_marks_root.root) {\n"
  '    throw new PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the root computed from the marks differs from the signed marks root");\n'
  "  }\n")
JAVASCRIPT_PROVER_REFUSE_AT_RANGE_LINE = (
  '  if (typeof refuse_at !== "number" || !Number.isInteger(refuse_at) || !(refuse_at >= 1 && refuse_at <= largest_refuse_at)) {\n')
JAVASCRIPT_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ONE_TOO_MANY = (
  '  if (typeof refuse_at !== "number" || !Number.isInteger(refuse_at) || !(refuse_at >= 1 && refuse_at <= largest_refuse_at + 1)) {  // MUTATION: one above the largest refuse_at is allowed\n')
JAVASCRIPT_VERIFIER_SCOPE_LINE = '  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n'
JAVASCRIPT_VERIFIER_CHALLENGE_LINE = '  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }\n'
JAVASCRIPT_VERIFIER_ISSUERS_BLOCK = (
  "  if (presented_trusted_issuers.length !== trusted_issuers.length || presented_trusted_issuers.some((item, index) => item !== trusted_issuers[index])) {\n"
  '    throw new PresentationRejectedWithReasonCode("trusted_issuers_mismatch");\n'
  "  }\n")
JAVASCRIPT_VERIFIER_REFUSE_AT_LINE = '  if (presented_refuse_at !== refuse_at) { throw new PresentationRejectedWithReasonCode("refuse_at_mismatch"); }\n'
JAVASCRIPT_VERIFIER_PROOF_CALL = (
  "  await reject_unless_groth16_proof_verifies(\n"
  "    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));\n")
JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK = (
  "  if (!(await challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n"
  '    throw new PresentationRejectedWithReasonCode("challenge_already_used");\n'
  "  }\n")
JAVASCRIPT_COUNTING_RETURN = (
  "  return numbers.issuer_field_element !== 0n && padded_issuer_numbers.includes(numbers.issuer_field_element) && mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar);\n")
JAVASCRIPT_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS = (
  "  return numbers.issuer_field_element !== 0n && mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar);  // MUTATION: the marks of issuers that are not trusted count\n")
JAVASCRIPT_WEIGHT_READER_LINE = '  const weight = require_whole_number_member(json_value.weight, "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK);\n'
JAVASCRIPT_WEIGHT_READER_LINE_THAT_ALLOWS_256 = '  const weight = require_whole_number_member(json_value.weight, "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK + 1);  // MUTATION: 256 is allowed\n'

# ================================================================================================================================================ the texts of C4.4 (both languages agree)
JAVASCRIPT_MARK_SIGNATURES_FILE = JAVASCRIPT_LIBRARY + "core/mark_signatures_and_issuer_key_directories.mjs"
JAVASCRIPT_SIGNED_MARKS_ROOT_FILE = JAVASCRIPT_LIBRARY + "core/signed_marks_root_records.mjs"
JAVASCRIPT_CHALLENGE_REGISTRY_FILE = JAVASCRIPT_LIBRARY + "core/single_use_challenge_registry.mjs"

# ---- marks, signatures, dates, reasons (check 1)
JAVASCRIPT_MARK_COUNTS_LINE = "  return now_unix_seconds < convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text);\n"
JAVASCRIPT_MARK_COUNTS_LINE_THAT_COUNTS_AT_MIDNIGHT = "  return now_unix_seconds <= convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text);  // MUTATION: a mark still counts at 00:00:00 UTC of its date\n"
PYTHON_MARK_COUNTS_LINE = "  return now_unix_seconds < convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text)\n"
PYTHON_MARK_COUNTS_LINE_THAT_COUNTS_AT_MIDNIGHT = "  return now_unix_seconds <= convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text)  # MUTATION: a mark still counts at 00:00:00 UTC of its date\n"
JAVASCRIPT_CALENDAR_LINE = ("  if (month < 1 || month > 12 || day < 1 || calendar_date.getUTCFullYear() !== year || calendar_date.getUTCMonth() !== month - 1 || calendar_date.getUTCDate() !== day) {\n")
JAVASCRIPT_CALENDAR_LINE_THAT_LETS_A_DATE_ROLL_OVER = "  if (month < 1 || month > 12 || day < 1) {  // MUTATION: 2027-02-29 is read as 2027-03-01\n"
PYTHON_CALENDAR_LINE = "    calendar_date = datetime.date(year, month, day)\n"
PYTHON_CALENDAR_LINE_THAT_CLAMPS_THE_DAY = "    calendar_date = datetime.date(year, month, min(day, 28))  # MUTATION: the 29th, 30th and 31st are read as the 28th\n"
JAVASCRIPT_BAD_REASON_LINE = "  if (REASONS_OF_MARKS_ON_THE_BAD_LIST.includes(reason)) { return LIST_KIND_BAD; }\n"
JAVASCRIPT_BAD_REASON_LINE_THAT_GIVES_THE_GOOD_LIST = "  if (REASONS_OF_MARKS_ON_THE_BAD_LIST.includes(reason)) { return LIST_KIND_GOOD; }  // MUTATION: a bad reason is put on the good list\n"
PYTHON_BAD_REASON_BLOCK = "  if reason in REASONS_OF_MARKS_ON_THE_BAD_LIST:\n    return LIST_KIND_BAD\n"
PYTHON_BAD_REASON_BLOCK_THAT_GIVES_THE_GOOD_LIST = "  if reason in REASONS_OF_MARKS_ON_THE_BAD_LIST:\n    return LIST_KIND_GOOD  # MUTATION: a bad reason is put on the good list\n"
JAVASCRIPT_SIGNED_TEXT_RETURN = '  return new Uint8Array(Buffer.from(lines.join("\\n") + "\\n", "utf8"));\n'
JAVASCRIPT_SIGNED_TEXT_RETURN_WITHOUT_THE_FINAL_LINE_FEED = '  return new Uint8Array(Buffer.from(lines.join("\\n"), "utf8"));  // MUTATION: the signed text has no line feed after its last line\n'
PYTHON_SIGNED_TEXT_RETURN = '  return ("\\n".join(lines) + "\\n").encode("utf-8")\n'
PYTHON_SIGNED_TEXT_RETURN_WITHOUT_THE_FINAL_LINE_FEED = '  return ("\\n".join(lines)).encode("utf-8")  # MUTATION: the signed text has no line feed after its last line\n'
JAVASCRIPT_SIGNED_MEMBERS_CONSTANT = 'MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.filter((name) => name !== "signature"));\n'
JAVASCRIPT_SIGNED_MEMBERS_CONSTANT_THAT_LEAVES_OUT_THE_SCOPE = 'MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.filter((name) => name !== "signature" && name !== "scope"));  // MUTATION: the scope is not signed\n'
JAVASCRIPT_MARK_SIGNATURE_RETURN = "  return signature_verifies_under_one_of_the_public_keys(mark.signature_base64_text, signed_text_of_a_mark(mark), issuer_public_jwks);\n"
JAVASCRIPT_WITHDRAWAL_SIGNATURE_RETURN = (
  "  return signature_verifies_under_one_of_the_public_keys(\n"
  "    withdrawal.signature_base64_text, signed_text_of_a_withdrawal(withdrawal.mark_digest_hexadecimal, withdrawal.issuer_text, withdrawal.withdrawn_at_unix_seconds), issuer_public_jwks);\n")
PYTHON_MARK_SIGNATURE_RETURN = "  return _signature_verifies_under_one_of_the_public_keys(mark.signature_base64_text, signed_text_of_a_mark(mark), issuer_public_jwks)\n"
PYTHON_WITHDRAWAL_SIGNATURE_RETURN = (
  "  return _signature_verifies_under_one_of_the_public_keys(\n"
  "    withdrawal.signature_base64_text, signed_text_of_a_withdrawal(withdrawal.mark_digest_hexadecimal, withdrawal.issuer_text, withdrawal.withdrawn_at_unix_seconds), issuer_public_jwks)\n")

# ---- marks lists, leaves, totals, the largest refuse_at (check 2)
JAVASCRIPT_PADDING_LEAF_RETURN = "  return compute_leaf_of_the_numbers_of_a_mark(PADDING_MARK_NUMBERS);\n"
JAVASCRIPT_PADDING_LEAF_RETURN_THAT_IS_ZERO = "  return 0n;  // MUTATION: the padding leaf is 0, not the leaf of the padding mark\n"
PYTHON_PADDING_LEAF_RETURN = "  return compute_leaf_of_the_numbers_of_a_mark(PADDING_MARK_NUMBERS)\n"
PYTHON_PADDING_LEAF_RETURN_THAT_IS_ZERO = "  return 0  # MUTATION: the padding leaf is 0, not the leaf of the padding mark\n"
JAVASCRIPT_LIST_MEMBERS_LINE = "    format: PUBLISHED_MARKS_LIST_FORMAT_TEXT, list_name: published_marks_list.list_name, list_version: published_marks_list.list_version,\n"
JAVASCRIPT_LIST_MEMBERS_LINE_IN_ANOTHER_ORDER = "    list_version: published_marks_list.list_version, format: PUBLISHED_MARKS_LIST_FORMAT_TEXT, list_name: published_marks_list.list_name,  // MUTATION: another member order\n"
JAVASCRIPT_LIST_SHAPE_LINE = ("  if (present_names.length !== PUBLISHED_MARKS_LIST_MEMBER_NAMES.length || !PUBLISHED_MARKS_LIST_MEMBER_NAMES.every((name) => present_names.includes(name))) {\n")
JAVASCRIPT_LIST_SHAPE_LINE_THAT_ALLOWS_EXTRA_MEMBERS = "  if (!PUBLISHED_MARKS_LIST_MEMBER_NAMES.every((name) => present_names.includes(name))) {  // MUTATION: members beyond the four are allowed\n"
PYTHON_LIST_SHAPE_LINE = "  if not isinstance(document, dict) or set(document.keys()) != set(PUBLISHED_MARKS_LIST_MEMBER_NAMES):\n"
PYTHON_LIST_SHAPE_LINE_THAT_ALLOWS_EXTRA_MEMBERS = (
  "  if not isinstance(document, dict) or not set(PUBLISHED_MARKS_LIST_MEMBER_NAMES) <= set(document.keys()):  # MUTATION: members beyond the four are allowed\n")
JAVASCRIPT_LIST_VERSION_LINE = ('    if (!(Number.isSafeInteger(list_version) && list_version >= 0 && list_version <= MAXIMUM_SAFE_INTEGER)) '
                                '{ throw new MarkError("list_version must be an integer from 0 to 9007199254740991"); }\n')
JAVASCRIPT_LIST_VERSION_LINE_THAT_ALLOWS_A_FRACTION = ('    if (!(typeof list_version === "number" && list_version >= 0 && list_version <= MAXIMUM_SAFE_INTEGER)) '
                                                       '{ throw new MarkError("list_version must be an integer from 0 to 9007199254740991"); }  // MUTATION: 0.5 is a version\n')
PYTHON_LIST_VERSION_LINE = "    if not (type(list_version) is int and 0 <= list_version <= _MAXIMUM_SAFE_INTEGER):\n"
PYTHON_LIST_VERSION_LINE_THAT_ALLOWS_A_FRACTION = "    if not (isinstance(list_version, (int, float)) and 0 <= list_version <= _MAXIMUM_SAFE_INTEGER):  # MUTATION: 0.5 is a version\n"
JAVASCRIPT_LEAVES_RETURN = "  return [...marks.map((mark) => compute_leaf_of_a_mark(mark)), ...new Array(capacity - marks.length).fill(padding_leaf)];\n"
JAVASCRIPT_LEAVES_RETURN_WITH_THE_PADDING_FIRST = (
  "  return [...new Array(capacity - marks.length).fill(padding_leaf), ...marks.map((mark) => compute_leaf_of_a_mark(mark))];  // MUTATION: the padding comes before the marks\n")
PYTHON_LEAVES_RETURN = "  return [compute_leaf_of_a_mark(mark) for mark in marks] + [padding_leaf] * (capacity - len(marks))\n"
PYTHON_LEAVES_RETURN_WITH_THE_PADDING_FIRST = (
  "  return [padding_leaf] * (capacity - len(marks)) + [compute_leaf_of_a_mark(mark) for mark in marks]  # MUTATION: the padding comes before the marks\n")
JAVASCRIPT_OWNERSHIP_RETURN = "  return compute_interaction_ticket(numbers.scope_field_element, secret_scalar, numbers.challenge_field_element) === numbers.ticket_field_element;\n"
JAVASCRIPT_OWNERSHIP_RETURN_THAT_OWNS_EVERY_MARK = "  return true;  // MUTATION: every mark with a ticket is the holder's own\n"
PYTHON_OWNERSHIP_RETURN = "  return compute_interaction_ticket(numbers.scope_field_element, secret_scalar, numbers.challenge_field_element) == numbers.ticket_field_element\n"
PYTHON_OWNERSHIP_RETURN_THAT_OWNS_EVERY_MARK = "  return True  # MUTATION: every mark with a ticket is the holder's own\n"
JAVASCRIPT_LARGEST_REFUSE_AT_RETURN = "  return 2 ** (WEIGHT_BIT_COUNT_OF_THE_CIRCUIT + marks_tree_depth) - 1;\n"
JAVASCRIPT_LARGEST_REFUSE_AT_RETURN_THAT_SHIFTS_ON_32_BITS = "  return (1 << (WEIGHT_BIT_COUNT_OF_THE_CIRCUIT + marks_tree_depth)) - 1;  // MUTATION: the defect that gate C4.4 found: a 32-bit shift\n"

# ---- signed marks roots (check 3)
PYTHON_MARKS_ROOT_SIGNATURE_BLOCK = (
  "  try:\n"
  "    public_key.verify(signature, signed_text)\n"
  "  except InvalidSignature as problem:\n"
  '    raise SignedMarksRootRecordError("the signature does not verify") from problem\n')
JAVASCRIPT_MARKS_ROOT_SIGNATURE_LINE = (
  '  if (!ed25519_verify_signature_octets(public_key_octets, signed_text, signature)) { throw new SignedMarksRootRecordError("the signature does not verify"); }\n')
PYTHON_MARKS_ROOT_CAPACITY_BLOCK = '  if integer_values["mark_count"] > (1 << integer_values["tree_depth"]):\n    raise SignedMarksRootRecordError("mark_count exceeds the capacity of the tree")\n'
JAVASCRIPT_MARKS_ROOT_CAPACITY_LINE = (
  '  if (BigInt(integer_values.mark_count) > (1n << BigInt(integer_values.tree_depth))) { throw new SignedMarksRootRecordError("mark_count exceeds the capacity of the tree"); }\n')
PYTHON_MARKS_ROOT_KEY_TEXT_LINE = '    decode_lowercase_hexadecimal_text_of_exact_octet_count(record["publisher_public_key"], 32, "publisher_public_key")\n'
JAVASCRIPT_MARKS_ROOT_KEY_TEXT_LINE = '    decode_lowercase_hexadecimal_text_of_exact_octet_count(record.publisher_public_key, 32, "publisher_public_key");\n'
JAVASCRIPT_MARKS_ROOT_DEPTH_CONSTANT = "const MAXIMUM_TREE_DEPTH = Number(PROTOCOL_CONVENTIONS.merkle_tree.maximum_supported_depth);\n"
JAVASCRIPT_MARKS_ROOT_DEPTH_CONSTANT_THAT_STOPS_AT_20 = "const MAXIMUM_TREE_DEPTH = 20;  // MUTATION: the protocol supports trees up to depth 32\n"

# ---- presentations made in one language and judged in the other (check 4), the order of the refusals (check 5), the spending of a challenge (check 6)
JAVASCRIPT_PRESENTATION_MEMBERS_LINE = "    refuse_at, scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), ticket: encode_field_element_as_wire_text(ticket),\n"
JAVASCRIPT_PRESENTATION_MEMBERS_LINE_WITH_REFUSE_AT_AS_TEXT = (
  "    refuse_at: String(refuse_at), scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), ticket: encode_field_element_as_wire_text(ticket),  // MUTATION: refuse_at is written as text\n")
JAVASCRIPT_VERIFIER_PUBLIC_VALUES_LINE = "    marks_root: trusted_marks_root.root, refuse_at: BigInt(refuse_at) };\n"
JAVASCRIPT_VERIFIER_PUBLIC_VALUES_LINE_WITH_THE_LIST_ROOT_AS_MARKS_ROOT = "    marks_root: trusted_root.root, refuse_at: BigInt(refuse_at) };  // MUTATION: the root of the list of agents stands for the marks root\n"
PYTHON_VERIFIER_PUBLIC_VALUES_FRAGMENT = '"challenge": expected_challenge_field_element, "marks_root": trusted_marks_root.root, "refuse_at": refuse_at}'
PYTHON_VERIFIER_PUBLIC_VALUES_FRAGMENT_WITH_THE_LIST_ROOT_AS_MARKS_ROOT = (
  '"challenge": expected_challenge_field_element, "marks_root": trusted_root.root, "refuse_at": refuse_at}  # MUTATION: the root of the list of agents stands for the marks root')
JAVASCRIPT_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK = JAVASCRIPT_VERIFIER_SCOPE_LINE + JAVASCRIPT_VERIFIER_CHALLENGE_LINE
JAVASCRIPT_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK_IN_THE_OTHER_ORDER = JAVASCRIPT_VERIFIER_CHALLENGE_LINE + JAVASCRIPT_VERIFIER_SCOPE_LINE
PYTHON_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK = (
  '  if presentation["scope"] != expected_scope_text:\n'
  '    raise PresentationRejectedWithReasonCode("scope_mismatch")\n'
  "  if presented_challenge != expected_challenge_field_element:\n"
  '    raise PresentationRejectedWithReasonCode("challenge_mismatch")\n')
PYTHON_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK_IN_THE_OTHER_ORDER = (
  "  if presented_challenge != expected_challenge_field_element:\n"
  '    raise PresentationRejectedWithReasonCode("challenge_mismatch")\n'
  '  if presentation["scope"] != expected_scope_text:\n'
  '    raise PresentationRejectedWithReasonCode("scope_mismatch")\n')
PYTHON_VERIFIER_REFUSE_AT_AND_MARKS_LIST_BLOCK = (
  "  if presented_refuse_at != refuse_at:\n"
  '    raise PresentationRejectedWithReasonCode("refuse_at_mismatch")\n'
  "  if presented_marks_list_name != marks_list_name:\n"
  '    raise PresentationRejectedWithReasonCode("marks_list_mismatch")\n')
PYTHON_VERIFIER_REFUSE_AT_AND_MARKS_LIST_BLOCK_IN_THE_OTHER_ORDER = (
  "  if presented_marks_list_name != marks_list_name:\n"
  '    raise PresentationRejectedWithReasonCode("marks_list_mismatch")\n'
  "  if presented_refuse_at != refuse_at:\n"
  '    raise PresentationRejectedWithReasonCode("refuse_at_mismatch")\n')
JAVASCRIPT_VERIFIER_TWO_ROOTS_BLOCK = (
  "  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(\n"
  "    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);\n"
  "  const trusted_marks_root = select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(\n"
  "    presented_marks_list_name, presented_marks_root, trusted_signed_marks_roots, maximum_root_age_in_seconds, marks_tree_depth, now);\n")
JAVASCRIPT_VERIFIER_TWO_ROOTS_BLOCK_IN_THE_OTHER_ORDER = (
  "  const trusted_marks_root = select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(\n"
  "    presented_marks_list_name, presented_marks_root, trusted_signed_marks_roots, maximum_root_age_in_seconds, marks_tree_depth, now);\n"
  "  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(\n"
  "    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);\n")
JAVASCRIPT_VERIFIER_PROOF_DECODE_LINE = "  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);\n"
JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK_WITH_ITS_FIRST_LINE = (
  "  const challenges = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS; // `??`: an empty custom registry is still the caller's\n" + JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK)
JAVASCRIPT_VERIFIER_CHALLENGE_SPENT_BEFORE_THE_PROOF = (
  "  const challenges = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS;\n" + JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK.rstrip("\n") +
  "  // MUTATION: the challenge is spent before the proof is looked at\n" + JAVASCRIPT_VERIFIER_PROOF_DECODE_LINE)
PYTHON_VERIFIER_PROOF_DECODE_LINE = '  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])\n'
PYTHON_VERIFIER_CHALLENGE_REGISTRY_BLOCK_WITH_ITS_FIRST_LINE = (
  "  challenges = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's\n"
  + PYTHON_VERIFIER_CHALLENGE_REGISTRY_LINE + '    raise PresentationRejectedWithReasonCode("challenge_already_used")\n')
PYTHON_VERIFIER_CHALLENGE_SPENT_BEFORE_THE_PROOF = (
  "  challenges = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry\n" + PYTHON_VERIFIER_CHALLENGE_REGISTRY_LINE +
  '    raise PresentationRejectedWithReasonCode("challenge_already_used")  # MUTATION: the challenge is spent before the proof is looked at\n' + PYTHON_VERIFIER_PROOF_DECODE_LINE)
JAVASCRIPT_REGISTRY_METHOD_LINE = "  try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text) {\n"
JAVASCRIPT_REGISTRY_METHOD_LINE_THAT_IS_ASYNCHRONOUS = "  async try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text) {\n"
JAVASCRIPT_REGISTRY_CHECK_LINE = "    if (this._forget_at_unix_seconds_by_accepted_challenge.has(challenge_value)) { return false; }\n"
JAVASCRIPT_REGISTRY_CHECK_LINE_FOLLOWED_BY_A_PAUSE = (
  JAVASCRIPT_REGISTRY_CHECK_LINE + "    await new Promise((resolve) => { setTimeout(resolve, 200); });  // MUTATION: another caller can get in between the check and the record (200 ms stands for any awaited step, such as a database call)\n")


# ================================================================================================================================================ gate C4.3 (9 checks)
# 1 every field of a mark is authenticated at intake, 2 an issuer marks only its own scope, 3 one active mark per ticket / repeat / withdrawal / replay / correction, 4 separate bad and good
# lists with their own maximum weight and lifetime, 5 signed roots and the public log, 6 expiry, capacity and quota, 7 marks only (no agent identifier anywhere), 8 the audit, 9 HTTP.
def make_the_mutations_of_the_audit_rules() -> list:
  mutations = []
  for name, (stands_for, old_text) in AUDIT_RULES_SWITCHED_OFF_BY_NAME.items():
    mutations.append(make_a_mutation((name, stands_for, MARKS_LIST_AUDIT_FILE, old_text, a_python_condition_that_is_never_true(old_text)), {8}))
  return mutations


MUTATIONS_OF_GATE_C4_3 = [
  # ---- check 1
  make_a_mutation(("intake_does_not_verify_the_issuer_signature", "a publisher that takes any well-formed mark: anyone can write marks in the name of any issuer",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SIGNATURE_RULE, a_python_block_that_does_nothing(PUBLISHER_SIGNATURE_RULE)), {1}),
  make_a_mutation(("intake_reports_an_unknown_issuer_as_a_bad_signature", "an issuer that is not known is not told apart from a bad signature (the operator cannot see why a mark is refused)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_UNKNOWN_ISSUER_RULE, a_python_block_that_does_nothing(PUBLISHER_UNKNOWN_ISSUER_RULE)), {1}),
  make_a_mutation(("a_mark_of_weight_zero_is_taken", "a mark that counts for nothing and still uses a place on the list (and the lower bound of the circuit's weight is 1 for a mark)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WEIGHT_RULE_LINE, "      if not (0 <= mark.weight <= definition.maximum_weight_of_one_mark):  # MUTATION: weight 0 is allowed\n"), {1}),
  make_a_mutation(("the_strict_mark_reader_allows_extra_members", "a mark with a ninth member (for example an agent identifier) is read and published without it being noticed",
                   MARKS_CORE_FILE, MARKS_STRICT_MEMBERS_LINE, MARKS_STRICT_MEMBERS_LINE_THAT_ALLOWS_EXTRA_MEMBERS), {1}),
  make_a_mutation(("a_ticket_or_challenge_of_zero_is_taken", "a mark whose ticket is 0, the value of a padding leaf: it would be indistinguishable from padding",
                   MARKS_CORE_FILE, MARKS_ZERO_TICKET_LINE, a_python_condition_that_is_never_true(MARKS_ZERO_TICKET_LINE)), {1}),
  make_a_mutation(("the_expiry_is_not_part_of_the_signed_text", "an issuer's mark whose expiry date can be changed on the way without the signature noticing",
                   MARKS_CORE_FILE, MARKS_SIGNED_TEXT_LINES, MARKS_SIGNED_TEXT_LINES_WITHOUT_THE_EXPIRY), {1}),
  make_a_mutation(("the_key_directory_answers_with_every_issuers_keys", "a key directory that does not tell the issuers apart: any issuer's signature is good for any issuer's mark",
                   MARK_SIGNATURES_FILE, SIGNATURES_DIRECTORY_LOOK_UP, SIGNATURES_DIRECTORY_LOOK_UP_THAT_RETURNS_EVERY_KEY), {1}),
  # ---- check 2
  make_a_mutation(("an_issuer_may_mark_a_visit_to_another_party", "the scope of a mark is not required to belong to its issuer: one shop can write marks about visits to another shop",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SCOPE_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_SCOPE_RULE_LINE)), {2}),
  # ---- check 3
  make_a_mutation(("a_second_mark_for_one_ticket_is_taken_unless_the_index_stops_it", "no check that a ticket has an active mark (only the unique index stands in the way, and it raises an internal error)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_TICKET_RULE, a_python_block_that_does_nothing(PUBLISHER_TICKET_RULE)), {3}),
  make_a_mutation(("a_second_mark_for_one_ticket_is_taken", "neither the check nor the unique index: one misdeed can be counted twice",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_TICKET_RULE, a_python_block_that_does_nothing(PUBLISHER_TICKET_RULE), ), {3}, ((PUBLISHER_UNIQUE_INDEX, ""),)),
  make_a_mutation(("the_identical_mark_again_is_not_a_quiet_repeat", "no recognition of a mark that is already on the list: a retry of a request is treated as a different mark",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_IDENTICAL_MARK_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_IDENTICAL_MARK_RULE_LINE)), {3}),
  make_a_mutation(("a_withdrawn_mark_can_be_taken_again", "a replay of a withdrawn mark puts it back on the list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWN_MARK_RULE, a_python_block_that_does_nothing(PUBLISHER_WITHDRAWN_MARK_RULE)), {3}),
  make_a_mutation(("a_withdrawal_does_not_take_the_mark_out", "the withdrawal makes a new version and says so, but the mark stays on the list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWAL_UPDATE, a_python_block_that_does_nothing(PUBLISHER_WITHDRAWAL_UPDATE)), {3}),
  make_a_mutation(("a_withdrawal_signature_is_not_checked", "anyone can take any issuer's mark off the list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWAL_SIGNATURE_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_WITHDRAWAL_SIGNATURE_RULE_LINE)), {3}),
  make_a_mutation(("a_withdrawal_of_another_issuers_mark_is_taken", "an issuer that signs a perfectly good withdrawal of ITS OWN issuer name for a mark of ANOTHER issuer takes that mark off the list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWAL_ISSUER_RULE_LINE, '      if row is None:  # MUTATION: the issuer of the mark is not compared with the issuer of the withdrawal\n'), {3}),
  make_a_mutation(("a_withdrawal_dated_far_in_the_future_is_taken", "a withdrawal with a time that the publisher's clock cannot have reached",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWAL_TIME_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_WITHDRAWAL_TIME_RULE_LINE)), {3}),
  make_a_mutation(("a_withdrawal_finds_the_mark_on_any_list", "a withdrawal posted to one list is applied to the mark of another list because the look-up ignores the list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WITHDRAWAL_ROW_LOOKUP, PUBLISHER_WITHDRAWAL_ROW_LOOKUP_IN_ANY_LIST), {3}),
  make_a_mutation(("the_identity_of_a_mark_covers_the_signature_bytes", "an ECDSA signature can be replaced by another valid one without the issuer: the identity (duplicate, withdrawal, replay) would change with it",
                   MARKS_CORE_FILE, MARKS_IDENTITY_RETURN, MARKS_IDENTITY_RETURN_THAT_COVERS_THE_SIGNATURE), {3}),
  make_a_mutation(("the_published_marks_are_in_the_order_of_newest_first", "the published file lists the marks in another order than the one in which they were accepted (the position told to the issuer is then wrong)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_PUBLISH_ORDER, PUBLISHER_PUBLISH_ORDER_NEWEST_FIRST), {3}),
  make_a_mutation(("the_ticket_rule_is_judged_before_the_signature", "a caller without a valid signature can find out which tickets have a mark by the answer it gets",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_TICKET_RULE, "", ), {3}, ((PUBLISHER_ISSUER_KEY_LOOKUP, PUBLISHER_TICKET_RULE + PUBLISHER_ISSUER_KEY_LOOKUP),)),
  # ---- check 4
  make_a_mutation(("a_reason_of_the_other_kind_is_taken", "a good mark on the bad list (or a bad mark on the good list): praise can be offered as a mark, a mark can offset another",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_REASON_KIND_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_REASON_KIND_RULE_LINE)), {4}),
  make_a_mutation(("the_maximum_weight_of_the_list_is_ignored", "the list's own maximum weight is replaced by the largest weight that the circuit allows",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WEIGHT_RULE_LINE, "      if not (1 <= mark.weight <= MAXIMUM_WEIGHT_OF_ONE_MARK):  # MUTATION: the list's own maximum weight is ignored\n"), {4}),
  make_a_mutation(("the_longest_lifetime_of_the_list_is_ignored", "the list's own longest lifetime is replaced by 400 days",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_LIFETIME_RULE_LINE, "      if expires_at - now > 400 * SECONDS_PER_DAY:  # MUTATION: the list's own longest lifetime is ignored\n"), {4}),
  make_a_mutation(("the_longest_lifetime_is_one_day_too_long", "an off-by-one-day error in the longest lifetime of a mark",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_LIFETIME_RULE_LINE,
                   "      if expires_at - now > definition.maximum_mark_lifetime_in_days * SECONDS_PER_DAY + SECONDS_PER_DAY:  # MUTATION: one day too long\n"), {4}),
  # ---- check 5
  make_a_mutation(("every_old_version_is_served_as_the_current_one", "a request for an old version of the list gets the current file: an agent cannot rebuild an older signed root",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_REQUESTED_VERSION, '      requested_version = row["current_version"]  # MUTATION: the asked-for version is ignored\n'), {5}),
  make_a_mutation(("a_reissue_makes_a_new_version", "re-signing the unchanged root moves the version: relying parties that follow versions see changes that are not there",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_REISSUE_VERSION, 'definition.list_name, current_version + 1, latest_record["mark_count"], now, definition.marks_tree_depth,\n'), {5}),
  make_a_mutation(("the_log_chain_restarts_at_every_entry", "every log entry names the empty hash as the one before it: the log can be cut and rearranged without anyone noticing",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_LOG_PREVIOUS_HASH, "    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL  # MUTATION: no chain\n"), {5}),
  make_a_mutation(("the_signed_root_names_another_tree_depth", "the signed marks root claims a tree of another depth than the one it was computed for",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SIGNED_ROOT_ISSUE_TIME_AND_DEPTH, "len(marks), int(self._clock()), definition.marks_tree_depth + 1,\n"), {5}),
  make_a_mutation(("the_signed_root_names_another_issue_time", "the signed marks root says it was issued a second after the moment of the change",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SIGNED_ROOT_ISSUE_TIME_AND_DEPTH, "len(marks), int(self._clock()) + 1, definition.marks_tree_depth,\n"), {5}),
] + [
  make_a_mutation((f"the_signature_of_a_signed_marks_root_does_not_cover_{member_name}", f"a signed marks root whose {member_name} can be changed without the signature noticing",
                   SIGNED_MARKS_ROOT_FILE, SIGNED_MARKS_ROOT_TEXT_LINE, the_signed_marks_root_text_line_without_the_member(member_name)), {5})
  for member_name in ("list_name", "list_version", "mark_count", "issued_at", "tree_depth", "root")
] + [
  # ---- check 6
  make_a_mutation(("a_mark_that_expires_at_this_instant_is_taken", "an off-by-one-second error at intake: a mark whose expiry is now is judged not yet expired",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_ALREADY_EXPIRED_RULE_LINE, "      if expires_at < now:  # MUTATION: a mark that expires at this very instant is not yet expired\n"), {6}),
  make_a_mutation(("the_sweep_keeps_a_mark_at_the_instant_of_its_expiry", "an off-by-one-second error in the sweep: a mark still counts at 00:00:00 UTC of its expires date",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SWEEP_COMPARISON_LINE, '      if convert_expires_date_text_to_unix_seconds_of_midnight_utc(row["expires"]) < now:  # MUTATION: strict comparison\n'), {6}),
  make_a_mutation(("the_sweep_ends_a_mark_a_day_early", "an off-by-one-day error in the sweep: a mark stops counting a day before its expires date",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SWEEP_COMPARISON_LINE,
                   '      if convert_expires_date_text_to_unix_seconds_of_midnight_utc(row["expires"]) - SECONDS_PER_DAY <= now:  # MUTATION: a day early\n'), {6}),
  make_a_mutation(("the_longest_lifetime_is_judged_with_an_inclusive_comparison", "the farthest allowed expiry (exactly the maximum number of days ahead) is refused",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_LIFETIME_RULE_LINE,
                   "      if expires_at - now >= definition.maximum_mark_lifetime_in_days * SECONDS_PER_DAY:  # MUTATION: the farthest allowed expiry is refused\n"), {6}),
  make_a_mutation(("expired_marks_are_not_swept_at_intake", "room that has come free (a mark expired) is not used by the next mark: the list is full of marks that no longer count",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_SWEEP_AT_INTAKE_AND_THE_START_OF_THE_TICKET_RULE,
                   '      if connection.execute("SELECT 1 FROM marks WHERE list_name = ? AND ticket = ? AND status = ?"'), {6}),
  make_a_mutation(("a_refusal_keeps_what_the_sweep_did", "a refused offer commits the half-done work before it instead of undoing it",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_ROLLBACK, PUBLISHER_COMMIT_INSTEAD_OF_ROLLBACK), {6}),
  make_a_mutation(("the_upkeep_does_not_end_expired_marks", "the regular upkeep signs the same root again with the expired marks still in it",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_UPKEEP_CONDITION_LINE, a_python_condition_that_is_never_true(PUBLISHER_UPKEEP_CONDITION_LINE)), {6}),
  make_a_mutation(("the_list_takes_one_mark_more_than_the_tree_has_places_for", "capacity: one place too many (the tree cannot hold the mark and the publisher fails inside the transaction)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_CAPACITY_COMPARISON, PUBLISHER_CAPACITY_COMPARISON_ONE_PLACE_TOO_MANY), {6}),
  make_a_mutation(("the_quota_of_an_issuer_is_not_enforced", "one issuer can fill the whole list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_QUOTA_CONDITION_START, "      if False and connection.execute("), {6}),
  make_a_mutation(("the_quota_counts_the_marks_of_every_issuer", "the quota of one issuer is used up by the marks of the other issuers",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_QUOTA_COUNT_OF_ONE_ISSUER, PUBLISHER_QUOTA_COUNT_OF_EVERY_ISSUER), {6}),
  make_a_mutation(("the_capacity_rule_is_judged_before_the_signature", "a caller without a valid signature can find out that a list is full",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_CAPACITY_RULE, "", ), {6}, ((PUBLISHER_ISSUER_KEY_LOOKUP, PUBLISHER_CAPACITY_RULE + PUBLISHER_ISSUER_KEY_LOOKUP),)),
  make_a_mutation(("the_quota_rule_is_judged_before_the_signature", "a caller without a valid signature can find out how many marks an issuer has on a list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_QUOTA_RULE, "", ), {6}, ((PUBLISHER_ISSUER_KEY_LOOKUP, PUBLISHER_QUOTA_RULE + PUBLISHER_ISSUER_KEY_LOOKUP),)),
  # ---- check 7
  make_a_mutation(("a_column_of_the_database_could_hold_an_agent", "a column in the marks table that has no reason to exist and could hold an agent identifier",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_MARKS_TABLE_END,
                   "          accepted_in_version INTEGER NOT NULL, ended_in_version INTEGER, agent_urn TEXT,\n          PRIMARY KEY (list_name, mark_digest));\n"), {7}),
  make_a_mutation(("the_listing_of_the_lists_names_an_agent", "an answer of the publisher that mentions an agent (the publisher knows none)",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_LISTING_DESCRIPTION, HTTP_LISTING_DESCRIPTION_THAT_NAMES_AN_AGENT), {7}),
] + make_the_mutations_of_the_audit_rules() + [
  # ---- check 8 (the audit that is not a switched-off rule)
  make_a_mutation(("the_audit_does_not_verify_the_signed_root", "an audit that believes a signed root record without checking its signature",
                   MARKS_LIST_AUDIT_FILE, AUDIT_ROOT_VERIFICATION, a_python_block_that_does_nothing(AUDIT_ROOT_VERIFICATION)), {8}),
  make_a_mutation(("the_audit_says_nothing_about_a_list_that_cannot_be_read", "an unreadable list is reported as clean",
                   MARKS_LIST_AUDIT_FILE, AUDIT_UNREADABLE_RETURN, "    return []  # MUTATION: an unreadable list gives no problem\n"), {8}),
  # ---- check 9
  make_a_mutation(("a_new_mark_is_answered_with_200", "the HTTP answer of a new mark is not told apart from that of a repeat",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_NEW_MARK_STATUS, HTTP_NEW_MARK_STATUS_ALWAYS_200), {9}),
  make_a_mutation(("a_refusal_has_another_status_code_than_the_documented_one", "mark_was_withdrawn is answered with 400 instead of 409",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_STATUS_CODES_OF_THE_MARK_REFUSALS_PART, HTTP_STATUS_CODES_OF_THE_MARK_REFUSALS_PART_WITH_A_WRONG_CODE), {9}),
  make_a_mutation(("a_withdrawal_refusal_has_another_status_code_than_the_documented_one", "mark_unknown is answered with 400 instead of 404",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_STATUS_CODES_OF_THE_WITHDRAWAL_REFUSALS_PART, HTTP_STATUS_CODES_OF_THE_WITHDRAWAL_REFUSALS_PART_WITH_A_WRONG_CODE), {9}),
  make_a_mutation(("public_reads_carry_no_cors_header", "a browser page cannot read the list",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_PUBLIC_READ_HEADERS, HTTP_PUBLIC_READ_HEADERS_WITHOUT_CORS), {9}),
  make_a_mutation(("a_post_answer_may_be_cached", "the answer to a posted mark (with the signed root) may be stored and served again by a cache",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_POST_ANSWER_CACHE_HEADER, HTTP_POST_ANSWER_WITHOUT_CACHE_HEADER), {9}),
  make_a_mutation(("a_large_body_is_not_refused", "no limit on the size of a request body",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_BODY_SIZE_LINE, a_python_condition_that_is_never_true(HTTP_BODY_SIZE_LINE)), {9}),
  make_a_mutation(("the_content_type_is_not_checked", "a body of any type is taken for JSON",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_CONTENT_TYPE_LINE, a_python_condition_that_is_never_true(HTTP_CONTENT_TYPE_LINE)), {9}),
  make_a_mutation(("a_query_string_on_a_post_is_accepted", "a POST with a query string is not refused",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_QUERY_ON_POST_LINE, a_python_condition_that_is_never_true(HTTP_QUERY_ON_POST_LINE)), {9}),
  make_a_mutation(("an_unknown_query_parameter_is_accepted", "a GET with a query parameter that the path does not know is not refused",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_QUERY_NAME_LINE, HTTP_QUERY_NAME_LINE_THAT_ACCEPTS_ANY_NAME), {9}),
  make_a_mutation(("the_method_is_not_checked", "a GET on the path of a POST (and the other way round) is not refused",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_METHOD_LINE, a_python_condition_that_is_never_true(HTTP_METHOD_LINE)), {9}),
  make_a_mutation(("a_preflight_request_is_answered_on_the_post_paths", "OPTIONS is allowed where only a POST is meant to be sent",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_OPTIONS_LINE, HTTP_OPTIONS_LINE_THAT_ALSO_ALLOWS_THE_POST_PATHS), {9}),
  make_a_mutation(("a_missing_content_length_is_not_refused", "a request without a declared length is read as an empty body (and answered with another error)",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_LENGTH_REQUIRED_LINE, a_python_condition_that_is_never_true(HTTP_LENGTH_REQUIRED_LINE)), {9}),
  make_a_mutation(("a_malformed_content_length_is_not_refused", "a declared length that is not a plain number is read as no body",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_LENGTH_MALFORMED_LINE, a_python_condition_that_is_never_true(HTTP_LENGTH_MALFORMED_LINE)), {9}),
  make_a_mutation(("a_body_with_extra_members_is_taken", "a body with members beyond list and the mark is not refused",
                   MARK_PUBLISHER_HTTP_FILE, HTTP_BODY_MEMBERS_LINE, HTTP_BODY_MEMBERS_LINE_THAT_ALLOWS_EXTRA_MEMBERS), {9}),
  make_a_mutation(("two_requests_are_not_decided_one_after_the_other", "no serialisation lock and a deferred transaction: simultaneous posts of one mark can both pass the checks",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_WRITE_TRANSACTION_START, PUBLISHER_WRITE_TRANSACTION_WITHOUT_LOCK_AND_WRITE_LOCK), {9}),
  make_a_mutation(("the_client_does_not_verify_the_signed_roots", "a client that believes any signed marks root that the server sends",
                   MARK_PUBLISHER_CLIENT_FILE, CLIENT_VERIFY_LINE, a_python_block_that_does_nothing(CLIENT_VERIFY_LINE)), {9}),
  make_a_mutation(("the_client_does_not_check_which_list_a_record_names", "a client that accepts a genuine signed root of another list than the one it asked about",
                   MARK_PUBLISHER_CLIENT_FILE, CLIENT_LIST_NAME_LINE, a_python_condition_that_is_never_true(CLIENT_LIST_NAME_LINE)), {9}),
  # ---- check 10 (the relying party's cache of signed marks roots)
  make_a_mutation(("the_cache_asks_about_the_first_list_only", "a relying party that trusts two lists hears about one of them and refuses the marks of the other",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_LISTS_LINE, CACHE_LISTS_LINE_THAT_ASKS_ABOUT_THE_FIRST_LIST_ONLY), {10}),
  make_a_mutation(("the_cache_never_asks_again_after_the_first_time", "the cache serves the roots of its first fetch for ever, so a new version is never trusted until they age out",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_REFRESH_IS_DUE_LINE, CACHE_REFRESH_IS_DUE_ONLY_BEFORE_THE_FIRST_FETCH_LINE), {10}),
  make_a_mutation(("the_cache_asks_on_every_call", "no minimum time between refreshes: the publisher is asked at every verification",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_REFRESH_IS_DUE_LINE, CACHE_REFRESH_IS_DUE_ALWAYS_LINE), {10}),
  make_a_mutation(("the_cache_raises_when_the_publisher_is_down_after_a_first_fetch", "a short outage of the publisher stops every verification although older roots could still be served",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_FAILURE_RAISES_ONLY_BEFORE_THE_FIRST_FETCH_LINE, CACHE_FAILURE_ALWAYS_RAISES_LINE), {10}),
  make_a_mutation(("the_cache_asks_a_publisher_that_is_down_on_every_call", "an outage of the publisher is met with a request at every verification",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_WAITS_AFTER_A_FAILURE_LINE, CACHE_DOES_NOT_WAIT_AFTER_A_FAILURE_LINE), {10}),
  make_a_mutation(("the_cache_keeps_roots_that_have_aged_out_of_the_window", "a root that is older than the window is still handed to the verifier by the cache",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_REPLACES_WHAT_IT_HOLDS_LINE, CACHE_ADDS_TO_WHAT_IT_HOLDS_LINE), {10}),
  make_a_mutation(("the_cache_asks_for_every_root_ever_signed", "the window is not sent to the publisher: every old root of the list is fetched and served",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_WINDOW_FRAGMENT, CACHE_WINDOW_FRAGMENT_THAT_ASKS_FOR_EVERY_ROOT_EVER_SIGNED), {10}),
  make_a_mutation(("the_cache_keeps_the_oldest_record_of_a_version", "of a re-issued root the oldest record is served, so the root looks older than it is and ages out too early",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_NEWEST_RECORD_LINE, CACHE_NEWEST_RECORD_LINE_THAT_KEEPS_THE_FIRST_RECORD_OF_A_VERSION), {10}),
  make_a_mutation(("the_cache_reports_a_failure_for_ever", "an operator who reads the cache's failure text after the publisher is back is told about a failure that is over",
                   MARK_PUBLISHER_CLIENT_FILE, CACHE_CLEARS_THE_FAILURE_TEXT_LINE, CACHE_NEVER_CLEARS_THE_FAILURE_TEXT_LINE), {10}),
]


# ================================================================================================================================================ gate C4.2 (8 checks)
# 1 (a) the owner of a bad mark cannot make a presentation that meets the policy, 2 (b) other agents can, 3 (c) two relying parties with different policies, 4 (d) the presentation reveals
# neither the marks nor which are the agent's, 5 (e) a list that leaves the agent's mark out fails against the signed root, 6 (f) a duplicate mark counts once, 7 (g) good marks cannot
# offset bad ones, 8 the last clause of RC-23 (weights and refuse_at outside their range).
MUTATIONS_OF_GATE_C4_2 = [
  # ---- Python prover and verifier
  make_a_mutation(("python_prover_allows_a_total_that_equals_refuse_at", "the agent whose marks reach the refusal weight is not told so by the library (the circuit then fails instead)",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_REFUSAL_LINE, PYTHON_PROVER_REFUSAL_LINE_THAT_ALLOWS_THE_TOTAL_TO_EQUAL_REFUSE_AT), {1}),
  make_a_mutation(("python_verifier_does_not_compare_refuse_at", "a presentation made for a lenient policy is shown to a stricter relying party and accepted as far as the member goes",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_REFUSE_AT_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_REFUSE_AT_LINE)), {1}),
  make_a_mutation(("python_verifier_does_not_verify_the_proof", "the verifier believes a presentation without checking its proof",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_PROOF_CALL, a_python_block_that_does_nothing(PYTHON_VERIFIER_PROOF_CALL)), {1}),
  make_a_mutation(("python_verifier_does_not_compare_the_challenge", "a presentation made for another challenge (a replay of an old visit) is not refused for it",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_CHALLENGE_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_CHALLENGE_LINE)), {2}),
  make_a_mutation(("python_verifier_never_spends_a_challenge", "one presentation can be shown again and again to the same verifier",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_CHALLENGE_REGISTRY_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_CHALLENGE_REGISTRY_LINE)), {2}),
  make_a_mutation(("python_prover_refuses_one_weight_too_early", "an agent that has not reached the limit is refused by the library",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_REFUSAL_LINE, PYTHON_PROVER_REFUSAL_LINE_THAT_REFUSES_ONE_EARLY), {3}),
  make_a_mutation(("python_total_counts_the_marks_of_issuers_that_are_not_trusted", "the agent's total (and so its refusal) includes marks of issuers that the policy does not trust",
                   MARKS_CORE_FILE, MARKS_COUNTING_RETURN, MARKS_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS), {3}),
  make_a_mutation(("python_verifier_does_not_compare_the_scope", "a presentation made for one relying party is accepted as far as the scope goes by another",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_SCOPE_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_SCOPE_LINE)), {3}),
  make_a_mutation(("python_verifier_does_not_compare_the_trusted_issuers", "a presentation made for other trusted issuers than the verifier's is not refused for it",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_ISSUERS_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_ISSUERS_LINE)), {3}),
  make_a_mutation(("python_prover_does_not_compare_the_marks_with_the_signed_root", "an agent proves over a list from which its bad mark was left out and does not notice",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_MARKS_ROOT_COMPARISON_LINE, a_python_condition_that_is_never_true(PYTHON_PROVER_MARKS_ROOT_COMPARISON_LINE)), {5}),
  make_a_mutation(("python_prover_trusts_a_marks_root_for_whoever_signed_it", "the agent accepts a signed marks root of its own making",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_TRUST_STEP_FOR_THE_MARKS_ROOT, PYTHON_PROVER_TRUST_STEP_FOR_THE_MARKS_ROOT_THAT_TRUSTS_ANY_SIGNER), {5}),
  make_a_mutation(("python_publisher_takes_a_second_mark_for_one_ticket", "the publisher counts one misdeed twice (no check, no unique index)",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_TICKET_RULE, a_python_block_that_does_nothing(PUBLISHER_TICKET_RULE)), {6}, ((PUBLISHER_UNIQUE_INDEX, ""),)),
  make_a_mutation(("python_publisher_takes_a_mark_of_the_other_kind", "praise can be offered as a mark on the bad list",
                   MARK_PUBLISHER_CORE_FILE, PUBLISHER_REASON_KIND_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_REASON_KIND_RULE_LINE)), {7}),
  make_a_mutation(("python_verifier_counts_a_root_of_another_list_as_its_own", "a root of the good list stands in for a root of the bad list at a verifier that holds the signed roots of both",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_MARKS_ROOT_MATCH_LINE, PYTHON_VERIFIER_MARKS_ROOT_MATCH_LINE_THAT_IGNORES_THE_LIST_NAME), {7}),
  make_a_mutation(("python_verifier_does_not_compare_the_marks_list_name", "a presentation over the good list is accepted by a relying party that names the bad list",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_MARKS_LIST_LINE, a_python_condition_that_is_never_true(PYTHON_VERIFIER_MARKS_LIST_LINE)), {7}),
  make_a_mutation(("python_mark_reader_allows_the_weight_256", "a weight that does not fit the 8 bits of the circuit is read as a weight",
                   MARKS_CORE_FILE, MARKS_WEIGHT_READER_LINE, MARKS_WEIGHT_READER_LINE_THAT_ALLOWS_256), {8}),
  make_a_mutation(("python_prover_allows_one_above_the_largest_refuse_at", "a refuse_at that the circuit's range check does not allow is passed on to the circuit",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_REFUSE_AT_RANGE_LINE, PYTHON_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ONE_TOO_MANY), {8}),
  make_a_mutation(("python_prover_allows_refuse_at_zero", "a policy that refuses everybody (the total is always at least 0) is not refused as a policy",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PROVER_REFUSE_AT_RANGE_LINE, PYTHON_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ZERO), {8}),
  # ---- JavaScript prover and verifier
  make_a_mutation(("javascript_prover_allows_a_total_that_equals_refuse_at", "the JavaScript library does not tell the agent that its marks reach the refusal weight",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_PROVER_REFUSAL_LINE, JAVASCRIPT_PROVER_REFUSAL_LINE_THAT_ALLOWS_THE_TOTAL_TO_EQUAL_REFUSE_AT), {1}),
  make_a_mutation(("javascript_verifier_does_not_compare_refuse_at", "the JavaScript verifier takes a presentation made for another refuse_at as far as the member goes",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_REFUSE_AT_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_REFUSE_AT_LINE)), {1}),
  make_a_mutation(("javascript_verifier_does_not_verify_the_proof", "the JavaScript verifier believes a presentation without checking its proof",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_PROOF_CALL, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_PROOF_CALL)), {1}),
  make_a_mutation(("javascript_verifier_does_not_compare_the_challenge", "the JavaScript verifier does not refuse a presentation made for another challenge",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_CHALLENGE_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_CHALLENGE_LINE)), {2}),
  make_a_mutation(("javascript_verifier_never_spends_a_challenge", "one presentation can be shown again and again to the same JavaScript verifier",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK)), {2}),
  # Expected check 1, not 3 (corrected after the first run, 2026-12-15): check 1 needs a JavaScript-made presentation of A0 at B (total 2 < 3) as its control, and the broken JavaScript total
  # (2 + 5 = 7 >= 3) makes the JavaScript prover refuse A0 there, so the gate fails earlier than I had planned. The mutant IS caught. What this mutant can therefore not show is that the
  # JavaScript half of the hand-written totals in check 3 has teeth on its own: the Python mutant above shows it for the Python half, and gate C4.4 check 2 (totals of both libraries against
  # hand-written totals for 8 policies) carries its own JavaScript mutant for the JavaScript half.
  make_a_mutation(("javascript_total_counts_the_marks_of_issuers_that_are_not_trusted", "the total of the JavaScript library includes marks of issuers that the policy does not trust",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_COUNTING_RETURN, JAVASCRIPT_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS), {1}),
  make_a_mutation(("javascript_verifier_does_not_compare_the_scope", "the JavaScript verifier takes a presentation made for another relying party as far as the scope goes",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_SCOPE_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_SCOPE_LINE)), {3}),
  make_a_mutation(("javascript_verifier_does_not_compare_the_trusted_issuers", "the JavaScript verifier does not refuse a presentation made for other trusted issuers",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_ISSUERS_BLOCK, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_ISSUERS_BLOCK)), {3}),
  make_a_mutation(("javascript_prover_does_not_compare_the_marks_with_the_signed_root", "the JavaScript agent proves over a list from which its bad mark was left out and does not notice",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_PROVER_MARKS_ROOT_COMPARISON, a_javascript_line_that_is_removed(JAVASCRIPT_PROVER_MARKS_ROOT_COMPARISON)), {5}),
  make_a_mutation(("javascript_mark_reader_allows_the_weight_256", "a weight that does not fit the 8 bits of the circuit is read as a weight (JavaScript)",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_WEIGHT_READER_LINE, JAVASCRIPT_WEIGHT_READER_LINE_THAT_ALLOWS_256), {8}),
  make_a_mutation(("javascript_prover_allows_one_above_the_largest_refuse_at", "a refuse_at that the circuit's range check does not allow is passed on to the circuit (JavaScript)",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_PROVER_REFUSE_AT_RANGE_LINE, JAVASCRIPT_PROVER_REFUSE_AT_RANGE_LINE_THAT_ALLOWS_ONE_TOO_MANY), {8}),
]


# ================================================================================================================================================ gate C4.4 (6 checks)
# 1 marks / signatures / withdrawals / dates / reasons, 2 marks lists / roots / leaves / numbers / totals, 3 signed marks roots, 4 the same presentation from each language (real proofs),
# 5 the first reason of refusal (53 variations, both languages, in the order of spec/error_codes.json), 6 the challenge is spent only after the proof verifies (and once, in a race).
# For a mutation that stands for a defect in ONE language, the gate must fail in the check that compares that language with the other (and with the hand-made expectations).
MUTATIONS_OF_GATE_C4_4 = [
  # ---- check 1
  make_a_mutation(("javascript_counts_a_mark_at_the_midnight_that_ends_it", "a JavaScript mark still counts at 00:00:00 UTC of its expires date",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_MARK_COUNTS_LINE, JAVASCRIPT_MARK_COUNTS_LINE_THAT_COUNTS_AT_MIDNIGHT), {1}),
  make_a_mutation(("python_counts_a_mark_at_the_midnight_that_ends_it", "a Python mark still counts at 00:00:00 UTC of its expires date",
                   MARKS_CORE_FILE, PYTHON_MARK_COUNTS_LINE, PYTHON_MARK_COUNTS_LINE_THAT_COUNTS_AT_MIDNIGHT), {1}),
  make_a_mutation(("javascript_lets_an_impossible_date_roll_over", "JavaScript reads 2027-02-29 as 2027-03-01 (the Date object rolls over)",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_CALENDAR_LINE, JAVASCRIPT_CALENDAR_LINE_THAT_LETS_A_DATE_ROLL_OVER), {1}),
  make_a_mutation(("python_clamps_the_day_of_a_date", "Python reads the 29th, 30th and 31st as the 28th",
                   MARKS_CORE_FILE, PYTHON_CALENDAR_LINE, PYTHON_CALENDAR_LINE_THAT_CLAMPS_THE_DAY), {1}),
  make_a_mutation(("javascript_puts_a_bad_reason_on_the_good_list", "JavaScript sends a bad reason to the good list",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_BAD_REASON_LINE, JAVASCRIPT_BAD_REASON_LINE_THAT_GIVES_THE_GOOD_LIST), {1}),
  make_a_mutation(("python_puts_a_bad_reason_on_the_good_list", "Python sends a bad reason to the good list",
                   MARKS_CORE_FILE, PYTHON_BAD_REASON_BLOCK, PYTHON_BAD_REASON_BLOCK_THAT_GIVES_THE_GOOD_LIST), {1}),
  make_a_mutation(("javascript_signed_text_has_no_final_line_feed", "the JavaScript signed text of a mark lacks the line feed after its last line",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_SIGNED_TEXT_RETURN, JAVASCRIPT_SIGNED_TEXT_RETURN_WITHOUT_THE_FINAL_LINE_FEED), {1}),
  make_a_mutation(("python_signed_text_has_no_final_line_feed", "the Python signed text of a mark lacks the line feed after its last line",
                   MARKS_CORE_FILE, PYTHON_SIGNED_TEXT_RETURN, PYTHON_SIGNED_TEXT_RETURN_WITHOUT_THE_FINAL_LINE_FEED), {1}),
  make_a_mutation(("javascript_does_not_sign_the_scope_of_a_mark", "the JavaScript signature of a mark does not cover its scope",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_SIGNED_MEMBERS_CONSTANT, JAVASCRIPT_SIGNED_MEMBERS_CONSTANT_THAT_LEAVES_OUT_THE_SCOPE), {1}),
  make_a_mutation(("javascript_believes_every_mark_signature", "the JavaScript library accepts a mark whose signature is wrong",
                   JAVASCRIPT_MARK_SIGNATURES_FILE, JAVASCRIPT_MARK_SIGNATURE_RETURN, "  return true;  // MUTATION: every signature is believed\n"), {1}),
  make_a_mutation(("python_believes_every_mark_signature", "the Python library accepts a mark whose signature is wrong",
                   MARK_SIGNATURES_FILE, PYTHON_MARK_SIGNATURE_RETURN, "  return True  # MUTATION: every signature is believed\n"), {1}),
  make_a_mutation(("javascript_believes_every_withdrawal_signature", "the JavaScript library accepts a withdrawal whose signature is wrong",
                   JAVASCRIPT_MARK_SIGNATURES_FILE, JAVASCRIPT_WITHDRAWAL_SIGNATURE_RETURN, "  return true;  // MUTATION: every signature is believed\n"), {1}),
  make_a_mutation(("python_believes_every_withdrawal_signature", "the Python library accepts a withdrawal whose signature is wrong",
                   MARK_SIGNATURES_FILE, PYTHON_WITHDRAWAL_SIGNATURE_RETURN, "  return True  # MUTATION: every signature is believed\n"), {1}),
  # ---- check 2
  make_a_mutation(("javascript_padding_leaf_is_zero", "the JavaScript padding leaf is 0 instead of the leaf of the all-zero mark",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_PADDING_LEAF_RETURN, JAVASCRIPT_PADDING_LEAF_RETURN_THAT_IS_ZERO), {2}),
  make_a_mutation(("python_padding_leaf_is_zero", "the Python padding leaf is 0 instead of the leaf of the all-zero mark",
                   MARKS_CORE_FILE, PYTHON_PADDING_LEAF_RETURN, PYTHON_PADDING_LEAF_RETURN_THAT_IS_ZERO), {2}),
  make_a_mutation(("javascript_puts_the_padding_before_the_marks", "the JavaScript tree puts its padding leaves before the leaves of the marks",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_LEAVES_RETURN, JAVASCRIPT_LEAVES_RETURN_WITH_THE_PADDING_FIRST), {2}),
  make_a_mutation(("python_puts_the_padding_before_the_marks", "the Python tree puts its padding leaves before the leaves of the marks",
                   MARKS_CORE_FILE, PYTHON_LEAVES_RETURN, PYTHON_LEAVES_RETURN_WITH_THE_PADDING_FIRST), {2}),
  make_a_mutation(("javascript_writes_the_members_of_a_list_in_another_order", "the JavaScript text of a published marks list has its members in another order",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_LIST_MEMBERS_LINE, JAVASCRIPT_LIST_MEMBERS_LINE_IN_ANOTHER_ORDER), {2}),
  make_a_mutation(("javascript_list_reader_allows_extra_members", "a published marks list with a member beyond the four is read (JavaScript)",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_LIST_SHAPE_LINE, JAVASCRIPT_LIST_SHAPE_LINE_THAT_ALLOWS_EXTRA_MEMBERS), {2}),
  make_a_mutation(("python_list_reader_allows_extra_members", "a published marks list with a member beyond the four is read (Python)",
                   MARKS_CORE_FILE, PYTHON_LIST_SHAPE_LINE, PYTHON_LIST_SHAPE_LINE_THAT_ALLOWS_EXTRA_MEMBERS), {2}),
  make_a_mutation(("javascript_list_version_allows_a_fraction", "a list version of 0.5 is accepted (JavaScript)",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_LIST_VERSION_LINE, JAVASCRIPT_LIST_VERSION_LINE_THAT_ALLOWS_A_FRACTION), {2}),
  make_a_mutation(("python_list_version_allows_a_fraction", "a list version of 0.5 is accepted (Python)",
                   MARKS_CORE_FILE, PYTHON_LIST_VERSION_LINE, PYTHON_LIST_VERSION_LINE_THAT_ALLOWS_A_FRACTION), {2}),
  make_a_mutation(("javascript_owns_every_mark", "the JavaScript library takes every mark for the holder's own",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_OWNERSHIP_RETURN, JAVASCRIPT_OWNERSHIP_RETURN_THAT_OWNS_EVERY_MARK), {2}),
  make_a_mutation(("python_owns_every_mark", "the Python library takes every mark for the holder's own",
                   MARKS_CORE_FILE, PYTHON_OWNERSHIP_RETURN, PYTHON_OWNERSHIP_RETURN_THAT_OWNS_EVERY_MARK), {2}),
  make_a_mutation(("javascript_total_counts_the_marks_of_issuers_that_are_not_trusted", "the JavaScript total of an agent's marks includes issuers that the verifier does not trust",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_COUNTING_RETURN, JAVASCRIPT_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS), {2}),
  make_a_mutation(("python_total_counts_the_marks_of_issuers_that_are_not_trusted", "the Python total of an agent's marks includes issuers that the verifier does not trust",
                   MARKS_CORE_FILE, MARKS_COUNTING_RETURN, MARKS_COUNTING_RETURN_THAT_IGNORES_THE_TRUSTED_ISSUERS), {2}),
  make_a_mutation(("javascript_largest_refuse_at_is_computed_with_a_32_bit_shift", "the defect that gate C4.4 found in the JavaScript library: 1 << n works on 32 bits",
                   JAVASCRIPT_MARKS_CORE_FILE, JAVASCRIPT_LARGEST_REFUSE_AT_RETURN, JAVASCRIPT_LARGEST_REFUSE_AT_RETURN_THAT_SHIFTS_ON_32_BITS), {2}),
  # ---- check 3
  make_a_mutation(("javascript_does_not_verify_the_signature_of_a_marks_root", "a JavaScript verifier trusts a signed marks root whose signature is wrong",
                   JAVASCRIPT_SIGNED_MARKS_ROOT_FILE, JAVASCRIPT_MARKS_ROOT_SIGNATURE_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_MARKS_ROOT_SIGNATURE_LINE)), {3}),
  make_a_mutation(("python_does_not_verify_the_signature_of_a_marks_root", "a Python verifier trusts a signed marks root whose signature is wrong",
                   SIGNED_MARKS_ROOT_FILE, PYTHON_MARKS_ROOT_SIGNATURE_BLOCK, a_python_block_that_does_nothing(PYTHON_MARKS_ROOT_SIGNATURE_BLOCK)), {3}),
  make_a_mutation(("javascript_does_not_check_the_capacity_of_a_signed_marks_root", "a JavaScript verifier trusts a signed marks root that claims more marks than its tree holds",
                   JAVASCRIPT_SIGNED_MARKS_ROOT_FILE, JAVASCRIPT_MARKS_ROOT_CAPACITY_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_MARKS_ROOT_CAPACITY_LINE)), {3}),
  make_a_mutation(("python_does_not_check_the_capacity_of_a_signed_marks_root", "a Python verifier trusts a signed marks root that claims more marks than its tree holds",
                   SIGNED_MARKS_ROOT_FILE, PYTHON_MARKS_ROOT_CAPACITY_BLOCK, a_python_block_that_does_nothing(PYTHON_MARKS_ROOT_CAPACITY_BLOCK)), {3}),
  make_a_mutation(("javascript_does_not_check_the_text_of_the_publisher_key", "a JavaScript verifier takes a publisher key in upper case or of the wrong length for a key",
                   JAVASCRIPT_SIGNED_MARKS_ROOT_FILE, JAVASCRIPT_MARKS_ROOT_KEY_TEXT_LINE, a_javascript_line_that_is_removed(JAVASCRIPT_MARKS_ROOT_KEY_TEXT_LINE)), {3}),
  make_a_mutation(("python_does_not_check_the_text_of_the_publisher_key", "a Python verifier takes a publisher key in upper case or of the wrong length for a key",
                   SIGNED_MARKS_ROOT_FILE, PYTHON_MARKS_ROOT_KEY_TEXT_LINE, a_python_block_that_does_nothing(PYTHON_MARKS_ROOT_KEY_TEXT_LINE)), {3}),
  make_a_mutation(("javascript_refuses_a_signed_marks_root_deeper_than_20", "the JavaScript depth limit of a signed marks root is 20, but the protocol supports 32",
                   JAVASCRIPT_SIGNED_MARKS_ROOT_FILE, JAVASCRIPT_MARKS_ROOT_DEPTH_CONSTANT, JAVASCRIPT_MARKS_ROOT_DEPTH_CONSTANT_THAT_STOPS_AT_20), {3}),
  # ---- check 4
  make_a_mutation(("javascript_writes_refuse_at_as_text_in_a_presentation", "the JavaScript prover writes the refuse_at member as a string, and the Python verifier does not take it",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_PRESENTATION_MEMBERS_LINE, JAVASCRIPT_PRESENTATION_MEMBERS_LINE_WITH_REFUSE_AT_AS_TEXT), {4}),
  make_a_mutation(("javascript_verifier_uses_the_list_root_as_the_marks_root", "the JavaScript verifier builds its public signals with the wrong root as the marks root",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_PUBLIC_VALUES_LINE, JAVASCRIPT_VERIFIER_PUBLIC_VALUES_LINE_WITH_THE_LIST_ROOT_AS_MARKS_ROOT), {4}),
  make_a_mutation(("python_verifier_uses_the_list_root_as_the_marks_root", "the Python verifier builds its public signals with the wrong root as the marks root",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_PUBLIC_VALUES_FRAGMENT, PYTHON_VERIFIER_PUBLIC_VALUES_FRAGMENT_WITH_THE_LIST_ROOT_AS_MARKS_ROOT), {4}),
  # ---- check 5
  make_a_mutation(("javascript_verifier_compares_the_challenge_before_the_scope", "the JavaScript verifier names another reason first than the Python verifier does",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK, JAVASCRIPT_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK_IN_THE_OTHER_ORDER), {5}),
  make_a_mutation(("python_verifier_compares_the_challenge_before_the_scope", "the Python verifier names another reason first than the JavaScript verifier does",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK, PYTHON_VERIFIER_SCOPE_AND_CHALLENGE_BLOCK_IN_THE_OTHER_ORDER), {5}),
  make_a_mutation(("python_verifier_compares_the_marks_list_before_refuse_at", "the Python verifier names another reason first than the JavaScript verifier does",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_REFUSE_AT_AND_MARKS_LIST_BLOCK, PYTHON_VERIFIER_REFUSE_AT_AND_MARKS_LIST_BLOCK_IN_THE_OTHER_ORDER), {5}),
  make_a_mutation(("javascript_verifier_selects_the_marks_root_before_the_list_root", "the JavaScript verifier names another reason first than the Python verifier does",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_TWO_ROOTS_BLOCK, JAVASCRIPT_VERIFIER_TWO_ROOTS_BLOCK_IN_THE_OTHER_ORDER), {5}),
  # ---- check 6 (the late block is removed FIRST, and the early block is added second: the machinery applies the replacements one after the other on the changing text)
  make_a_mutation(("javascript_verifier_spends_the_challenge_before_the_proof", "a JavaScript verifier spends the challenge of a presentation whose proof is then found invalid",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_CHALLENGE_REGISTRY_BLOCK_WITH_ITS_FIRST_LINE, "  // MUTATION: the challenge is spent earlier, not here\n"),
                  {6}, ((JAVASCRIPT_VERIFIER_PROOF_DECODE_LINE, JAVASCRIPT_VERIFIER_CHALLENGE_SPENT_BEFORE_THE_PROOF),)),
  make_a_mutation(("python_verifier_spends_the_challenge_before_the_proof", "a Python verifier spends the challenge of a presentation whose proof is then found invalid",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_CHALLENGE_REGISTRY_BLOCK_WITH_ITS_FIRST_LINE, "  # MUTATION: the challenge is spent earlier, not here\n"),
                  {6}, ((PYTHON_VERIFIER_PROOF_DECODE_LINE, PYTHON_VERIFIER_CHALLENGE_SPENT_BEFORE_THE_PROOF),)),
  make_a_mutation(("javascript_challenge_registry_lets_another_caller_in_between_the_check_and_the_record", "an awaited step between 'was it seen?' and 'record it' lets six verifiers accept one challenge",
                   JAVASCRIPT_CHALLENGE_REGISTRY_FILE, JAVASCRIPT_REGISTRY_METHOD_LINE, JAVASCRIPT_REGISTRY_METHOD_LINE_THAT_IS_ASYNCHRONOUS),
                  {6}, ((JAVASCRIPT_REGISTRY_CHECK_LINE, JAVASCRIPT_REGISTRY_CHECK_LINE_FOLLOWED_BY_A_PAUSE),)),
]


# ================================================================================================================================================ gate C4.5 (5 checks)
# 1 the program runs (exit status, error output, the seven steps, the three acceptances, the named refusal), 2 the story is confirmed by the library in both languages and by hand,
# 3 nothing that identifies a robot reached a party that should not have it (and the List Publisher learned no visit), 4 what the two shops can compare, 5 Appendix A of the draft
# against the real output. Most of these mutations change a copy of the demonstration program itself (the gate runs that copy as a child process, as a user would); the two verifier
# mutations and the member-order mutation change the library that the program and the gate both use.
PROGRAM_LINE_BEFORE_WHICH_A_SECRET_IS_PRINTED = (
  '    say("  What the List Publisher received from a robot: its commitment, a token from the Registrar and a signed request. Never a visit, a shop or a mark.")\n')
PROGRAM_LINE_FOLLOWED_BY_THE_PRINTING_OF_A_SECRET = PROGRAM_LINE_BEFORE_WHICH_A_SECRET_IS_PRINTED + (
  '    say(f"  (debug) the secret of robot 1 is {robot_one.secret_scalar_for_the_private_notes()}")  # MUTATION: the secret of a robot is printed\n')
PROGRAM_SHOP_B_LINE = '    shop_b = DemonstrationShop("shop B", SHOP_B_ORIGIN, [SHOP_A_ORIGIN, SHOP_B_ORIGIN], REFUSE_AT_WEIGHT_OF_BOTH_SHOPS, period_text, shop_b_private_key_pem_text,\n'
PROGRAM_SHOP_B_LINE_THAT_TRUSTS_ONLY_ITS_OWN_MARKS = '    shop_b = DemonstrationShop("shop B", SHOP_B_ORIGIN, [SHOP_B_ORIGIN], REFUSE_AT_WEIGHT_OF_BOTH_SHOPS, period_text, shop_b_private_key_pem_text,\n'
PROGRAM_WEIGHT_LINE = "WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES = 3\n"
PROGRAM_WEIGHT_LINE_OF_TWO = "WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES = 2  # MUTATION: the mark does not reach the refusal weight of 3\n"
PROGRAM_DOWNLOAD_LINE = ("    signed_marks_root_record, marks_list_text = self._mark_publisher_client."
                         "fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(MARKS_LIST_NAME)\n")
PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_LIST_ENTRY = PROGRAM_DOWNLOAD_LINE + (
  "    try:  # MUTATION: the robot tells the Mark Publisher which entry of the agents list it holds\n"
  '      __import__("urllib.request", fromlist=["urlopen"]).urlopen(self._mark_publisher_client._publisher_base_url + "/airs-zkpr/v1/marks-of?entry=" + self.list_entry_wire_text_for_the_private_notes(), timeout=10)\n'
  "    except Exception:\n"
  "      pass\n")
PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_IDENTIFIER = PROGRAM_DOWNLOAD_LINE + (
  "    try:  # MUTATION: the robot tells the Mark Publisher its canonical identifier\n"
  '      __import__("urllib.request", fromlist=["urlopen"]).urlopen(self._mark_publisher_client._publisher_base_url + "/airs-zkpr/v1/marks-of?agent=" + self.identity.canonical_identifier, timeout=10)\n'
  "    except Exception:\n"
  "      pass\n")
PROGRAM_PRESENTATION_CALL_LINE = "    return self._recipe_module.create_invisible_reputation_presentation(\n"
PROGRAM_PRESENTATION_CALL_LINE_PRECEDED_BY_A_GIVING_AWAY_OF_THE_SHOP = (
  "    try:  # MUTATION: the robot tells the List Publisher which shop it is about to visit\n"
  '      __import__("urllib.request", fromlist=["urlopen"]).urlopen(self._agents_list_client._publisher_base_url + "/airs-zkpr/v1/visiting?shop=" + shop.origin_text, timeout=10)\n'
  "    except Exception:\n"
  "      pass\n") + PROGRAM_PRESENTATION_CALL_LINE
PROGRAM_CHALLENGE_LINE = "    challenge_wire_text = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())\n"
PROGRAM_CHALLENGE_LINE_THAT_GIVES_BOTH_SHOPS_THE_SAME_NTH_CHALLENGE = (
  '    number_of_challenges_sent_before = len([item for item in self.received if item["kind"] == "a_challenge_was_sent_to_a_visitor"])\n'
  '    challenge_wire_text = globals().setdefault(f"THE_CHALLENGE_NUMBER_{number_of_challenges_sent_before}_OF_EVERY_SHOP", '
  "encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element()))  # MUTATION: both shops send the same n-th challenge\n")
PROGRAM_CLAIM_CHECK = (
  "    require_that_the_story_went_as_told(all(member_name in members_that_differ_between_the_two_shops for member_name in members_that_identify_a_visit),\n"
  '                                        "a value that belongs to one visit (scope, challenge, ticket or proof) was the same at both shops")\n')
PROGRAM_PRESENTATION_RECORD_LINE = '    self.received.append({"kind": "a_presentation_was_received", "challenge_it_answers": challenge_wire_text, "presentation": presentation_body,\n'
PROGRAM_PRESENTATION_RECORD_LINE_WITH_ANOTHER_CHALLENGE = ('    self.received.append({"kind": "a_presentation_was_received", "challenge_it_answers": '
                                                           'encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element()), "presentation": presentation_body,\n')
PROGRAM_MAIN_RETURN_LINE = "  return run_the_demonstration(arguments.transcript_json, arguments.private_notes_for_the_gate_json)\n"
PROGRAM_MAIN_RETURN_LINE_AFTER_A_WARNING = '  print("warning: something is wrong but the program carries on", file=sys.stderr)  # MUTATION\n' + PROGRAM_MAIN_RETURN_LINE
PYTHON_PRESENTATION_RETURN = "  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}\n"
PYTHON_PRESENTATION_RETURN_WITH_THE_MEMBERS_SORTED = (
  "  return {member_name: presentation[member_name] for member_name in sorted(recipe_definition.presentation_member_names)}  # MUTATION: the members come in alphabetical order\n")

MUTATIONS_OF_GATE_C4_5 = [
  # ---- check 1
  make_a_mutation(("shop_b_trusts_only_its_own_marks", "shop B does not count the marks of shop A, so robot 1 could prove for shop B and the story breaks",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_SHOP_B_LINE, PROGRAM_SHOP_B_LINE_THAT_TRUSTS_ONLY_ITS_OWN_MARKS), {1}),
  make_a_mutation(("the_mark_weight_is_only_two", "shop A's mark weighs 2, below the refusal weight of 3, so robot 1 could prove for shop B and the story breaks",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_WEIGHT_LINE, PROGRAM_WEIGHT_LINE_OF_TWO), {1}),
  make_a_mutation(("the_program_writes_to_its_error_output_but_exits_with_zero", "a warning on the error output that the exit status does not show",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_MAIN_RETURN_LINE, PROGRAM_MAIN_RETURN_LINE_AFTER_A_WARNING), {1}),
  # ---- check 2
  make_a_mutation(("python_verifier_does_not_check_the_proof", "the Python verifier accepts a presentation whose ticket was changed (its proof no longer fits)",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_VERIFIER_PROOF_CALL, a_python_block_that_does_nothing(PYTHON_VERIFIER_PROOF_CALL)), {2}),
  make_a_mutation(("javascript_verifier_does_not_check_the_proof", "the JavaScript verifier accepts a presentation whose ticket was changed (its proof no longer fits)",
                   JAVASCRIPT_R8_PRESENTATIONS_FILE, JAVASCRIPT_VERIFIER_PROOF_CALL, a_javascript_line_that_is_removed(JAVASCRIPT_VERIFIER_PROOF_CALL)), {2}),
  make_a_mutation(("the_transcript_records_another_challenge_than_the_one_that_was_answered", "the record of what a shop received does not tell the truth about the challenge that was answered",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_PRESENTATION_RECORD_LINE, PROGRAM_PRESENTATION_RECORD_LINE_WITH_ANOTHER_CHALLENGE), {2}),
  # ---- check 3
  make_a_mutation(("the_program_prints_the_secret_of_robot_one", "the demonstration prints the secret of a robot on the screen",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_LINE_BEFORE_WHICH_A_SECRET_IS_PRINTED, PROGRAM_LINE_FOLLOWED_BY_THE_PRINTING_OF_A_SECRET), {3}),
  make_a_mutation(("a_robot_tells_the_mark_publisher_which_list_entry_it_holds", "a robot puts its list entry (commitment) in a request to the Mark Publisher",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_DOWNLOAD_LINE, PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_LIST_ENTRY), {3}),
  make_a_mutation(("a_robot_tells_the_mark_publisher_its_canonical_identifier", "a robot puts its canonical identifier in a request to the Mark Publisher",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_DOWNLOAD_LINE, PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_IDENTIFIER), {3}),
  make_a_mutation(("a_robot_tells_the_list_publisher_which_shop_it_visits", "a robot puts the origin of the shop it is about to visit in a request to the List Publisher",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_PRESENTATION_CALL_LINE, PROGRAM_PRESENTATION_CALL_LINE_PRECEDED_BY_A_GIVING_AWAY_OF_THE_SHOP), {3}),
  # ---- check 4 (two coordinated changes: the shops send the same n-th challenge, and the program no longer checks its own claim that no value of a visit is shared)
  make_a_mutation(("both_shops_send_the_same_challenge_and_the_program_does_not_check_its_own_claim", "the same challenge is held by both shops (a value that links two visits) and the program says nothing",
                   DEMONSTRATION_PROGRAM_FILE, PROGRAM_CHALLENGE_LINE, PROGRAM_CHALLENGE_LINE_THAT_GIVES_BOTH_SHOPS_THE_SAME_NTH_CHALLENGE), {4},
                  ((PROGRAM_CLAIM_CHECK, "    pass  # MUTATION: the program no longer checks its own claim that no value of a visit is shared\n"),)),
  # ---- check 5
  make_a_mutation(("python_presentation_members_come_in_alphabetical_order", "the members of a presentation are written in another order than the specification's, so Appendix A no longer looks like the output",
                   PYTHON_R8_PRESENTATIONS_FILE, PYTHON_PRESENTATION_RETURN, PYTHON_PRESENTATION_RETURN_WITH_THE_MEMBERS_SORTED), {5}),
]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------- gate C4.0 (checks 1-3 and 5, see the top of this file)
# The ignore rule (.gitignore) and the release manifest are top-level files of the project: the copies link them to the real ones and never change them, so no mutant of them exists here; the gate tests
# the check of these two with damaged TEXTS instead (inside its check 3).
SPECIFICATION_RECIPES_FILE = "spec/recipes_circuits_and_presentation_formats.json"
SPECIFICATION_ERROR_CODES_FILE = "spec/error_codes.json"
SPECIFICATION_LABELS_FILE = "spec/hash_domain_separation_labels.json"
RECIPE_DEFINITIONS_FILE = PYTHON_LIBRARY + "core/recipe_definitions_and_circuit_parameter_files.py"
SNAPSHOT_TOOL_FILE = "tools/freeze_specification_snapshot.py"
PARAMETER_VERIFICATION_TOOL_FILE = "tools/verify_circuit_parameters.py"
PARAMETER_TOOL_INSTALLED_FILE_HASH_REPORT = (
  '    report(f"SHA-256 of {file_name} equals the record", actual == recorded_hash, "" if actual == recorded_hash else f"recorded {recorded_hash[:16]}..., found {actual[:16]}...")\n')
PARAMETER_TOOL_INSTALLED_FILE_HASH_REPORT_THAT_ALWAYS_PASSES = '    report(f"SHA-256 of {file_name} equals the record", True)  # MUTATION: the installed files are never compared with their recorded hashes\n'
PARAMETER_TOOL_RECOMPILED_CONSTRAINT_FILE_COMPARISON = 'recompiled_hash == record["r1cs_sha256"],\n'
PARAMETER_TOOL_RECOMPILED_CONSTRAINT_FILE_COMPARISON_THAT_ALWAYS_PASSES = "True,  # MUTATION: the recompiled constraint file is never compared with the record\n"
PARAMETER_TOOL_DERIVED_VERIFICATION_KEY_REPORT = '  report("verification_key.json equals the key derived from the proving key", derived_matches)\n'
PARAMETER_TOOL_DERIVED_VERIFICATION_KEY_REPORT_THAT_ALWAYS_PASSES = '  report("verification_key.json equals the key derived from the proving key", True)  # MUTATION: never compared\n'
PARAMETER_TOOL_ZKEY_OK_REPORT = '  report("snarkjs zkey verify reports ZKey Ok!", result.exit_code_of_the_guard == 0 and "ZKey Ok!" in text)\n'
PARAMETER_TOOL_ZKEY_OK_REPORT_THAT_ALWAYS_PASSES = '  report("snarkjs zkey verify reports ZKey Ok!", True)  # MUTATION: the answer of `zkey verify` is never looked at\n'
PARAMETER_TOOL_CONTRIBUTION_COMPARISON = '         contributions_recorded_in_the_proving_key == [("1", toolchain.NAME_OF_THE_ONE_LOCAL_DEVELOPMENT_PHASE_2_CONTRIBUTION)],\n'
PARAMETER_TOOL_CONTRIBUTION_COMPARISON_THAT_ALWAYS_PASSES = "         True,  # MUTATION: the number and the names of the contributions are never compared\n"
SPECIFICATION_64_MARK_PARAMETERS_DIRECTORY_LINE = '"parameters_directory": "r8-invisible-reputation-64-marks",'
SPECIFICATION_64_MARK_PARAMETERS_DIRECTORY_LINE_OF_THE_OTHER_CLASS = '"parameters_directory": "r8-invisible-reputation-16-marks",'
SPECIFICATION_VERIFICATION_ORDER_END_OF_THE_MARKS_ROOT_CODES = '"marks_root_issued_in_the_future", "marks_root_depth_mismatch",'
SPECIFICATION_VERIFICATION_ORDER_WITHOUT_THE_LAST_MARKS_ROOT_CODE = '"marks_root_issued_in_the_future",'
SPECIFICATION_MARK_LEAF_LABEL_TEXT = '"label_text": "airs-zkpr-v1/mark-leaf"'
SPECIFICATION_MARK_LEAF_LABEL_TEXT_CHANGED = '"label_text": "airs-zkpr-v1/mark-leaf-changed"'
# (updated 2026-12-16: Level B added one more argument, the hardware key type, at the end of this line; the defect is unchanged: the marks tree depth is read as 0)
LOADER_LINE_THAT_READS_THE_MARKS_TREE_DEPTH = ('tuple(entry["public_signal_order"]), tuple(entry["presentation_members"]), int(entry.get("marks_tree_depth", 0)), '
                                               'str(entry.get("level_b_hardware_key_type", "")))\n')
LOADER_LINE_THAT_IGNORES_THE_MARKS_TREE_DEPTH = ('tuple(entry["public_signal_order"]), tuple(entry["presentation_members"]), 0, '
                                                 'str(entry.get("level_b_hardware_key_type", "")))  # MUTATION: the marks tree depth is never read\n')
SNAPSHOT_TOOL_LINE_THAT_REPORTS_A_REMOVED_RECIPE_LEAF = '      problems.append(f"recipes and formats specification {path} was removed")\n'
SNAPSHOT_TOOL_LINE_THAT_REPORTS_A_REMOVED_ERROR_CODE = '      problems.append(f"error code {code!r} was removed")\n'
SNAPSHOT_TOOL_LOOP_OVER_THE_FROZEN_ERROR_CODES = '  for code in snapshot["error_code_names"]:\n'
SNAPSHOT_TOOL_LOOP_OVER_THE_FROZEN_ERROR_CODES_AFTER_A_REPORT_OF_ADDED_LABELS = (
  '  problems.extend(f"label {name!r} was added" for name in current["labels_by_name"] if name not in snapshot["labels_by_name"])  # MUTATION: an addition is reported as a problem\n'
  + SNAPSHOT_TOOL_LOOP_OVER_THE_FROZEN_ERROR_CODES)

MUTATIONS_OF_GATE_C4_0 = [
  # ---- check 1 (the specification against the design)
  make_a_mutation(("specification_points_the_64_mark_recipe_at_the_parameters_of_the_16_mark_recipe", "a verifier of the large class would load the keys of the small class",
                   SPECIFICATION_RECIPES_FILE, SPECIFICATION_64_MARK_PARAMETERS_DIRECTORY_LINE, SPECIFICATION_64_MARK_PARAMETERS_DIRECTORY_LINE_OF_THE_OTHER_CLASS), {1}),
  make_a_mutation(("specification_gives_the_64_mark_recipe_a_marks_tree_depth_of_7", "the capacity of the large class would be 128 marks and not the 64 that its circuit has",
                   SPECIFICATION_RECIPES_FILE, '"marks_tree_depth": 6,', '"marks_tree_depth": 7,'), {1}),
  make_a_mutation(("specification_leaves_a_marks_root_code_out_of_the_verification_order", "a refusal that R8 can give would have no place in the order of the checks",
                   SPECIFICATION_ERROR_CODES_FILE, SPECIFICATION_VERIFICATION_ORDER_END_OF_THE_MARKS_ROOT_CODES, SPECIFICATION_VERIFICATION_ORDER_WITHOUT_THE_LAST_MARKS_ROOT_CODE), {1}),
  make_a_mutation(("specification_changes_the_text_of_the_mark_leaf_label", "every mark leaf would be hashed under another label than the circuit uses",
                   SPECIFICATION_LABELS_FILE, SPECIFICATION_MARK_LEAF_LABEL_TEXT, SPECIFICATION_MARK_LEAF_LABEL_TEXT_CHANGED), {1}),
  make_a_mutation(("library_recipe_loader_ignores_the_marks_tree_depth", "the library would build the marks tree of an R8 recipe with depth 0",
                   RECIPE_DEFINITIONS_FILE, LOADER_LINE_THAT_READS_THE_MARKS_TREE_DEPTH, LOADER_LINE_THAT_IGNORES_THE_MARKS_TREE_DEPTH), {1}),
  # ---- check 2 (the frozen snapshot)
  make_a_mutation(("specification_changes_a_frozen_value_that_only_the_snapshot_names", "a frozen value changes silently (here the allowed clock skew): only the snapshot can see it",
                   SPECIFICATION_RECIPES_FILE, '"allowed_clock_skew_in_seconds": 300,', '"allowed_clock_skew_in_seconds": 301,'), {2}),
  make_a_mutation(("snapshot_tool_does_not_notice_a_removed_recipe_leaf", "a frozen recipe could be removed from the specification without anyone being told",
                   SNAPSHOT_TOOL_FILE, SNAPSHOT_TOOL_LINE_THAT_REPORTS_A_REMOVED_RECIPE_LEAF, "      pass  # MUTATION: a removed recipe leaf is not reported\n"), {2}),
  make_a_mutation(("snapshot_tool_does_not_notice_a_removed_error_code", "a frozen error code could be removed from the specification without anyone being told",
                   SNAPSHOT_TOOL_FILE, SNAPSHOT_TOOL_LINE_THAT_REPORTS_A_REMOVED_ERROR_CODE, "      pass  # MUTATION: a removed error code is not reported\n"), {2}),
  make_a_mutation(("snapshot_tool_reports_an_addition_as_a_problem", "the freeze would forbid what it promises to allow (a new label), so the good-record circuit of F44 could not be added",
                   SNAPSHOT_TOOL_FILE, SNAPSHOT_TOOL_LOOP_OVER_THE_FROZEN_ERROR_CODES, SNAPSHOT_TOOL_LOOP_OVER_THE_FROZEN_ERROR_CODES_AFTER_A_REPORT_OF_ADDED_LABELS), {2}),
  # ---- check 5 (the teeth of the parameter verification tool: each mutant switches off ONE step of the tool; checks 1-4 pass on the real files, check 5 must see it on a damaged copy)
  make_a_mutation(("parameter_tool_never_compares_the_installed_files_with_their_recorded_hashes", "a proving key, a verification key or a circuit program that was replaced would be reported as the recorded one",
                   PARAMETER_VERIFICATION_TOOL_FILE, PARAMETER_TOOL_INSTALLED_FILE_HASH_REPORT, PARAMETER_TOOL_INSTALLED_FILE_HASH_REPORT_THAT_ALWAYS_PASSES), {5}),
  make_a_mutation(("parameter_tool_never_compares_the_recompiled_constraint_file_with_the_record", "the keys could belong to another circuit than the one in the source tree",
                   PARAMETER_VERIFICATION_TOOL_FILE, PARAMETER_TOOL_RECOMPILED_CONSTRAINT_FILE_COMPARISON, PARAMETER_TOOL_RECOMPILED_CONSTRAINT_FILE_COMPARISON_THAT_ALWAYS_PASSES), {5}),
  make_a_mutation(("parameter_tool_never_compares_the_verification_key_with_the_one_derived_from_the_proving_key", "a verification key that does not belong to the proving key would be reported as the right one",
                   PARAMETER_VERIFICATION_TOOL_FILE, PARAMETER_TOOL_DERIVED_VERIFICATION_KEY_REPORT, PARAMETER_TOOL_DERIVED_VERIFICATION_KEY_REPORT_THAT_ALWAYS_PASSES), {5}),
  make_a_mutation(("parameter_tool_does_not_require_zkey_ok", "a proving key that was not made from this circuit and the public powers of tau would be reported as verified",
                   PARAMETER_VERIFICATION_TOOL_FILE, PARAMETER_TOOL_ZKEY_OK_REPORT, PARAMETER_TOOL_ZKEY_OK_REPORT_THAT_ALWAYS_PASSES), {5}),
  make_a_mutation(("parameter_tool_does_not_count_the_phase_2_contributions", "a proving key with a hidden, unrecorded second contribution would be reported as the recorded one",
                   PARAMETER_VERIFICATION_TOOL_FILE, PARAMETER_TOOL_CONTRIBUTION_COMPARISON, PARAMETER_TOOL_CONTRIBUTION_COMPARISON_THAT_ALWAYS_PASSES), {5}),
]


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------- gate C4.6 (the reference service)
# Each mutant breaks ONE behaviour of the service, of its limits, of the sandbox's issuer directory or of the builder of the deployment files, in the private copy from which the gate builds its
# package and starts its real service processes. (The libraries under the service have their own gates: C2.x for the List Publisher, C4.3 for the Mark Publisher.) Where a defect would show in more
# than one check, the expected check is the FIRST one that must fail (the gate stops there): the comment of the mutant says why.
REFERENCE_SERVICE_DIRECTORY = PYTHON_LIBRARY + "reference_service/"
REQUEST_LIMITS_FILE = REFERENCE_SERVICE_DIRECTORY + "request_limits_for_a_public_sandbox.py"
REFERENCE_SERVICE_APPLICATION_FILE = REFERENCE_SERVICE_DIRECTORY + "reference_service_wsgi_application.py"
SANDBOX_ISSUER_DIRECTORY_FILE = REFERENCE_SERVICE_DIRECTORY + "sandbox_issuer_key_directory_in_sqlite.py"
SANDBOX_REGISTRAR_FILE = REFERENCE_SERVICE_DIRECTORY + "sandbox_registrar_with_a_published_signing_key.py"
REFERENCE_SERVICE_RUNNER_FILE = REFERENCE_SERVICE_DIRECTORY + "run_the_reference_service.py"
DEPLOYMENT_FILES_BUILDER_FILE = "tools/build_reference_service_package_for_rep_u_tation_com.py"
COUNTER_DECISION_LINES = ("      if len(times) >= self._maximum_requests_in_the_window:\n        return False\n      times.append(now)\n      return True\n")
COUNTER_DECISION_LINES_THAT_COUNT_THE_REFUSED_REQUEST_TOO = (
  "      times.append(now)  # MUTATION: a request that is refused is counted too\n      if len(times) > self._maximum_requests_in_the_window:\n        return False\n      return True\n")
COUNTER_WINDOW_LINE = "      while times and times[0] <= now - self._window_in_seconds:\n"
COUNTER_WINDOW_LINE_WITH_THE_BOUNDARY_ONE_INSTANT_LATER = "      while times and times[0] < now - self._window_in_seconds:  # MUTATION: a request leaves the window one instant too late\n"
ADDRESS_RULE_LINE_THAT_TRUSTS_THE_FORWARDING_HEADER_ONLY_FROM_THIS_COMPUTER = "  if connection_address_text in addresses_whose_forwarding_header_is_believed:\n"
ADDRESS_RULE_LINE_THAT_TRUSTS_THE_FORWARDING_HEADER_FROM_ANY_CONNECTION = "  if True:  # MUTATION: the forwarding header is believed from any connection\n"
ADDRESS_RULE_LINE_THAT_RETURNS_THE_VALIDATED_ADDRESS = "        return str(ipaddress.ip_address(forwarded_address_text))\n"
ADDRESS_RULE_LINE_THAT_RETURNS_THE_HEADER_AS_IT_IS = "        return forwarded_address_text  # MUTATION: the header is not parsed as an address\n"
BOUND_LINE = "    self._semaphore = threading.BoundedSemaphore(maximum_requests_in_flight)\n"
BOUND_LINE_WITH_ONE_PLACE_TOO_MANY = "    self._semaphore = threading.BoundedSemaphore(maximum_requests_in_flight + 1)  # MUTATION: one place more than the bound\n"
COMPOSITE_500_ANSWER_LINE = '      return self._error_answer(start_response, 500, "internal_error", "the service could not handle the request")\n'
COMPOSITE_500_ANSWER_LINE_THAT_SHOWS_THE_MESSAGE = '      return self._error_answer(start_response, 500, "internal_error", str(unexpected_problem))  # MUTATION: the message of the exception is shown\n'
COMPOSITE_LEAVE_LINES = "    finally:\n      self._bound_on_requests_in_flight.leave()\n"
COMPOSITE_LEAVE_LINES_THAT_NEVER_RUN = "    else:  # MUTATION: the place is given back only when no value was returned, which is never\n      self._bound_on_requests_in_flight.leave()\n"
COMPOSITE_HEALTH_EXEMPTION_LINE = "    if path != PATH_OF_THE_HEALTH_REPORT:\n"
COMPOSITE_COUNTER_CHOICE_LINE = "      counter = self._counter_of_writing_requests if method == \"POST\" else self._counter_of_reading_requests\n"
COMPOSITE_COUNTER_CHOICE_LINE_WITH_THE_COUNTERS_SWAPPED = "      counter = self._counter_of_reading_requests if method == \"POST\" else self._counter_of_writing_requests  # MUTATION: the counters are swapped\n"
COMPOSITE_CAP_LINE = "      if self._number_of_live_entries_in_all_agent_lists() >= self._maximum_live_entries_in_all_agent_lists:\n"
COMPOSITE_CAP_LINE_WITH_THE_BOUNDARY_ONE_ENTRY_LATER = "      if self._number_of_live_entries_in_all_agent_lists() > self._maximum_live_entries_in_all_agent_lists:  # MUTATION: the cap is exceeded by one entry\n"
COMPOSITE_RETRY_AFTER_TEXT = ', [("Retry-After", "60")])\n'
COMPOSITE_RETRY_AFTER_TEXT_WITHOUT_THE_HEADER = ")  # MUTATION: no Retry-After\n"
COMPOSITE_CONTENT_TYPE_LINE = '    if str(environ.get("CONTENT_TYPE", "")).split(";", 1)[0].strip().lower() != "application/json":\n'
COMPOSITE_BODY_LIMIT_LINE = "    if declared_length < 0 or declared_length > MAXIMUM_OCTETS_OF_AN_ISSUER_KEY_REGISTRATION_BODY:\n"
COMPOSITE_BODY_LIMIT_LINE_WITHOUT_THE_LIMIT = "    if declared_length < 0:  # MUTATION: no limit on the length of the body\n"
COMPOSITE_JSON_LINE = '      document = json.loads(body_octets.decode("utf-8"), object_pairs_hook=_reject_duplicate_member_names_in_a_json_object)\n'
COMPOSITE_JSON_LINE_THAT_ACCEPTS_DUPLICATE_MEMBER_NAMES = '      document = json.loads(body_octets.decode("utf-8"))  # MUTATION: the last of two members of one name wins\n'
COMPOSITE_MARKS_ROUTE_LINES = "    if path in MARKS_PATHS:\n      return self._mark_publisher_application(environ, start_response)\n"
COMPOSITE_MARKS_ROUTE_LINES_TO_THE_LIST_APPLICATION = "    if path in MARKS_PATHS:\n      return self._list_publisher_application(environ, start_response)  # MUTATION: the Mark Publisher's paths go to the List Publisher\n"
COMPOSITE_DESCRIPTION_TEXT = "lambda: self._json_answer(start_response, 200, self._describe_this_service(), True))"
COMPOSITE_DESCRIPTION_TEXT_WITHOUT_THE_PUBLIC_READ_HEADERS = "lambda: self._json_answer(start_response, 200, self._describe_this_service(), False))  # MUTATION: not a public read"
COMPOSITE_ENTRY_LINE = "    if not self._bound_on_requests_in_flight.try_to_enter():\n"
COMPOSITE_ENTRY_LINE_PRECEDED_BY_THE_WRITING_OF_THE_AUTHORIZATION_HEADER = (
  '    __import__("sys").stderr.write(str(environ.get("HTTP_AUTHORIZATION")) + "\\n") if environ.get("HTTP_AUTHORIZATION") else None  # MUTATION: a debugging line that prints the token\n'
  + COMPOSITE_ENTRY_LINE)
DIRECTORY_REFUSAL_OF_ANOTHER_KEY_LINE = '          raise SandboxIssuerRegistrationRefused("issuer_already_registered_with_another_key", "this origin has a key already: use another origin for another key")\n'
DIRECTORY_LINES_THAT_REPLACE_THE_KEY = (
  '          connection.execute("UPDATE sandbox_issuers SET public_key_x = ?, public_key_y = ? WHERE issuer_origin = ?", (key_to_store["x"], key_to_store["y"], issuer_origin_text))'
  "  # MUTATION: another key takes over the origin\n          return True\n")
DIRECTORY_CAPACITY_LINE = '        if connection.execute("SELECT COUNT(*) FROM sandbox_issuers").fetchone()[0] >= self._maximum_number_of_issuers:\n'
DIRECTORY_CAPACITY_LINE_WITH_THE_BOUNDARY_ONE_ISSUER_LATER = (
  '        if connection.execute("SELECT COUNT(*) FROM sandbox_issuers").fetchone()[0] > self._maximum_number_of_issuers:  # MUTATION: one issuer too many\n')
DIRECTORY_CANONICAL_ORIGIN_LINE = "    if not origin_is_canonical:\n"
RUNNER_CHMOD_LINE = ("    os.chmod(data_directory, 0o700)  # mkdir's mode does not change a directory that already exists (an installer or an operator may have made it readable by others)\n")
RUNNER_AGENT_LOOP_LINE = "  for agent_number in range(number_of_demonstration_agents):\n"
RUNNER_AGENT_LOOP_LINE_WITH_ONE_AGENT_LESS = "  for agent_number in range(number_of_demonstration_agents - 1):  # MUTATION: the last demonstration agent is not enrolled\n"
RUNNER_SECRET_DERIVATION_LINE = ('  digest = hashlib.sha256((PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED + "|" + str(agent_number)).encode("utf-8")).digest()\n')
RUNNER_SECRET_DERIVATION_LINE_WITH_ANOTHER_SEPARATOR = (
  '  digest = hashlib.sha256((PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED + ":" + str(agent_number)).encode("utf-8")).digest()  # MUTATION\n')
RUNNER_STOPPED_AND_EXIT_LINES = '  print("STOPPED", flush=True)\n  return 0\n'
RUNNER_STOPPED_AND_EXIT_LINES_WITH_EXIT_STATUS_ONE = '  print("STOPPED", flush=True)\n  return 1  # MUTATION: a requested stop ends with a failure status\n'
RUNNER_STOPPED_LINE = '  print("STOPPED", flush=True)\n'
RUNNER_REFUSAL_LINES = '      if refusal.reason_code not in ("identifier_already_has_an_entry", "commitment_already_on_the_list"):\n        raise\n'
RUNNER_REFUSAL_LINES_THAT_ALWAYS_RAISE = "      raise  # MUTATION: an agent that is already on the list is an error, so a service with a data directory cannot start again\n"
RUNNER_REPORT_LINE = '  print(f"unexpected error {type(unexpected_problem).__name__} at {places}", file=sys.stderr, flush=True)\n'
RUNNER_REPORT_LINE_WITH_THE_MESSAGE = '  print(f"unexpected error {type(unexpected_problem).__name__}: {unexpected_problem} at {places}", file=sys.stderr, flush=True)  # MUTATION: the message is reported\n'
# The seed is printed AFTER the LISTENING line, not before it. The first version of this mutant printed it before (right after the List Publisher was made), which disturbed the FIRST LINE of the output that
# check 1 reads, so check 1 stopped the run on that first-line assertion and never reached its own scan of the output for the seeds (verdict CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK, 2026-12-15). With the print after
# the LISTENING line the same check 1 stops on the right assertion ("the standard output of the service holds the signing seed in list_publisher.key"): the docstring of the gate says that check 1 requires "the seeds
# appear nowhere in what the service printed" (the assertion is "the {standard_text_name} of the service holds the {value_name}" in check 1), so the expectation is {1}; the earlier expectation {8} came from the
# belief that no earlier check reads the output for secrets, and that belief was wrong. A leak that happens AFTER check 1 has read the output is a different defect, planted by the mutant below that prints the credential of every request: check 8 has to catch that one.
RUNNER_LISTENING_LINE = (
  '  print(f"LISTENING {service.listening_base_url} (public {arguments.public_base_url}); demonstration agents enrolled at this start: '
  '{service.number_of_demonstration_agents_enrolled_at_this_start}", flush=True)\n')
RUNNER_LISTENING_LINE_FOLLOWED_BY_THE_PRINTING_OF_THE_SEED = (
  RUNNER_LISTENING_LINE + '  print((Path(arguments.data_directory).expanduser() / "list_publisher.key").read_text(encoding="ascii").strip(), flush=True)  # MUTATION: the signing seed is printed on the standard output\n')
# A leak at REQUEST time (after check 1 has read the output of the first start): the credential of every request goes to the standard output. The bearer token of an enrolling agent travels in the
# Authorization field (the service is run by the gate without nginx, so the field reaches the application as HTTP_AUTHORIZATION).
WSGI_PATH_LINE = '    path = environ.get("PATH_INFO", "")\n'
WSGI_PATH_LINE_FOLLOWED_BY_THE_PRINTING_OF_THE_CREDENTIAL = WSGI_PATH_LINE + '    print(environ.get("HTTP_AUTHORIZATION", ""), flush=True)  # MUTATION: the credential of every request is printed on the standard output\n'
BUILDER_MANIFEST_LINE = "    package_manifest[relative_path.as_posix()] = release_to_github_directory.compute_sha256_hex_of_file(destination_path)\n"
BUILDER_MANIFEST_LINE_WITH_A_FIXED_HASH = '    package_manifest[relative_path.as_posix()] = "0" * 64  # MUTATION: the manifest lists a hash that no file has\n'
BUILDER_NGINX_ADDRESS_LINE = "  proxy_set_header X-Real-IP $remote_addr;\n"
BUILDER_NGINX_ADDRESS_LINE_THAT_PASSES_THE_HEADER_OF_THE_CLIENT = "  proxy_set_header X-Real-IP $http_x_real_ip;\n"
BUILDER_NGINX_PROTOCOL_LINE = "  proxy_set_header X-Forwarded-Proto $scheme;\n"
BUILDER_NGINX_PROTOCOL_LINE_PRECEDED_BY_THE_FORWARDED_FOR_LINE = "  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n" + BUILDER_NGINX_PROTOCOL_LINE
BUILDER_DATA_DIRECTORY_LINE = 'DATA_DIRECTORY_ON_THE_SERVER = "/home/aura/airs-zkpr-data"\n'
BUILDER_DATA_DIRECTORY_LINE_INSIDE_THE_SITE_DIRECTORY = 'DATA_DIRECTORY_ON_THE_SERVER = "/home/aura/websites/rep-u-tation.com/airs-zkpr-data"\n'
BUILDER_NGINX_PROXY_PASS_LINE = "  proxy_pass http://127.0.0.1:{PORT_OF_THE_SERVICE_ON_THE_SERVER};\n"
BUILDER_NGINX_PROXY_PASS_LINE_FOR_THE_NEXT_PORT = "  proxy_pass http://127.0.0.1:{PORT_OF_THE_SERVICE_ON_THE_SERVER + 1};\n"
BUILDER_UNIT_DATA_DIRECTORY_TEXT = "--data-directory {DATA_DIRECTORY_ON_THE_SERVER} --public-base-url"
BUILDER_UNIT_DATA_DIRECTORY_TEXT_WITH_A_MISTYPED_FLAG = "--data-directorry {DATA_DIRECTORY_ON_THE_SERVER} --public-base-url"
BUILDER_SECRET_FINDINGS_LINE = "  if secret_findings:\n"
BUILDER_SYMBOLIC_LINK_LINE = "      if file_path.is_symlink():\n"
BUILDER_PACKAGE_FILE_PATTERNS_LINE = '  for directory_name, pattern in (("python/" + PACKAGE_DIRECTORY_NAME, "*.py"), ("spec", "*.json")):\n'
BUILDER_PACKAGE_FILE_PATTERNS_LINE_THAT_MATCHES_NO_SPECIFICATION_FILE = (
  '  for directory_name, pattern in (("python/" + PACKAGE_DIRECTORY_NAME, "*.py"), ("spec", "*.jsonn")):  # MUTATION: no file of spec/ matches the pattern\n')
BUILDER_NGINX_CONNECT_TIMEOUT_LINE = "  proxy_connect_timeout 5s;\n"
BUILDER_NGINX_CONNECT_TIMEOUT_LINE_WITH_A_DIRECTIVE_THAT_NGINX_DOES_NOT_KNOW = "  proxy_connect_timeoutt 5s;  # MUTATION: a misspelled directive\n"
BUILDER_NGINX_PATHS_LINE = 'PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE = ("/airs-zkpr/v1/", "/airs-zkpr/sandbox/v1/")\n'
BUILDER_NGINX_PATHS_LINE_WITH_THE_WHOLE_PREFIX_OF_THE_SITE = (
  'PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE = ("/airs-zkpr/", "/airs-zkpr/sandbox/v1/")  # MUTATION: the whole prefix of the site goes to the service\n')
BUILDER_NGINX_HSTS_LINE = '  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;\n'
BUILDER_NGINX_HSTS_LINE_REMOVED = "  # MUTATION: no Strict-Transport-Security header\n"
BUILDER_NGINX_SECOND_BLOCK_LINE = '{make_the_text_of_one_nginx_location_block_that_sends_a_path_to_the_service(PATHS_BELOW_THE_ORIGIN_THAT_NGINX_SENDS_TO_THE_SERVICE[1])}"""\n'
BUILDER_NGINX_SECOND_BLOCK_LINE_REMOVED = '"""  # MUTATION: the second location block is not written\n'
BUILDER_NGINX_BODY_LIMIT_LINE = "  client_max_body_size 64k;\n"
BUILDER_NGINX_BODY_LIMIT_LINE_REMOVED = "  # MUTATION: no limit on the size of a request body\n"
# (no comment in the text of the directive: the first block must stay exactly as it is, and only the second block differs; the text is inside the f-string of the builder, so the condition is evaluated there)
BUILDER_NGINX_BODY_LIMIT_LINE_THAT_IS_LARGER_BELOW_THE_SANDBOX_PREFIX = '  client_max_body_size {"64k" if path_below_the_origin == "/airs-zkpr/v1/" else "10m"};\n'
BUILDER_UNIT_PYTHON_PATH_LINE = "Environment=PYTHONPATH={DIRECTORY_OF_THE_SITE_ON_THE_SERVER}/{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}/python\n"
BUILDER_UNIT_PYTHON_PATH_LINE_TO_A_DIRECTORY_THAT_DOES_NOT_EXIST = "Environment=PYTHONPATH={DIRECTORY_OF_THE_SITE_ON_THE_SERVER}/{SERVICE_DIRECTORY_NAME_BELOW_THE_SITE}/pythons\n"
BUILDER_UNIT_PORT_TEXT = "--host 127.0.0.1 --port {PORT_OF_THE_SERVICE_ON_THE_SERVER}\nRestart=always"
BUILDER_UNIT_PORT_TEXT_FOR_THE_NEXT_PORT = "--host 127.0.0.1 --port {PORT_OF_THE_SERVICE_ON_THE_SERVER + 1}\nRestart=always"

MUTATIONS_OF_GATE_C4_6 = [
  # ---- check 1 (the service starts and describes itself)
  make_a_mutation(("the_directory_of_the_data_is_not_made_owner_only", "an installer made the data directory readable by others and the service leaves it so (the seeds are 0600 but the names are visible)",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_CHMOD_LINE, "    pass  # MUTATION: the data directory is not made owner-only\n"), {1}),
  make_a_mutation(("one_demonstration_agent_is_not_enrolled", "the sandbox list holds 127 entries and a developer's count of the demonstration agents is wrong",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_AGENT_LOOP_LINE, RUNNER_AGENT_LOOP_LINE_WITH_ONE_AGENT_LESS), {1}),
  make_a_mutation(("the_secrets_of_the_demonstration_agents_are_derived_another_way", "the published rule no longer gives the secrets of the agents that are on the list",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_SECRET_DERIVATION_LINE, RUNNER_SECRET_DERIVATION_LINE_WITH_ANOTHER_SEPARATOR), {1}),
  make_a_mutation(("the_phrase_of_the_sandbox_registrar_changes", "every developer's earlier copy of the library mints tokens that the service refuses (a new version of the sandbox in silence)",
                   SANDBOX_REGISTRAR_FILE, "sandbox registrar signing key, version 1:", "sandbox registrar signing key, version 2:"), {1}),
  make_a_mutation(("the_phrase_of_the_demonstration_agents_changes", "the demonstration agents of an earlier version of the sandbox are no longer those of the service (a new version in silence)",
                   REFERENCE_SERVICE_RUNNER_FILE, "sandbox demonstration agents, version 1:", "sandbox demonstration agents, version 2:"), {1}),
  make_a_mutation(("the_paths_of_the_mark_publisher_go_to_the_list_publisher", "the marks lists cannot be read and no mark can be posted",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_MARKS_ROUTE_LINES, COMPOSITE_MARKS_ROUTE_LINES_TO_THE_LIST_APPLICATION), {1}),
  make_a_mutation(("the_description_of_the_service_is_not_a_public_read", "a browser of another origin cannot read the description (no CORS header) and an intermediary may not cache it",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_DESCRIPTION_TEXT, COMPOSITE_DESCRIPTION_TEXT_WITHOUT_THE_PUBLIC_READ_HEADERS), {1}),
  make_a_mutation(("the_builder_leaves_the_specification_files_out_of_the_package", "the deployed package cannot find the specification files and the service cannot start",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_PACKAGE_FILE_PATTERNS_LINE, BUILDER_PACKAGE_FILE_PATTERNS_LINE_THAT_MATCHES_NO_SPECIFICATION_FILE), {1}),
  # ---- checks 1 to 3 (a place that is never given back: the main service has the default 32 places, and the requests of the first checks add up to more; the first check in which the service has been
  # asked more often than it has places is the one that sees the 503, and that is a measured fact of this gate, not a requirement: the set below holds the checks of which any may be the first)
  make_a_mutation(("a_place_in_the_bound_on_requests_is_never_given_back", "after as many requests as the service has places it answers 503 for ever",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_LEAVE_LINES, COMPOSITE_LEAVE_LINES_THAT_NEVER_RUN), {1, 2, 3}),
  # ---- check 3 (the issuer key registration)
  make_a_mutation(("registration_does_not_require_the_content_type", "a body of another media type is processed as if it were JSON",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_CONTENT_TYPE_LINE, a_python_condition_that_is_never_true(COMPOSITE_CONTENT_TYPE_LINE)), {3}),
  make_a_mutation(("registration_has_no_limit_on_the_length_of_the_body", "a body of any length is read into memory",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_BODY_LIMIT_LINE, COMPOSITE_BODY_LIMIT_LINE_WITHOUT_THE_LIMIT), {3}),
  make_a_mutation(("registration_accepts_a_member_name_twice", "the last of two members of one name wins (the two readers of a body may then disagree)",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_JSON_LINE, COMPOSITE_JSON_LINE_THAT_ACCEPTS_DUPLICATE_MEMBER_NAMES), {3}),
  make_a_mutation(("another_key_takes_over_the_origin_of_an_issuer", "a tester could take over the marks of another tester's origin",
                   SANDBOX_ISSUER_DIRECTORY_FILE, DIRECTORY_REFUSAL_OF_ANOTHER_KEY_LINE, DIRECTORY_LINES_THAT_REPLACE_THE_KEY), {3}),
  make_a_mutation(("registration_does_not_require_a_canonical_origin", "a key could be registered for an origin that no mark can name (marks name canonical origins)",
                   SANDBOX_ISSUER_DIRECTORY_FILE, DIRECTORY_CANONICAL_ORIGIN_LINE, a_python_condition_that_is_never_true(DIRECTORY_CANONICAL_ORIGIN_LINE)), {3}),
  # ---- check 4 (stop and restart; and a token that reaches the error output, which shows first as an error output that is not empty)
  make_a_mutation(("a_requested_stop_ends_with_exit_status_one", "a supervisor sees a failure where an operator asked for a stop",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_STOPPED_AND_EXIT_LINES, RUNNER_STOPPED_AND_EXIT_LINES_WITH_EXIT_STATUS_ONE), {4}),
  make_a_mutation(("the_service_does_not_say_stopped", "an operator or a test cannot tell a clean stop from a crash",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_STOPPED_LINE, "  pass  # MUTATION: the word STOPPED is not printed\n"), {4}),
  make_a_mutation(("a_restart_on_the_same_data_directory_fails_on_its_first_demonstration_agent", "the system service would restart in a loop after the first stop",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_REFUSAL_LINES, RUNNER_REFUSAL_LINES_THAT_ALWAYS_RAISE), {4}),
  make_a_mutation(("a_debugging_line_prints_the_access_token_on_the_error_output", "the token of an agent is written where the operator's logs keep it (the error output is not empty from the first enrollment on, which check 4 sees first)",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_ENTRY_LINE, COMPOSITE_ENTRY_LINE_PRECEDED_BY_THE_WRITING_OF_THE_AUTHORIZATION_HEADER), {4, 8}),
  # ---- check 5 (the limits of a real process)
  make_a_mutation(("the_address_header_is_not_parsed_as_an_address", "every garbage value of the header is a new address with its own allowance: the limit per address means nothing",
                   REQUEST_LIMITS_FILE, ADDRESS_RULE_LINE_THAT_RETURNS_THE_VALIDATED_ADDRESS, ADDRESS_RULE_LINE_THAT_RETURNS_THE_HEADER_AS_IT_IS), {5}),
  make_a_mutation(("the_bound_on_requests_has_one_place_too_many", "the service handles more requests at once than its bound says",
                   REQUEST_LIMITS_FILE, BOUND_LINE, BOUND_LINE_WITH_ONE_PLACE_TOO_MANY), {5}),
  make_a_mutation(("the_health_path_is_counted_against_the_limits", "a supervisor that polls the health path is itself refused when its address is over its limit",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_HEALTH_EXEMPTION_LINE, "    if True:  # MUTATION: the health path is counted like any other\n"), {5}),
  make_a_mutation(("reads_and_writes_are_counted_with_the_other_counter", "the limit for writes applies to reads and the limit for reads to writes",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_COUNTER_CHOICE_LINE, COMPOSITE_COUNTER_CHOICE_LINE_WITH_THE_COUNTERS_SWAPPED), {5}),
  make_a_mutation(("the_cap_on_the_entries_is_exceeded_by_one", "the lists hold one entry more than the sandbox takes",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_CAP_LINE, COMPOSITE_CAP_LINE_WITH_THE_BOUNDARY_ONE_ENTRY_LATER), {5}),
  make_a_mutation(("the_cap_on_the_entries_is_never_applied", "a stranger could grow the lists until the signing of a root takes longer than a request may",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_CAP_LINE, a_python_condition_that_is_never_true(COMPOSITE_CAP_LINE)), {5}),
  make_a_mutation(("a_refusal_for_too_many_requests_has_no_retry_after", "an honest script that is refused is not told when to come back",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_RETRY_AFTER_TEXT, COMPOSITE_RETRY_AFTER_TEXT_WITHOUT_THE_HEADER), {5}),
  # ---- check 6 (the pieces alone)
  make_a_mutation(("the_counter_counts_the_requests_that_it_refuses", "an address that keeps asking is never let in again",
                   REQUEST_LIMITS_FILE, COUNTER_DECISION_LINES, COUNTER_DECISION_LINES_THAT_COUNT_THE_REFUSED_REQUEST_TOO), {6}),
  make_a_mutation(("a_request_leaves_the_window_one_instant_too_late", "the window is a little longer than the limit says",
                   REQUEST_LIMITS_FILE, COUNTER_WINDOW_LINE, COUNTER_WINDOW_LINE_WITH_THE_BOUNDARY_ONE_INSTANT_LATER), {6}),
  make_a_mutation(("the_forwarding_header_is_believed_from_any_connection", "any client that reaches the service directly writes its own address (and so its own allowance)",
                   REQUEST_LIMITS_FILE, ADDRESS_RULE_LINE_THAT_TRUSTS_THE_FORWARDING_HEADER_ONLY_FROM_THIS_COMPUTER,
                   ADDRESS_RULE_LINE_THAT_TRUSTS_THE_FORWARDING_HEADER_FROM_ANY_CONNECTION), {6}),
  make_a_mutation(("an_unexpected_error_shows_its_message_to_the_client", "a part of a request (a token, a body) is sent back to whoever caused the error",
                   REFERENCE_SERVICE_APPLICATION_FILE, COMPOSITE_500_ANSWER_LINE, COMPOSITE_500_ANSWER_LINE_THAT_SHOWS_THE_MESSAGE), {6}),
  make_a_mutation(("the_issuer_directory_takes_one_issuer_more_than_its_capacity", "the table of the sandbox's issuers is not bounded as it says",
                   SANDBOX_ISSUER_DIRECTORY_FILE, DIRECTORY_CAPACITY_LINE, DIRECTORY_CAPACITY_LINE_WITH_THE_BOUNDARY_ONE_ISSUER_LATER), {6}),
  make_a_mutation(("the_error_reporter_of_the_service_reports_the_message", "a part of a request is written in the operator's logs",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_REPORT_LINE, RUNNER_REPORT_LINE_WITH_THE_MESSAGE), {6}),
  # ---- check 7 (the nginx file in a real nginx: what only a real nginx shows; where the text check 9 would also see the defect, check 7 comes first)
  make_a_mutation(("nginx_passes_the_address_header_of_the_client", "a client writes its own X-Real-IP and the service believes it (the service believes that header from nginx)",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_ADDRESS_LINE, BUILDER_NGINX_ADDRESS_LINE_THAT_PASSES_THE_HEADER_OF_THE_CLIENT), {7}),
  make_a_mutation(("nginx_sends_the_requests_to_another_port_than_the_service_listens_on", "every request through nginx fails with 502",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_PROXY_PASS_LINE, BUILDER_NGINX_PROXY_PASS_LINE_FOR_THE_NEXT_PORT), {7}),
  make_a_mutation(("nginx_has_no_limit_on_the_size_of_a_request_body", "the second wall against large bodies is missing",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_BODY_LIMIT_LINE, BUILDER_NGINX_BODY_LIMIT_LINE_REMOVED), {7}),
  make_a_mutation(("nginx_has_a_directive_that_it_does_not_know", "nginx refuses the file: a reload of the server's nginx fails and the site stays on its old configuration",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_CONNECT_TIMEOUT_LINE, BUILDER_NGINX_CONNECT_TIMEOUT_LINE_WITH_A_DIRECTIVE_THAT_NGINX_DOES_NOT_KNOW), {7}),
  make_a_mutation(("the_whole_prefix_of_the_site_goes_to_the_service", "the landing page (a static file of the site) would be sent to the service, which answers 404 to it",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_PATHS_LINE, BUILDER_NGINX_PATHS_LINE_WITH_THE_WHOLE_PREFIX_OF_THE_SITE), {7}),
  make_a_mutation(("nginx_does_not_add_the_hsts_header", "the answers of the service lack the header that the rest of the site sends (the service itself never sends it)",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_HSTS_LINE, BUILDER_NGINX_HSTS_LINE_REMOVED), {7}),
  make_a_mutation(("nginx_has_no_location_for_the_second_prefix", "the sandbox's issuer key registration would be answered by the site's 404",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_SECOND_BLOCK_LINE, BUILDER_NGINX_SECOND_BLOCK_LINE_REMOVED), {7}),
  # ---- check 1 reads the output of the first start for the seeds (the leak at start-up); check 8 (nothing that must stay secret leaves) reads every answer, output, log and database file after all the traffic
  # (the leak at request time, which check 1 could not have seen); the verdict says so if either check turns out to see the other's leak
  make_a_mutation(("the_signing_seed_of_the_list_publisher_is_printed_on_the_standard_output", "the key that signs every root of every agent list would sit in the operator's logs",
                   REFERENCE_SERVICE_RUNNER_FILE, RUNNER_LISTENING_LINE, RUNNER_LISTENING_LINE_FOLLOWED_BY_THE_PRINTING_OF_THE_SEED), {1}),
  make_a_mutation(("the_access_token_of_every_request_is_printed_on_the_standard_output", "the access token of every enrolling agent would sit in the operator's logs",
                   REFERENCE_SERVICE_APPLICATION_FILE, WSGI_PATH_LINE, WSGI_PATH_LINE_FOLLOWED_BY_THE_PRINTING_OF_THE_CREDENTIAL), {8}),
  # ---- check 9 (the files for the server, read as text: what check 7 cannot see because it exercises only one path of each block)
  make_a_mutation(("the_manifest_lists_a_hash_that_no_file_has", "the manifest of the package cannot be used to see whether the deployed files are those that were built",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_MANIFEST_LINE, BUILDER_MANIFEST_LINE_WITH_A_FIXED_HASH), {9}),
  make_a_mutation(("nginx_passes_x_forwarded_for_on", "the service would receive a header that it does not use and that a client can write",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_PROTOCOL_LINE, BUILDER_NGINX_PROTOCOL_LINE_PRECEDED_BY_THE_FORWARDED_FOR_LINE), {9}),
  make_a_mutation(("the_second_nginx_block_has_another_body_limit", "a request body of ten megabytes would reach the service through the sandbox prefix (check 7 posts only below the first prefix)",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_NGINX_BODY_LIMIT_LINE, BUILDER_NGINX_BODY_LIMIT_LINE_THAT_IS_LARGER_BELOW_THE_SANDBOX_PREFIX), {9}),
  make_a_mutation(("the_data_directory_is_inside_the_site_directory", "the next deployment (git clean -ffdx in the site directory) deletes the signing seeds and the databases",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_DATA_DIRECTORY_LINE, BUILDER_DATA_DIRECTORY_LINE_INSIDE_THE_SITE_DIRECTORY), {9}),
  make_a_mutation(("the_system_service_has_a_flag_that_the_service_does_not_know", "the system service fails at its first start",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_UNIT_DATA_DIRECTORY_TEXT, BUILDER_UNIT_DATA_DIRECTORY_TEXT_WITH_A_MISTYPED_FLAG), {9}),
  make_a_mutation(("the_builder_does_not_scan_for_secrets", "a token that is in a source file would be published on the site",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_SECRET_FINDINGS_LINE, a_python_condition_that_is_never_true(BUILDER_SECRET_FINDINGS_LINE)), {9}),
  make_a_mutation(("the_builder_takes_a_symbolic_link_into_the_package", "a file outside the source tree could be copied into the package through a link",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_SYMBOLIC_LINK_LINE, a_python_condition_that_is_never_true(BUILDER_SYMBOLIC_LINK_LINE)), {9}),
  make_a_mutation(("the_system_service_has_a_python_path_to_a_directory_that_does_not_exist", "the system service cannot import the library",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_UNIT_PYTHON_PATH_LINE, BUILDER_UNIT_PYTHON_PATH_LINE_TO_A_DIRECTORY_THAT_DOES_NOT_EXIST), {9}),
  make_a_mutation(("the_system_service_listens_on_another_port_than_nginx_sends_to", "every request through nginx fails with 502",
                   DEPLOYMENT_FILES_BUILDER_FILE, BUILDER_UNIT_PORT_TEXT, BUILDER_UNIT_PORT_TEXT_FOR_THE_NEXT_PORT), {9}),
]


def find_the_gate_file_name_that_starts_with(prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with {prefix}, found {matches}")
  return matches[0]


machinery.GATES.clear()  # the phase 2 gates have their own tool; this tool offers the phase 4 gates C4.0, C4.2, C4.3, C4.4 and C4.5 (C4.1 has its own tool for the circuit)
machinery.GATES.update({
  "c4_0": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_0_"), 5, "phase_c4_0_gate_mutation_checks", MUTATIONS_OF_GATE_C4_0,
                                   the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it=True),
  "c4_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_2_"), 8, "phase_c4_2_gate_mutation_checks", MUTATIONS_OF_GATE_C4_2),
  "c4_3": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_3_"), 10, "phase_c4_3_gate_mutation_checks", MUTATIONS_OF_GATE_C4_3),
  "c4_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_4_"), 6, "phase_c4_4_gate_mutation_checks", MUTATIONS_OF_GATE_C4_4),
  "c4_5": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_5_"), 5, "phase_c4_5_gate_mutation_checks", MUTATIONS_OF_GATE_C4_5),
  "c4_6": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c4_6_"), 9, "phase_c4_6_gate_mutation_checks", MUTATIONS_OF_GATE_C4_6)})
machinery.__doc__ = __doc__  # the command line description

if __name__ == "__main__":
  machinery.main()
