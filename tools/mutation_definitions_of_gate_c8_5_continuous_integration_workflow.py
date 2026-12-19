"""The defects that the mutation meta-test of gate C8.5 (the continuous integration workflow runs only real commands with pinned actions, the least permissions and the badge of the README; DECISIONS F60, F61)
plants in the gate's OWN code: in the conditions of its five checks and in the reading of the workflow. (The workflow file itself is not a mutation target: it is the thing under test, and the gate's own negative
controls, check 6, plant damage in a copy of its text.)

WHAT THE EXPECTED CHECK MEANS. The gate has six checks, and every planted defect is run against all six. A defect that makes a check refuse something that is true of the real workflow is seen by that check
(the number named). A defect that WEAKENS a check (a condition replaced by True) changes nothing for the real workflow: it is seen only by check 6, the negative controls, which damage a copy of the workflow's text
and demand that the check named refuses it for the reason named. So most of the expected numbers below are 6: a weakened condition is caught if, and only if, one of the controls needs it.

EVERY WEAKENED CONDITION BELOW HAS ITS CONTROL. Before this entry was first run (2026-12-18) the gate was read, condition by condition, against the list of defects below, and many conditions had no control: the gate
would have accepted a workflow that broke them. For each one a row was added to `PLANTED_DAMAGE_TO_THE_WORKFLOW` (the 23 rows that follow the comment "added when the typed mutation entry of this gate ... was written":
an explicit YAML tag, a workflow that is not a mapping, triggers under a quoted key, the triggers as a list, two schedules, a monthly schedule, an extra job, a timeout above the limit of GitHub, a timeout that is
`true`, a runner that is not Ubuntu, a Node-alone job that does not run the vector runner, an unbalanced quote, a word that reaches the network, an npm command that is neither `ci` nor `run`, an npm script that
does not exist, a run line that names no program file, a vector pattern that matches nothing, a file argument that does not exist, a make line that names no target, a step that sets an environment variable that
looks like a credential, the triggers workflow_run and repository_dispatch, a mention of id-token). The first run of the entry then caught all 54 defects (2 in check 1, 52 in check 6). That the gate was
strengthened by reading and not by surviving mutants is the difference from the entry of gate C8.6, whose calibration found 29 conditions without a control.

EQUIVALENT DEFECTS THAT WERE CONSIDERED AND ARE NOT PLANTED (each is a change that no workflow and no copy of one can tell from the original):
  - the refusal of a YAML alias (`require(not isinstance(event, yaml.AliasEvent), ...)`): an alias cannot appear in a document without its anchor, and the anchor is refused first (the events are read in the order of
    the text), so no input reaches the alias line;
  - `require(tokens, ...)` (an empty command): the lines are stripped and the empty ones are skipped when they are read, so a line is never empty here;
  - `require(lines, ...)` (a job that runs no command) in check 2: check 1 refuses such a job first (it names the make targets that every job must run), and a copy that reaches check 2 alone has a command in every job;
  - `require(actions, ...)` (a workflow without any action): the same, check 1 needs the checkout in each job;
  - the continuation of a run line that ends with a backslash (`if line.endswith("\\\\")`) and the skipping of comment lines inside a `run:`: no run line of the workflow ends with a backslash or holds a comment, so
    the real file does not need either; both are there for a person who writes the next workflow;
  - a weakened assertion of the controls themselves (the reason `fragment in str(refusal)`, the `raise` for a damage that was NOT refused, the void-damage test): every control satisfies them as it stands.
"""
from __future__ import annotations

from pathlib import Path
from typing import FrozenSet, List, Tuple

GATE_FILE = "gates/" + next((Path(__file__).resolve().parent.parent / "gates").glob("gate_c8_5_*.py")).name
NUMBER_OF_CHECKS_RUN_AGAINST_EVERY_COPY = 6


def one_defect_in_the_gate(name: str, what_real_defect_it_stands_for: str, old_text_that_appears_once: str, new_text: str, checks_in_which_the_gate_must_fail: FrozenSet[int]) -> Tuple:
  return (name, what_real_defect_it_stands_for, GATE_FILE, old_text_that_appears_once, new_text, checks_in_which_the_gate_must_fail)


def a_condition_that_is_always_true(name: str, what_real_defect_it_stands_for: str, old_text_up_to_and_including_the_condition_and_its_comma: str,
                                    checks_in_which_the_gate_must_fail: FrozenSet[int] = frozenset({6})) -> Tuple:
  """`require(CONDITION, message...` becomes `require(True, message...`: the check no longer demands what it demanded."""
  assert old_text_up_to_and_including_the_condition_and_its_comma.startswith("require(") and old_text_up_to_and_including_the_condition_and_its_comma.endswith(",")
  return one_defect_in_the_gate(name, what_real_defect_it_stands_for, old_text_up_to_and_including_the_condition_and_its_comma, "require(True,", checks_in_which_the_gate_must_fail)


DEFINITIONS_OF_THE_GATES_OWN_DECISIONS: List[Tuple] = [
  # ------------------------------------------------------------------------------------------------------------------------------------------------ the strict reading of the file
  a_condition_that_is_always_true("c8_5_strict_reading_accepts_a_tab", "a strict reading that no longer refuses a tab character", r'require("\t" not in text,'),
  a_condition_that_is_always_true("c8_5_strict_reading_accepts_an_anchor", "a strict reading that no longer refuses a YAML anchor", 'require(getattr(event, "anchor", None) is None,'),
  a_condition_that_is_always_true("c8_5_strict_reading_accepts_an_explicit_tag", "a strict reading that no longer refuses an explicit YAML tag", "require(tag is None,"),
  one_defect_in_the_gate("c8_5_strict_reading_accepts_a_key_twice", "a strict reading whose loader no longer refuses a key that appears twice in one mapping", "if key in keys_seen:", "if False:", frozenset({6})),
  a_condition_that_is_always_true("c8_5_strict_reading_accepts_a_document_that_is_not_a_mapping", "a strict reading that no longer refuses a workflow that is a list", "require(isinstance(document, dict),"),
  a_condition_that_is_always_true("c8_5_strict_reading_does_not_demand_the_line_that_opens_the_triggers", "a strict reading that no longer demands the plain line `on:` (a quoted key would be read as the text, not as the word of GitHub)", r'require(re.search(r"^on:\s*$", text, flags=re.M) is not None,'),
  one_defect_in_the_gate("c8_5_the_key_on_is_not_put_back_under_its_name", "a reading that does not put the key that YAML 1.1 reads as the boolean True back under the name `on`", "if True in document:", "if False:", frozenset({1})),
  one_defect_in_the_gate("c8_5_python_versions_are_read_at_commas", "a reader of the Python versions of a job that splits the list at commas instead of at white space", 'versions = str(step.get("with", {}).get("python-version", "")).split()', 'versions = str(step.get("with", {}).get("python-version", "")).split(",")', frozenset({1})),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 1: the shape
  a_condition_that_is_always_true("c8_5_check_1_accepts_triggers_that_are_not_a_mapping", "a check that no longer demands that the triggers are a mapping", "require(isinstance(triggers, dict),"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_compare_the_triggers", "a check that no longer compares the triggers with the four of the contract", "require(sorted(triggers) == sorted(EXPECTED_TRIGGERS),"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_demand_one_schedule", "a check that accepts two schedules, or a schedule that holds more than a cron", 'require(isinstance(schedule, list) and len(schedule) == 1 and set(schedule[0]) == {"cron"},'),
  one_defect_in_the_gate("c8_5_check_1_does_not_look_at_the_day_of_the_week", "a check of the schedule that no longer demands a day of the week (a daily schedule)", 'len(cron_fields) == 5 and cron_fields[4] != "*" and cron_fields[2] == "*" and cron_fields[3] == "*"',
                         'len(cron_fields) == 5 and cron_fields[2] == "*" and cron_fields[3] == "*"', frozenset({6})),
  one_defect_in_the_gate("c8_5_check_1_does_not_look_at_the_day_of_the_month_and_the_month", "a check of the schedule that no longer demands `*` for the day of the month and the month (a monthly schedule)", 'len(cron_fields) == 5 and cron_fields[4] != "*" and cron_fields[2] == "*" and cron_fields[3] == "*"',
                         'len(cron_fields) == 5 and cron_fields[4] != "*"', frozenset({6})),
  a_condition_that_is_always_true("c8_5_check_1_does_not_compare_the_jobs", "a check that accepts a workflow with another set of jobs than the five of the contract", "require(sorted(jobs) == sorted(job.job_id for job in EXPECTED_JOBS),"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_demand_a_timeout", "a check that accepts a job without a timeout, with one above the limit of GitHub, or with a boolean", "require(isinstance(timeout, int) and not isinstance(timeout, bool) and 1 <= timeout <= MAXIMUM_NUMBER_OF_MINUTES_THAT_GITHUB_ALLOWS_A_JOB,"),
  one_defect_in_the_gate("c8_5_check_1_takes_a_boolean_for_a_timeout", "a check of the timeout that takes `true` for a number of minutes", "isinstance(timeout, int) and not isinstance(timeout, bool) and 1 <=", "isinstance(timeout, int) and 1 <=", frozenset({6})),
  one_defect_in_the_gate("c8_5_check_1_does_not_look_at_the_upper_limit_of_a_timeout", "a check of the timeout that accepts more minutes than GitHub allows", "1 <= timeout <= MAXIMUM_NUMBER_OF_MINUTES_THAT_GITHUB_ALLOWS_A_JOB,", "1 <= timeout,", frozenset({6})),
  a_condition_that_is_always_true("c8_5_check_1_accepts_a_runner_that_is_not_ubuntu", "a check that accepts a runner of another system", 'require(str(job.get("runs-on", "")).startswith("ubuntu-"),'),
  a_condition_that_is_always_true("c8_5_check_1_accepts_a_runner_that_is_not_an_exact_image", "a check that accepts `ubuntu-latest`", r'require(re.fullmatch(r"ubuntu-\d\d\.\d\d", str(job.get("runs-on"))) is not None,'),
  a_condition_that_is_always_true("c8_5_check_1_does_not_compare_the_node_versions", "a check that accepts a matrix with other Node versions than the contract asks for", "require(node_versions == tuple(sorted(expected.node_versions_in_the_matrix)),"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_demand_that_the_matrix_does_not_fail_fast", "a check that accepts a matrix that stops at the first failure", 'require(job["strategy"].get("fail-fast") is False,'),
  a_condition_that_is_always_true("c8_5_check_1_accepts_python_in_the_node_alone_job", "a check that accepts a Node-alone job that sets up Python", "require(python_versions is None,"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_compare_the_python_versions", "a check that accepts a job that sets up other Python versions than the contract asks for", "require(python_versions == tuple(sorted(expected.python_versions_set_up)),"),
  a_condition_that_is_always_true("c8_5_check_1_does_not_demand_the_make_targets_of_a_job", "a check that accepts a job that does not run the make targets that its name promises", r'require(any(re.match(rf"^make(?:\s+\S+=(?:\"[^\"]*\"|\S+))*\s+{re.escape(target)}$", line) for line in run_lines),'),
  a_condition_that_is_always_true("c8_5_check_1_does_not_demand_the_vector_runner", "a check that accepts a Node-alone job that does not run the vector runner", 'require(any(line.startswith("node tools/run_test_vectors_with_the_javascript_library.mjs ") for line in run_lines),'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 2: every command is real
  a_condition_that_is_always_true("c8_5_check_2_accepts_any_program", "a check that accepts a program that is not one of make, node, npm and python", "require(program in PROGRAMS_THAT_A_RUN_LINE_MAY_START_WITH,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_chained_commands", "a check that accepts a run line that chains, pipes or redirects", r'require(re.search(r"[;&|<>`]|\$\(", line) is None,'),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_word_that_reaches_the_network", "a check that accepts a run line with a word that reaches the network or writes back", "require(forbidden not in line,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_variable_that_the_makefile_does_not_read", "a check that accepts a variable that the Makefile does not read", "require(variable_name in variables,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_make_line_without_a_target", "a check that accepts a make line that names no target", "require(named_targets,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_target_that_the_makefile_does_not_have", "a check that accepts a make target that the Makefile does not have", "require(target in targets,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_an_npm_command_that_is_not_ci_or_run", "a check that accepts `npm install`, `npm publish` and the like", 'require(arguments[:1] == ["ci"] or arguments[:1] == ["run"],'),
  a_condition_that_is_always_true("c8_5_check_2_accepts_npm_ci_with_install_scripts", "a check that accepts `npm ci` that may run the install scripts of the packages", 'require("--ignore-scripts" in arguments,'),
  a_condition_that_is_always_true("c8_5_check_2_accepts_an_npm_script_that_does_not_exist", "a check that accepts an npm script that package.json does not have", 'require(len(arguments) >= 2 and arguments[1] in view.package_json.get("scripts", {}),'),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_line_without_a_program_file", "a check that accepts a node or python line that names no program file", "require(scripts,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_program_that_does_not_exist", "a check that accepts a program file that is not in the repository", "require(script_path in view.existing_paths,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_pattern_that_matches_nothing", "a check that accepts a vector pattern that matches no file", "require(matched,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_pattern_that_matches_a_file_that_is_not_a_vector", "a check that accepts a vector pattern that also matches the snapshots of the draft", "require(not not_vector_files,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_pattern_that_misses_a_vector_file", "a check that accepts a vector pattern that misses a vector file", "require(not missed,"),
  a_condition_that_is_always_true("c8_5_check_2_accepts_a_file_that_does_not_exist", "a check that accepts a file argument that is not in the repository", "require(argument in view.existing_paths,"),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 3: the actions
  a_condition_that_is_always_true("c8_5_check_3_accepts_an_action_that_is_not_owner_name_at_a_commit", "a check that accepts an action that is not pinned to a full commit, or a local or Docker action", "require(match is not None,"),
  a_condition_that_is_always_true("c8_5_check_3_accepts_an_action_of_another_owner", "a check that accepts an action of another owner than GitHub", "require(match.group(1) == OWNER_OF_THE_ONLY_ACTIONS_THAT_MAY_BE_USED,"),
  a_condition_that_is_always_true("c8_5_check_3_accepts_an_action_without_its_release_tag", "a check that accepts an action without its release tag in the comment", "require(tag_match is not None,"),
  a_condition_that_is_always_true("c8_5_check_3_accepts_a_checkout_that_keeps_the_token", "a check that accepts a checkout that leaves the token in the repository", 'require(isinstance(step.get("with"), dict) and step["with"].get("persist-credentials") is False,'),
  a_condition_that_is_always_true("c8_5_check_3_accepts_a_secret_or_a_token_in_the_text", "a check that accepts a workflow that mentions a secret or a token", "require(forbidden.lower() not in view.workflow_text.lower(),"),
  a_condition_that_is_always_true("c8_5_check_3_accepts_a_variable_that_looks_like_a_credential", "a check that accepts a step that sets an environment variable that looks like a credential", r'require(not any(re.search(r"(?i)token|secret|password|key", str(name)) for name in environment),'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 4: the permissions
  a_condition_that_is_always_true("c8_5_check_4_accepts_wider_permissions_at_the_top", "a check that accepts a workflow whose permissions are wider than contents: read", 'require(document.get("permissions") == {"contents": "read"},'),
  a_condition_that_is_always_true("c8_5_check_4_accepts_wider_permissions_in_a_job", "a check that accepts a job that widens the permissions", 'require(job["permissions"] == {"contents": "read"},'),
  one_defect_in_the_gate("c8_5_check_4_does_not_look_for_the_trigger_workflow_run", "a check that no longer refuses the trigger workflow_run", 'for trigger in ("pull_request_target", "workflow_run", "repository_dispatch"):', 'for trigger in ("pull_request_target", "repository_dispatch"):', frozenset({6})),
  one_defect_in_the_gate("c8_5_check_4_does_not_look_for_the_trigger_repository_dispatch", "a check that no longer refuses the trigger repository_dispatch", 'for trigger in ("pull_request_target", "workflow_run", "repository_dispatch"):', 'for trigger in ("pull_request_target", "workflow_run"):', frozenset({6})),
  one_defect_in_the_gate("c8_5_check_4_does_not_look_for_the_trigger_pull_request_target", "a check that no longer refuses the trigger pull_request_target", 'for trigger in ("pull_request_target", "workflow_run", "repository_dispatch"):', 'for trigger in ("workflow_run", "repository_dispatch"):', frozenset({6})),
  a_condition_that_is_always_true("c8_5_check_4_accepts_a_mention_of_id_token", "a check that accepts a workflow that mentions an identity token", 'require("id-token" not in view.workflow_text,'),
  # ------------------------------------------------------------------------------------------------------------------------------------------------ check 5: the badge
  a_condition_that_is_always_true("c8_5_check_5_accepts_a_second_workflow_file", "a check that accepts a second workflow file next to the one that the badge names", "require(view.workflow_file_names == (NAME_OF_THE_WORKFLOW_FILE,),"),
  a_condition_that_is_always_true("c8_5_check_5_accepts_a_readme_without_the_badge", "a check that accepts a README without the badge of the workflow, or with a badge that links to another page", "require(badge_match is not None,"),
]
