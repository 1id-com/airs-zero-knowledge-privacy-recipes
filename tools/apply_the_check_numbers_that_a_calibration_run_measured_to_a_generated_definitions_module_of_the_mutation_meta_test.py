#!/usr/bin/env python3
"""Copy the check numbers that calibration runs MEASURED into a GENERATED definitions module of the mutation meta-test (it was a scratch tool of 2026-12-17 and became a real tool because the generator
and the two generated modules name it as the way their check numbers were written).

The generated modules were written with check 1 as the expected check of every mutant. A calibration run prints, for each mutant that the gate caught in another check,
`name: CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK (k; expected [1])`. This script reads those lines and rewrites the last argument of the matching `plant(...)` call from the old
number to k. It refuses to change a call whose current number differs from the `expected [..]` that the run printed (the module changed after the run started).
It lists every mutant that SURVIVED or was NOT_CLEAN, because those are for a person to triage (equivalent mutant: document and remove; hole of the gate: add a row).

Usage: apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py DEFINITIONS_MODULE OUTPUT_FILE [OUTPUT_FILE ...] [--dry-run]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

LINE_OF_ONE_VERDICT = re.compile(r"^  (\S+): (CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK|CAUGHT|SURVIVED|NOT_CLEAN)(.*)$")
THE_MEASURED_AND_THE_EXPECTED_CHECK = re.compile(r"\((\d+); expected \[(\d+)\]\)")
LINE_THAT_STARTS_ONE_PLANT_CALL = re.compile(r"^  plant\('([^']+)'")
LAST_ARGUMENT_OF_A_PLANT_CALL_AT_THE_END_OF_ITS_LAST_LINE = re.compile(r", (\d+)\),\n$")


def read_the_verdicts_of_the_output_files(output_file_paths):
  verdicts = {}
  for output_file_path in output_file_paths:
    for line in Path(output_file_path).read_text().splitlines():
      match = LINE_OF_ONE_VERDICT.match(line)
      if match is None:
        continue
      name, kind, rest = match.groups()
      if kind == "CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK":
        numbers = THE_MEASURED_AND_THE_EXPECTED_CHECK.search(rest)
        verdicts[name] = ("measured", int(numbers.group(1)), int(numbers.group(2)))
      elif kind == "CAUGHT":
        verdicts[name] = ("caught_as_expected", None, None)
      else:
        verdicts[name] = (kind.lower(), None, None)
  return verdicts


def main(argument_list):
  dry_run = "--dry-run" in argument_list
  positional = [argument for argument in argument_list[1:] if argument != "--dry-run"]
  definitions_path = Path(positional[0])
  verdicts = read_the_verdicts_of_the_output_files(positional[1:])
  lines = definitions_path.read_text().splitlines(keepends=True)
  names_in_the_module = set()
  number_of_numbers_rewritten = 0
  refused_rewrites = []
  for index, line in enumerate(lines):
    start = LINE_THAT_STARTS_ONE_PLANT_CALL.match(line)
    if start is None:
      continue
    name = start.group(1)
    names_in_the_module.add(name)
    verdict = verdicts.get(name)
    if verdict is None or verdict[0] != "measured":
      continue
    _, measured_check, expected_check_the_run_printed = verdict
    last_line_of_the_call = lines[index + 1]
    last_argument = LAST_ARGUMENT_OF_A_PLANT_CALL_AT_THE_END_OF_ITS_LAST_LINE.search(last_line_of_the_call)
    if last_argument is None:
      refused_rewrites.append((name, "the call does not end with a single number on its second line"))
      continue
    if int(last_argument.group(1)) != expected_check_the_run_printed:
      refused_rewrites.append((name, f"the module has {last_argument.group(1)} but the run expected {expected_check_the_run_printed}"))
      continue
    lines[index + 1] = LAST_ARGUMENT_OF_A_PLANT_CALL_AT_THE_END_OF_ITS_LAST_LINE.sub(f", {measured_check}),\n", last_line_of_the_call)
    number_of_numbers_rewritten += 1
  if not dry_run:
    definitions_path.write_text("".join(lines))
  verdicts_of_names_in_the_module = {name: verdicts[name] for name in names_in_the_module if name in verdicts}
  not_seen = sorted(names_in_the_module - set(verdicts))
  survivors = sorted(name for name, verdict in verdicts_of_names_in_the_module.items() if verdict[0] == "survived")
  not_clean = sorted(name for name, verdict in verdicts_of_names_in_the_module.items() if verdict[0] == "not_clean")
  print(f"{definitions_path.name}: {len(names_in_the_module)} mutants in the module; {len(verdicts_of_names_in_the_module)} with a verdict in the outputs; "
        f"{number_of_numbers_rewritten} check numbers {'would be ' if dry_run else ''}rewritten; {len(survivors)} survivors; {len(not_clean)} not clean; {len(not_seen)} without a verdict")
  for name, reason in refused_rewrites:
    print(f"  REFUSED TO REWRITE {name}: {reason}")
  for name in survivors:
    print(f"  SURVIVOR {name}")
  for name in not_clean:
    print(f"  NOT_CLEAN {name}")
  return 0


if __name__ == "__main__":
  sys.exit(main(sys.argv))
