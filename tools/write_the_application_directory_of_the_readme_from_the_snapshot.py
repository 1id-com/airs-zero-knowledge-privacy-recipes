"""Writes the application directory (Appendix C of the draft) into the master README, between two marker lines, from the snapshot vectors/draft_appendix_c_application_directory_snapshot.json.

Contract row RC-27: the README opens with the application directory of Appendix C and each row links to the directory of the recipes it names. The rows come from the snapshot (which a
maker reads from the draft's XML); each `R<number>` in a row's recipes text becomes a relative link to that recipe's directory under recipes/ (a directory that must exist). Nothing in the
table is typed by hand. Gate C8.2 reads the README back and checks the result WITHOUT using this tool's formatting: it takes the rows apart again and compares them with the snapshot.

The README holds two marker lines (HTML comments, invisible on GitHub):
  <!-- BEGIN application directory (written by tools/write_the_application_directory_of_the_readme_from_the_snapshot.py from Appendix C of the draft; edit the draft, not this table) -->
  <!-- END application directory -->
and everything between them is replaced. The tool refuses (exit 2) when a marker is missing or occurs twice, so it never writes somewhere it was not told to; to take the table over by hand,
delete the two lines and the tool will refuse from then on, while gate C8.2 keeps checking the table.

Usage:
  python tools/write_the_application_directory_of_the_readme_from_the_snapshot.py [--readme PATH] [--snapshot PATH] [--recipes-directory PATH] [--check]
With --check nothing is written: the exit status is 0 only when the README already holds exactly what would be written.
Exit status: 0 success; 1 (--check) the README differs; 2 configuration error (missing file or marker, a recipe without a directory, a snapshot of another format).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_README_PATH = PROJECT_ROOT / "github-README.md"
DEFAULT_SNAPSHOT_PATH = PROJECT_ROOT / "vectors" / "draft_appendix_c_application_directory_snapshot.json"
DEFAULT_RECIPES_DIRECTORY = PROJECT_ROOT / "recipes"
SNAPSHOT_FORMAT_NAME = "airs-zkpr-appendix-c-application-directory-snapshot-v1"
BEGIN_MARKER_LINE = ("<!-- BEGIN application directory (written by tools/write_the_application_directory_of_the_readme_from_the_snapshot.py from Appendix C of the draft; "
                     "edit the draft, not this table) -->")
END_MARKER_LINE = "<!-- END application directory -->"
URL_OF_THE_COMPANION_DRAFT = "https://github.com/1id-com/draft-drake-agent-identity-privacy"
RECIPE_NUMBER_PATTERN = re.compile(r"\bR([0-9]{1,2})\b")
CROSS_REFERENCE_PATTERN = re.compile(r"\[xref:([A-Za-z0-9_.-]+)\]")
# what a cross reference of the draft's table reads as in the README (the draft's own words for the target)
README_TEXT_OF_THE_CROSS_REFERENCES_THAT_THE_TABLE_USES = {
  "app-index": "Appendix D of the [companion draft](" + URL_OF_THE_COMPANION_DRAFT + ")",
}


class ReadmeCannotBeWritten(Exception):
  """A configuration problem: the message says which file, marker or recipe is the cause."""


def find_the_directory_of_each_recipe_number(recipes_directory: Path) -> Dict[int, str]:
  """R<n> -> the name of its directory under recipes/. The Level B directory also begins with r1-, so it is not the directory of R1 (it is not a recipe number of its own)."""
  if not recipes_directory.is_dir():
    raise ReadmeCannotBeWritten("the recipes directory does not exist: " + str(recipes_directory))
  directory_name_by_recipe_number: Dict[int, str] = {}
  for candidate in sorted(recipes_directory.iterdir()):
    match = re.match(r"^r([0-9]{1,2})-(.+)$", candidate.name)
    if not candidate.is_dir() or match is None or candidate.name.startswith("r1-level-b-"):
      continue
    recipe_number = int(match.group(1))
    if recipe_number in directory_name_by_recipe_number:
      raise ReadmeCannotBeWritten("two directories of recipes/ begin with r" + str(recipe_number) + "-: " + directory_name_by_recipe_number[recipe_number] + " and " + candidate.name)
    directory_name_by_recipe_number[recipe_number] = candidate.name
  missing_numbers = [number for number in range(1, 16) if number not in directory_name_by_recipe_number]
  if missing_numbers:
    raise ReadmeCannotBeWritten("recipes/ has no directory for R" + ", R".join(str(number) for number in missing_numbers))
  return directory_name_by_recipe_number


def turn_the_recipes_text_of_a_row_into_markdown_with_links(recipes_text: str, directory_name_by_recipe_number: Dict[int, str], row_description: str) -> str:
  def replace_one_recipe_number_with_its_link(match: "re.Match[str]") -> str:
    recipe_number = int(match.group(1))
    if recipe_number not in directory_name_by_recipe_number:
      raise ReadmeCannotBeWritten(row_description + " names R" + str(recipe_number) + ", which has no directory")
    return "[R" + str(recipe_number) + "](recipes/" + directory_name_by_recipe_number[recipe_number] + "/)"

  def replace_one_cross_reference(match: "re.Match[str]") -> str:
    target = match.group(1)
    if target not in README_TEXT_OF_THE_CROSS_REFERENCES_THAT_THE_TABLE_USES:
      raise ReadmeCannotBeWritten(row_description + " has a cross reference to " + repr(target) + " that this tool does not know how to write")
    return README_TEXT_OF_THE_CROSS_REFERENCES_THAT_THE_TABLE_USES[target]

  # the recipe numbers are linked first, in the text as the draft has it; the cross references are written out second (the words that replace them name no recipe)
  with_recipe_links = RECIPE_NUMBER_PATTERN.sub(replace_one_recipe_number_with_its_link, recipes_text)
  return CROSS_REFERENCE_PATTERN.sub(replace_one_cross_reference, with_recipe_links).replace("|", "\\|")


def render_the_directory_table_as_markdown(snapshot_document: Dict[str, Any], directory_name_by_recipe_number: Dict[int, str]) -> str:
  lines = ["| Application | The question it asks | Recipes to start from |", "|---|---|---|"]
  for row in snapshot_document["rows"]:
    row_description = "row " + str(row["row_number"]) + " (" + row["application_name"] + ")"
    application_cell = "**" + row["application_name"] + "** (" + row["terms_to_search_for"] + ")"
    recipes_cell = turn_the_recipes_text_of_a_row_into_markdown_with_links(row["recipes_text_as_written"], directory_name_by_recipe_number, row_description)
    lines.append("| " + application_cell.replace("|", "\\|") + " | " + row["everyday_question"].replace("|", "\\|") + " | " + recipes_cell + " |")
  return "\n".join(lines)


def replace_the_text_between_the_markers(readme_text: str, new_table_text: str) -> str:
  if readme_text.count(BEGIN_MARKER_LINE) != 1 or readme_text.count(END_MARKER_LINE) != 1:
    raise ReadmeCannotBeWritten("the README must hold the begin marker line exactly once and the end marker line exactly once (see the head of this tool)")
  begin_end = readme_text.index(BEGIN_MARKER_LINE) + len(BEGIN_MARKER_LINE)
  end_start = readme_text.index(END_MARKER_LINE)
  if end_start < begin_end:
    raise ReadmeCannotBeWritten("the end marker line comes before the begin marker line")
  # blank lines on both sides keep every Markdown renderer from reading the table as a continuation of the comment line
  return readme_text[:begin_end] + "\n\n" + new_table_text + "\n\n" + readme_text[end_start:]


def main(arguments: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description="Write the application directory of Appendix C into the README between its marker lines.")
  parser.add_argument("--readme", type=Path, default=DEFAULT_README_PATH)
  parser.add_argument("--snapshot", type=Path, default=DEFAULT_SNAPSHOT_PATH)
  parser.add_argument("--recipes-directory", type=Path, default=DEFAULT_RECIPES_DIRECTORY)
  parser.add_argument("--check", action="store_true", help="write nothing; exit status 0 only when the README already holds exactly this table")
  parsed = parser.parse_args(arguments)
  try:
    if not parsed.snapshot.is_file() or not parsed.readme.is_file():
      raise ReadmeCannotBeWritten("a file is missing: " + str(parsed.snapshot if not parsed.snapshot.is_file() else parsed.readme))
    snapshot_document = json.loads(parsed.snapshot.read_text(encoding="utf-8"))
    if snapshot_document.get("snapshot_format") != SNAPSHOT_FORMAT_NAME:
      raise ReadmeCannotBeWritten("the snapshot is not of the format " + SNAPSHOT_FORMAT_NAME)
    directory_name_by_recipe_number = find_the_directory_of_each_recipe_number(parsed.recipes_directory)
    table_text = render_the_directory_table_as_markdown(snapshot_document, directory_name_by_recipe_number)
    old_readme_text = parsed.readme.read_text(encoding="utf-8")
    new_readme_text = replace_the_text_between_the_markers(old_readme_text, table_text)
  except ReadmeCannotBeWritten as problem:
    print("CANNOT WRITE THE DIRECTORY: " + str(problem), file=sys.stderr)
    return 2
  if parsed.check:
    if new_readme_text != old_readme_text:
      print("CHECK FAILED: the README does not hold the table that the snapshot gives (run this tool without --check)", file=sys.stderr)
      return 1
    print("CHECK PASSED: the README holds exactly the table of the snapshot (" + str(len(snapshot_document["rows"])) + " rows)")
    return 0
  if new_readme_text == old_readme_text:
    print("UNCHANGED: " + str(parsed.readme) + " already holds the table (" + str(len(snapshot_document["rows"])) + " rows)")
    return 0
  parsed.readme.write_text(new_readme_text, encoding="utf-8")
  print("WROTE the table of " + str(len(snapshot_document["rows"])) + " rows into " + str(parsed.readme))
  return 0


if __name__ == "__main__":
  sys.exit(main())
