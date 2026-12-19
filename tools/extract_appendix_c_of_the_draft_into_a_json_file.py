"""Writes the frozen snapshot of Appendix C (the application directory) of the draft into vectors/draft_appendix_c_application_directory_snapshot.json (a snapshot of the draft, kept beside the other
draft snapshots of vectors/; it is not a specification file, so it is not in spec/, where gate C1.1 requires every file to carry a specification_version).

The README of the repository OPENS with that directory (contract row RC-27: "each row links to the directory of the recipes it names"). The rows must be the draft's rows, in
the draft's order, with the draft's names and recipes, so this tool reads them FROM THE DRAFT'S XML and nothing here is typed by hand. The snapshot names the SHA-256 of the XML it was
taken from; gate C8.2 compares the README with the snapshot, and, when the draft is beside the repository (the working tree has it, the release copy does not), compares the snapshot
with the draft's XML again.

What it reads: the section with the anchor `app-directory`, its table, every row of the body. A row has three cells: (1) an <artset> whose first <artwork> is the icon (its `alt` text) and whose
second <artwork> is the row number in plain text; (2) the application: `<strong>Name</strong> (terms to search for)`, then after a <br/> the everyday question, then after another <br/>
`<em>Can stay private:</em> ...`; (3) the recipes: the text before the first <br/> (for example "R8, R9 (with feedback from authorized parties)") and after the next <br/> `<em>See also:</em>
Name, Name`. A cross reference inside a cell (<xref target="app-index"/>) is written into the text as `[xref:app-index]` so that nothing is lost or guessed. A row that does not have this
shape makes the tool stop with a message that names the row: it never guesses.

Usage:
  python tools/extract_appendix_c_of_the_draft_into_a_json_file.py [--draft-xml PATH] [--output PATH]     writes the snapshot
  python tools/extract_appendix_c_of_the_draft_into_a_json_file.py [--draft-xml PATH] [--output PATH] --check   exit status 0 only when the file at --output equals a fresh extraction
Exit status: 0 success; 1 (with --check) the snapshot differs from the draft; 2 configuration error or a table that is not in the expected shape.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DRAFT_XML_PATH = PROJECT_ROOT.parent / "draft-drake-agent-identity-privacy-00.xml"
DEFAULT_SNAPSHOT_PATH = PROJECT_ROOT / "vectors" / "draft_appendix_c_application_directory_snapshot.json"
SNAPSHOT_FORMAT_NAME = "airs-zkpr-appendix-c-application-directory-snapshot-v1"
ANCHOR_OF_THE_SECTION_THAT_HOLDS_THE_DIRECTORY = "app-directory"
NUMBER_OF_ROWS_THAT_THE_DRAFT_STATES = 31
LABEL_OF_THE_PRIVATE_PART = "Can stay private:"
LABEL_OF_THE_RELATED_ROWS = "See also:"
RECIPE_NUMBER_PATTERN = re.compile(r"\bR([0-9]{1,2})\b")


class AppendixCNotInTheExpectedShape(Exception):
  """The XML does not have the shape that this tool reads; the message names the row and what was expected."""


def flatten_the_text_of_an_element_with_cross_references_written_out(element: ElementTree.Element) -> str:
  """All the text of an element, in document order, with each <xref target="x"/> written as [xref:x] (whitespace is collapsed by the caller)."""
  pieces: List[str] = []

  def walk(node: ElementTree.Element) -> None:
    if node.tag == "xref":
      pieces.append("[xref:" + str(node.get("target")) + "]")
    elif node.tag == "br":
      pieces.append("\n")
    else:
      pieces.append(node.text or "")
      for child in node:
        walk(child)
        pieces.append(child.tail or "")

  pieces.append(element.text or "")
  for child in element:
    walk(child)
    pieces.append(child.tail or "")
  return "".join(pieces)


def split_a_cell_at_its_line_breaks_into_collapsed_text_segments(cell: ElementTree.Element) -> List[str]:
  flattened = flatten_the_text_of_an_element_with_cross_references_written_out(cell)
  return [" ".join(segment.split()) for segment in flattened.split("\n")]


def read_one_row_of_the_directory(row_element: ElementTree.Element, position_in_the_table: int) -> Dict[str, Any]:
  description_of_the_position = "row at position " + str(position_in_the_table)
  cells = row_element.findall("td")
  if len(cells) != 3:
    raise AppendixCNotInTheExpectedShape(description_of_the_position + ": expected 3 cells, found " + str(len(cells)))
  artset = cells[0].find("artset")
  artworks = [] if artset is None else artset.findall("artwork")
  if len(artworks) != 2:
    raise AppendixCNotInTheExpectedShape(description_of_the_position + ": the first cell must hold an <artset> with two <artwork> elements (the icon and its number)")
  row_number_text = "".join(artworks[1].itertext()).strip()
  if not row_number_text.isdigit():
    raise AppendixCNotInTheExpectedShape(description_of_the_position + ": the plain-text number of the icon is not a whole number: " + repr(row_number_text))
  row_number = int(row_number_text)
  if row_number != position_in_the_table:
    raise AppendixCNotInTheExpectedShape(description_of_the_position + ": the icon number is " + str(row_number) + " (rows must be numbered 1, 2, 3 ... in order)")
  icon_alt_text = artworks[0].get("alt") or ""
  strong_element = cells[1].find("strong")
  if strong_element is None or not (strong_element.text or "").strip():
    raise AppendixCNotInTheExpectedShape(description_of_the_position + ": the application cell has no <strong>name</strong>")
  application_name = " ".join((strong_element.text or "").split())
  application_segments = split_a_cell_at_its_line_breaks_into_collapsed_text_segments(cells[1])
  if len(application_segments) != 3:
    raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the application cell must have three lines (name and terms, question, what can stay private); found " + str(len(application_segments)))
  first_line = application_segments[0]
  if not first_line.startswith(application_name):
    raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the first line does not begin with the name")
  remainder_of_the_first_line = first_line[len(application_name):].strip()
  if not (remainder_of_the_first_line.startswith("(") and remainder_of_the_first_line.endswith(")")):
    raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the terms to search for must be in one pair of round brackets after the name")
  terms_to_search_for = remainder_of_the_first_line[1:-1].strip()
  private_line = application_segments[2]
  if not private_line.startswith(LABEL_OF_THE_PRIVATE_PART):
    raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the third line must begin with " + repr(LABEL_OF_THE_PRIVATE_PART))
  what_can_stay_private = private_line[len(LABEL_OF_THE_PRIVATE_PART):].strip()
  recipe_segments = split_a_cell_at_its_line_breaks_into_collapsed_text_segments(cells[2])
  if len(recipe_segments) not in (1, 2):
    raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the recipes cell must have one or two lines; found " + str(len(recipe_segments)))
  recipes_text = recipe_segments[0]
  names_of_the_related_rows: List[str] = []
  if len(recipe_segments) == 2:
    if not recipe_segments[1].startswith(LABEL_OF_THE_RELATED_ROWS):
      raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the second line of the recipes cell must begin with " + repr(LABEL_OF_THE_RELATED_ROWS))
    names_of_the_related_rows = [name.strip() for name in recipe_segments[1][len(LABEL_OF_THE_RELATED_ROWS):].split(",") if name.strip()]
  recipe_numbers_in_the_order_they_are_named: List[int] = []
  for match in RECIPE_NUMBER_PATTERN.finditer(recipes_text):
    recipe_number = int(match.group(1))
    if not 1 <= recipe_number <= 15:
      raise AppendixCNotInTheExpectedShape(description_of_the_position + " (" + application_name + "): the recipes cell names R" + str(recipe_number) + ", which is not one of R1 to R15")
    if recipe_number not in recipe_numbers_in_the_order_they_are_named:
      recipe_numbers_in_the_order_they_are_named.append(recipe_number)
  return {
    "row_number": row_number,
    "icon_alt_text": icon_alt_text,
    "application_name": application_name,
    "terms_to_search_for": terms_to_search_for,
    "everyday_question": application_segments[1],
    "what_can_stay_private": what_can_stay_private,
    "recipes_text_as_written": recipes_text,
    "recipe_numbers_in_the_order_they_are_named": recipe_numbers_in_the_order_they_are_named,
    "names_of_the_related_rows": names_of_the_related_rows,
  }


def make_the_snapshot_document_from_the_draft_xml_octets(draft_xml_octets: bytes, draft_file_name: str) -> Dict[str, Any]:
  try:
    root_element = ElementTree.fromstring(draft_xml_octets)
  except ElementTree.ParseError as problem:
    raise AppendixCNotInTheExpectedShape("the draft is not well-formed XML: " + str(problem)) from None
  sections_with_the_anchor = [section for section in root_element.iter("section") if section.get("anchor") == ANCHOR_OF_THE_SECTION_THAT_HOLDS_THE_DIRECTORY]
  if len(sections_with_the_anchor) != 1:
    raise AppendixCNotInTheExpectedShape("expected exactly one <section anchor=\"" + ANCHOR_OF_THE_SECTION_THAT_HOLDS_THE_DIRECTORY + "\">, found " + str(len(sections_with_the_anchor)))
  section_name_element = sections_with_the_anchor[0].find("name")
  tables = sections_with_the_anchor[0].findall("table")
  if len(tables) != 1 or tables[0].find("tbody") is None:
    raise AppendixCNotInTheExpectedShape("the directory section must hold exactly one table with a <tbody>")
  row_elements = tables[0].find("tbody").findall("tr")
  rows = [read_one_row_of_the_directory(row_element, position) for position, row_element in enumerate(row_elements, start=1)]
  if len(rows) != NUMBER_OF_ROWS_THAT_THE_DRAFT_STATES:
    raise AppendixCNotInTheExpectedShape("the draft states " + str(NUMBER_OF_ROWS_THAT_THE_DRAFT_STATES) + " rows; found " + str(len(rows)))
  names = [row["application_name"] for row in rows]
  if len(set(names)) != len(names):
    raise AppendixCNotInTheExpectedShape("an application name occurs twice")
  for row in rows:
    for related_name in row["names_of_the_related_rows"]:
      if related_name not in names:
        raise AppendixCNotInTheExpectedShape("row " + str(row["row_number"]) + " (" + row["application_name"] + ") names the related row " + repr(related_name) + ", which is not a row of the table")
  return {
    "snapshot_format": SNAPSHOT_FORMAT_NAME,
    "what_this_file_is": "A frozen copy of Appendix C (the application directory) of the draft, written by tools/extract_appendix_c_of_the_draft_into_a_json_file.py from the draft's XML. "
                         "The README of the repository opens with this directory; gate C8.2 compares the two. Do not edit it by hand: change the draft and run the tool.",
    "draft_file_name": draft_file_name,
    "draft_xml_sha256": hashlib.sha256(draft_xml_octets).hexdigest(),
    "section_anchor": ANCHOR_OF_THE_SECTION_THAT_HOLDS_THE_DIRECTORY,
    "section_name": " ".join("".join(section_name_element.itertext()).split()) if section_name_element is not None else "",
    "number_of_rows": len(rows),
    "rows": rows,
  }


def render_the_snapshot_as_json_text(snapshot_document: Dict[str, Any]) -> str:
  return json.dumps(snapshot_document, indent=1, ensure_ascii=True, sort_keys=True) + "\n"


def main(arguments: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description="Write (or with --check, verify) the snapshot of Appendix C of the draft.")
  parser.add_argument("--draft-xml", type=Path, default=DEFAULT_DRAFT_XML_PATH)
  parser.add_argument("--output", type=Path, default=DEFAULT_SNAPSHOT_PATH)
  parser.add_argument("--check", action="store_true", help="write nothing: exit status 0 only when the file at --output equals a fresh extraction")
  parsed = parser.parse_args(arguments)
  if not parsed.draft_xml.is_file():
    print("CONFIGURATION ERROR: the draft's XML is not at " + str(parsed.draft_xml) + " (use --draft-xml)", file=sys.stderr)
    return 2
  try:
    snapshot_document = make_the_snapshot_document_from_the_draft_xml_octets(parsed.draft_xml.read_bytes(), parsed.draft_xml.name)
  except AppendixCNotInTheExpectedShape as problem:
    print("APPENDIX C IS NOT IN THE EXPECTED SHAPE: " + str(problem), file=sys.stderr)
    return 2
  fresh_text = render_the_snapshot_as_json_text(snapshot_document)
  if parsed.check:
    if not parsed.output.is_file():
      print("CHECK FAILED: there is no snapshot at " + str(parsed.output), file=sys.stderr)
      return 1
    if parsed.output.read_text(encoding="utf-8") != fresh_text:
      print("CHECK FAILED: the snapshot at " + str(parsed.output) + " differs from a fresh extraction of " + str(parsed.draft_xml), file=sys.stderr)
      return 1
    print("CHECK PASSED: the snapshot equals a fresh extraction (" + str(snapshot_document["number_of_rows"]) + " rows, draft SHA-256 " + snapshot_document["draft_xml_sha256"] + ")")
    return 0
  parsed.output.write_text(fresh_text, encoding="utf-8")
  print("WROTE " + str(parsed.output) + ": " + str(snapshot_document["number_of_rows"]) + " rows from " + parsed.draft_xml.name + " (SHA-256 " + snapshot_document["draft_xml_sha256"] + ")")
  return 0


if __name__ == "__main__":
  sys.exit(main())
