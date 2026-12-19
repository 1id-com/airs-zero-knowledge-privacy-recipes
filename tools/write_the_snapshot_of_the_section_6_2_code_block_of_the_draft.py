"""Writes the frozen copy of the code block of Section 6.2 of the draft into vectors/draft_section_6_2_code_block_snapshot.json.

Gate C2.4 executes that block UNCHANGED against the real library (contract row RC-07: "the code block of Section 6.2 of the draft runs against the library"). In the working tree the draft's
XML is beside the repository and the gate reads the block from it; in a checkout of the release it is not, so the gate reads this copy instead. Nothing here is typed by hand: the block
is read FROM THE DRAFT'S XML, and the file names the SHA-256 of the XML it was taken from. When the draft is beside the repository, gate C2.4 requires the block of the XML to equal this
copy, so a copy that has fallen behind the draft is a failure of the gate (the fix is to run this tool), never a block that silently tests an older text.

What it reads: the <sourcecode type="javascript"><![CDATA[ ... ]]></sourcecode> blocks of the draft; exactly one of them calls verify_scoped_nickname_presentation( and that one is the block.
No other number of such blocks is accepted: the tool stops with a message instead of choosing.

Usage:
  python tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py [--draft-xml PATH] [--output PATH]          writes the snapshot
  python tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py [--draft-xml PATH] [--output PATH] --check  exit status 0 only when the file at --output equals a fresh extraction
Exit status: 0 success; 1 (with --check) the snapshot differs from the draft or is missing; 2 configuration error or a draft with no such block or with several.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DRAFT_XML_PATH = PROJECT_ROOT.parent / "draft-drake-agent-identity-privacy-00.xml"
DEFAULT_SNAPSHOT_PATH = PROJECT_ROOT / "vectors" / "draft_section_6_2_code_block_snapshot.json"
SNAPSHOT_FORMAT_NAME = "airs-zkpr-draft-section-6-2-code-block-snapshot-v1"
TEXT_THAT_MARKS_THE_BLOCK_AS_THE_ONE_OF_SECTION_6_2 = "verify_scoped_nickname_presentation("
JAVASCRIPT_CODE_BLOCK_PATTERN = re.compile(r'<sourcecode type="javascript">\s*<!\[CDATA\[(.*?)\]\]></sourcecode>', flags=re.S)


class TheDraftDoesNotHaveExactlyOneSection62Block(Exception):
  """The draft's XML has no block, or more than one, that calls verify_scoped_nickname_presentation(."""


def make_the_snapshot_document_from_the_draft_xml_octets(draft_xml_octets: bytes, draft_file_name: str) -> Dict[str, Any]:
  draft_xml_text = draft_xml_octets.decode("utf-8")
  all_javascript_blocks: List[str] = JAVASCRIPT_CODE_BLOCK_PATTERN.findall(draft_xml_text)
  blocks_of_section_6_2 = [block for block in all_javascript_blocks if TEXT_THAT_MARKS_THE_BLOCK_AS_THE_ONE_OF_SECTION_6_2 in block]
  if len(blocks_of_section_6_2) != 1:
    raise TheDraftDoesNotHaveExactlyOneSection62Block(
      "expected exactly one JavaScript code block that calls " + TEXT_THAT_MARKS_THE_BLOCK_AS_THE_ONE_OF_SECTION_6_2 + " found " + str(len(blocks_of_section_6_2))
      + " (of " + str(len(all_javascript_blocks)) + " JavaScript blocks)")
  code_block_text = blocks_of_section_6_2[0].strip("\n")
  return {
    "snapshot_format": SNAPSHOT_FORMAT_NAME,
    "what_this_file_is": "A frozen copy of the code block of Section 6.2 of the draft, written by tools/write_the_snapshot_of_the_section_6_2_code_block_of_the_draft.py from the draft's XML. "
                         "Gate C2.4 executes the block unchanged against the library; it reads this copy when the draft's XML is not beside the repository, and compares it with the XML when it is. "
                         "Do not edit it by hand: change the draft and run the tool.",
    "draft_file_name": draft_file_name,
    "draft_xml_sha256": hashlib.sha256(draft_xml_octets).hexdigest(),
    "code_block_sha256": hashlib.sha256(code_block_text.encode("utf-8")).hexdigest(),
    "code_block_text": code_block_text,
  }


def render_the_snapshot_as_json_text(snapshot_document: Dict[str, Any]) -> str:
  return json.dumps(snapshot_document, indent=1, ensure_ascii=True, sort_keys=True) + "\n"


def main(arguments: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description="Write (or with --check, verify) the snapshot of the code block of Section 6.2 of the draft.")
  parser.add_argument("--draft-xml", type=Path, default=DEFAULT_DRAFT_XML_PATH)
  parser.add_argument("--output", type=Path, default=DEFAULT_SNAPSHOT_PATH)
  parser.add_argument("--check", action="store_true", help="write nothing: exit status 0 only when the file at --output equals a fresh extraction")
  parsed = parser.parse_args(arguments)
  if not parsed.draft_xml.is_file():
    print("CONFIGURATION ERROR: the draft's XML is not at " + str(parsed.draft_xml) + " (use --draft-xml)", file=sys.stderr)
    return 2
  try:
    snapshot_document = make_the_snapshot_document_from_the_draft_xml_octets(parsed.draft_xml.read_bytes(), parsed.draft_xml.name)
  except TheDraftDoesNotHaveExactlyOneSection62Block as problem:
    print("THE DRAFT HAS NO UNIQUE BLOCK OF SECTION 6.2: " + str(problem), file=sys.stderr)
    return 2
  fresh_text = render_the_snapshot_as_json_text(snapshot_document)
  if parsed.check:
    if not parsed.output.is_file():
      print("CHECK FAILED: there is no snapshot at " + str(parsed.output), file=sys.stderr)
      return 1
    if parsed.output.read_text(encoding="utf-8") != fresh_text:
      print("CHECK FAILED: the snapshot at " + str(parsed.output) + " differs from a fresh extraction of " + str(parsed.draft_xml), file=sys.stderr)
      return 1
    print("CHECK PASSED: the snapshot equals a fresh extraction (draft SHA-256 " + snapshot_document["draft_xml_sha256"] + ")")
    return 0
  parsed.output.write_text(fresh_text, encoding="utf-8")
  print("WROTE " + str(parsed.output) + ": the block of Section 6.2 from " + parsed.draft_xml.name + " (draft SHA-256 " + snapshot_document["draft_xml_sha256"] + ")")
  return 0


if __name__ == "__main__":
  sys.exit(main())
