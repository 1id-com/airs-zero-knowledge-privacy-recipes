"""Rewrites parameters/<set>/PROVENANCE.md from the installed parameter_files_record.json (and the receipt of the powers of tau chain verification that gate C2.10 keeps).

It does NOT rebuild any key: the proving key, the verification key, the witness calculator and the record are not touched, so the hashes in the record stay valid. Use it when only the
words of the page changed (tools/build_circuit_parameters.py render_provenance_text) or when the receipt became available after the keys were made.

Usage: .venv312/bin/python tools/regenerate_provenance_pages.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import build_circuit_parameters  # noqa: E402


def main() -> int:
  directories = sorted(path for path in build_circuit_parameters.PARAMETERS_ROOT_DIRECTORY.iterdir() if path.is_dir())
  if not directories:
    print("NO parameter directories found")
    return 2
  for directory in directories:
    record = json.loads((directory / "parameter_files_record.json").read_text())
    page_path = directory / "PROVENANCE.md"
    new_text = build_circuit_parameters.render_provenance_text(record)
    old_text = page_path.read_text() if page_path.is_file() else ""
    if new_text == old_text:
      print(f"UNCHANGED {page_path.relative_to(PROJECT_ROOT)}")
      continue
    page_path.write_text(new_text)
    print(f"REWRITTEN {page_path.relative_to(PROJECT_ROOT)} ({len(old_text)} -> {len(new_text)} characters)")
  return 0


if __name__ == "__main__":
  sys.exit(main())
