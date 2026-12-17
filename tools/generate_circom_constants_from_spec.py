"""Generates circuits/generated/airs_spec_constants.circom from the language-neutral files in spec/ (single source of truth).

Run by `make` (and by every gate that compiles circuits); the generated file is never edited by hand.
A gate checks that the committed copy equals a fresh generation (fail-closed).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SPEC_DIRECTORY = PROJECT_ROOT / "spec"
GENERATED_FILE_PATH = PROJECT_ROOT / "circuits" / "generated" / "airs_spec_constants.circom"


def label_text_to_integer(label_text: str) -> int:
  encoded = label_text.encode("ascii")
  if not (1 <= len(encoded) <= 31):
    raise ValueError(f"label text must be 1..31 ASCII octets: {label_text!r}")
  return int.from_bytes(encoded, "big")


def render_generated_circom_source() -> str:
  curve_constants = json.loads((SPEC_DIRECTORY / "bn254_scalar_field_and_baby_jubjub_constants.json").read_text())
  label_specification = json.loads((SPEC_DIRECTORY / "hash_domain_separation_labels.json").read_text())
  subgroup_order = int(curve_constants["baby_jubjub_prime_subgroup_order_l"])
  lines = [
    "pragma circom 2.0.0;",
    "",
    "// GENERATED FILE -- DO NOT EDIT. Produced by tools/generate_circom_constants_from_spec.py from spec/*.json.",
    "",
    "function airs_baby_jubjub_base8_x() { return " + curve_constants["baby_jubjub_base8_generator_of_the_prime_subgroup"][0] + "; }",
    "function airs_baby_jubjub_base8_y() { return " + curve_constants["baby_jubjub_base8_generator_of_the_prime_subgroup"][1] + "; }",
    "function airs_baby_jubjub_prime_subgroup_order_l_minus_one() { return " + str(subgroup_order - 1) + "; }",
  ]
  for label in label_specification["labels"]:
    lines.append(f"function airs_hash_label_{label['name']}() {{ return {label_text_to_integer(label['label_text'])}; }}  // \"{label['label_text']}\"")
  lines.append("")
  return "\n".join(lines)


def main() -> int:
  rendered = render_generated_circom_source()
  GENERATED_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)
  if len(sys.argv) > 1 and sys.argv[1] == "--check":
    if not GENERATED_FILE_PATH.exists() or GENERATED_FILE_PATH.read_text() != rendered:
      print(f"STALE: {GENERATED_FILE_PATH} differs from what spec/*.json generates")
      return 1
    print(f"up to date: {GENERATED_FILE_PATH}")
    return 0
  GENERATED_FILE_PATH.write_text(rendered)
  print(f"wrote {GENERATED_FILE_PATH}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
