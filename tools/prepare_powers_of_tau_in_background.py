"""Downloads and prepares (phase 2) the public Perpetual Powers of Tau files for the exponents given on the command line, one after the other.

Usage: .venv312/bin/python tools/prepare_powers_of_tau_in_background.py 15 17 18
Each exponent runs under the guardrails of tools/guarded_long_run.py (wall-clock limit, stall detector, memory cap); results are
printed as one line per exponent. Used to have the big files ready while other work continues.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dev_toolchain as toolchain  # noqa: E402


def main() -> int:
  for exponent_text in sys.argv[1:]:
    exponent = int(exponent_text)
    started = time.monotonic()
    result = toolchain.ensure_prepared_public_powers_of_tau(exponent)
    print(f"READY exponent={exponent} seconds={time.monotonic() - started:.0f} prepared_sha256={result['prepared_sha256']}", flush=True)
  print("ALL REQUESTED POWERS OF TAU PREPARED", flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
