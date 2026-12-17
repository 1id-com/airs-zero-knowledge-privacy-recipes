"""Phase 1 gate C1.5 R6 ROTATING TAGS -- tag(t) = first 16 octets of HMAC-SHA-256(tag_key, t as 8 octets big-endian), in both languages (contract RC-15).
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.5): R6 needs no proof. A robot broadcasts tag(t) for the current period t; a holder of the tag key recognises it; anyone else sees a value
that changes every period. The recipe is the HMAC and its encodings, so the gate is about exactness: known answers, boundaries, refusals, the recognition window.

Checks -- GATED vs REPORTED:
  1. HMAC-SHA-256 known answers: GATED -- RFC 4231 test cases 1, 2, 3 and 4 through the library's HMAC primitive in both languages, equal to the published values AND to
     Python's hmac module called here.
  2. tag vectors: GATED -- 5 keys (16, 17, 32, 64 and 100 octets: below, at and above the HMAC block size) x 15 periods (0, 1, 2, 255, 256, 2^16, 2^31, 2^32 - 1, 2^32,
     2^53 - 1, 2^53, 2^53 + 1, 2^63, 2^64 - 2, 2^64 - 1) equal HMAC computed HERE with Python's hmac module, in both languages.
  3. 1000 seeded random tags: GATED -- key length 16..80, any 64-bit period: Python == JavaScript == the value computed here.
  4. refusals: GATED -- periods -1, 2^64, 2^64 + 1, 2^100 and keys of 0, 1 and 15 octets are refused by both; 16 octets is accepted.
  5. recognition: GATED -- an explicit table of 40 cases (the default window of one period either side, narrower and wider windows, clipping at period 0 and at 2^64 - 1
     with NO wrap-around, wrong key, upper-case or short or non-hex or padded text, windows outside 0..16 or not integers) with the expected answer written here, both languages.
  6. 1000 seeded recognitions: GATED -- observed tags from periods within +-3 of the current one, and from other keys: Python == JavaScript == the expectation computed here.
  7. no repeats: GATED -- 20 000 consecutive period tags under one key are pairwise distinct, and two different keys share none of 20 000 tags. REPORTED: the share of 1 bits (about one half).
  8. negative control: GATED -- a tag from the wrong period, a wrong key or a flipped hexadecimal digit is not recognised at the current period, and the comparison reports a flipped verdict.

Artifact: evidence/phase_c1_5_r6_rotating_tags.json
Approximate runtime: 20 s.
"""
import copy
import hashlib
import hmac
import json
import random
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402

RANDOM_SEED = 20261218
MAXIMUM_PERIOD = 2 ** 64 - 1


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def run_both(operations):
  python_outcomes = parity.run_batch_on_the_python_library("rotating_tag_batch", {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("rotating_tag_batch", {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  return python_outcomes, javascript_outcomes


def expected_tag_hex(key, period):
  return hmac.new(key, period.to_bytes(8, "big"), hashlib.sha256).digest()[:16].hex()


def main():
  random_generator = random.Random(RANDOM_SEED)
  check_count = 8
  evidence = {"random_seed": RANDOM_SEED}

  print_check_banner(1, check_count, "HMAC-SHA-256 known answers (RFC 4231 test cases 1-4)")
  rfc_4231 = [
    (bytes([0x0b] * 20), b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (bytes([0xaa] * 20), bytes([0xdd] * 50), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1, 26)), bytes([0xcd] * 50), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")]
  for key, message, published in rfc_4231:
    if hmac.new(key, message, hashlib.sha256).hexdigest() != published:
      raise AssertionError(f"the published RFC 4231 value does not equal Python's hmac for key {key[:4].hex()}...: the constant in this gate is wrong")
  python_outcomes, javascript_outcomes = run_both([{"op": "hmac_sha256", "key_hex": key.hex(), "message_hex": message.hex()} for key, message, _ in rfc_4231])
  for (key, message, published), python_outcome, javascript_outcome in zip(rfc_4231, python_outcomes, javascript_outcomes):
    if not (python_outcome["ok"] and javascript_outcome["ok"] and python_outcome["value"] == published and javascript_outcome["value"] == published):
      raise AssertionError(f"RFC 4231 value {published} not reproduced: python {python_outcome}, javascript {javascript_outcome}")
  print(f"      {len(rfc_4231)} published values reproduced by Python's library module, JavaScript's library module and Python's hmac")
  print("      PASS")

  print_check_banner(2, check_count, "tag vectors at boundary periods and key sizes around the HMAC block size")
  keys = [bytes(range(16)), bytes(range(17)), bytes(range(32)), bytes(range(64)), bytes((7 * position) % 256 for position in range(100))]
  periods = [0, 1, 2, 255, 256, 2 ** 16, 2 ** 31, 2 ** 32 - 1, 2 ** 32, 2 ** 53 - 1, 2 ** 53, 2 ** 53 + 1, 2 ** 63, 2 ** 64 - 2, 2 ** 64 - 1]
  operations = [{"op": "tag", "key_hex": key.hex(), "period": str(period)} for key in keys for period in periods]
  python_outcomes, javascript_outcomes = run_both(operations)
  position = 0
  for key in keys:
    for period in periods:
      expected = expected_tag_hex(key, period)
      for side_name, outcome in (("python", python_outcomes[position]), ("javascript", javascript_outcomes[position])):
        if not outcome["ok"] or outcome["value"] != expected:
          raise AssertionError(f"{side_name}: key of {len(key)} octets, period {period}: got {outcome}, expected {expected}")
      position += 1
  print(f"      {len(operations)} tags equal HMAC computed here, in both languages")
  evidence["boundary_tags"] = len(operations)
  print("      PASS")

  print_check_banner(3, check_count, "1000 seeded random tags")
  random_cases = []
  for _ in range(1000):
    key = bytes(random_generator.getrandbits(8) for _ in range(random_generator.randint(16, 80)))
    random_cases.append((key, random_generator.getrandbits(64)))
  python_outcomes, javascript_outcomes = run_both([{"op": "tag", "key_hex": key.hex(), "period": str(period)} for key, period in random_cases])
  for (key, period), python_outcome, javascript_outcome in zip(random_cases, python_outcomes, javascript_outcomes):
    expected = expected_tag_hex(key, period)
    if python_outcome["value"] != expected or javascript_outcome["value"] != expected:
      raise AssertionError(f"random tag differs from the value computed here: key {key.hex()[:16]}..., period {period}")
  print("      1000 random (key, period) pairs: Python == JavaScript == computed here")
  evidence["random_tags"] = 1000
  print("      PASS")

  print_check_banner(4, check_count, "refusals")
  good_key = bytes(range(16))
  refusal_operations = [{"op": "tag", "key_hex": good_key.hex(), "period": str(value)} for value in (-1, 2 ** 64, 2 ** 64 + 1, 2 ** 100)]
  refusal_operations += [{"op": "tag", "key_hex": bytes(length).hex(), "period": "5"} for length in (0, 1, 15)]
  python_outcomes, javascript_outcomes = run_both(refusal_operations)
  for operation, python_outcome in zip(refusal_operations, python_outcomes):
    if python_outcome["ok"]:
      raise AssertionError(f"must be refused but was accepted by both languages: {operation}")
  accepted_outcomes_python, accepted_outcomes_javascript = run_both([{"op": "tag", "key_hex": bytes(16).hex(), "period": "5"}, {"op": "tag", "key_hex": bytes(1000).hex(), "period": "5"}])
  if not all(outcome["ok"] for outcome in accepted_outcomes_python + accepted_outcomes_javascript):
    raise AssertionError("a 16-octet key (all zero) or a 1000-octet key was refused")
  print(f"      {len(refusal_operations)} invalid periods and keys refused by both; keys of 16 and 1000 octets accepted")
  evidence["refusals"] = len(refusal_operations)
  print("      PASS")

  print_check_banner(5, check_count, "recognition table (explicit expectations)")
  key = bytes(range(16, 48))
  other_key = bytes(range(17, 49))

  def tag_of(period, with_key=key):
    return expected_tag_hex(with_key, period)

  current = 1000
  table = [
    # (description, observed tag text, key, current period, periods_before, periods_after, expected answer: a period number, None for not recognised, or "REFUSED")
    ("current period", tag_of(current), key, current, None, None, current), ("one period before (default window)", tag_of(current - 1), key, current, None, None, current - 1),
    ("one period after (default window)", tag_of(current + 1), key, current, None, None, current + 1), ("two periods before is outside the default window", tag_of(current - 2), key, current, None, None, None),
    ("two periods after is outside the default window", tag_of(current + 2), key, current, None, None, None), ("window 0/0 accepts only the current period", tag_of(current), key, current, 0, 0, current),
    ("window 0/0 refuses the previous period", tag_of(current - 1), key, current, 0, 0, None), ("window 0/0 refuses the next period", tag_of(current + 1), key, current, 0, 0, None),
    ("window 2/0 accepts two before", tag_of(current - 2), key, current, 2, 0, current - 2), ("window 2/0 refuses one after", tag_of(current + 1), key, current, 2, 0, None),
    ("window 0/3 accepts three after", tag_of(current + 3), key, current, 0, 3, current + 3), ("window 16/16 accepts sixteen before", tag_of(current - 16), key, current, 16, 16, current - 16),
    ("window 16/16 accepts sixteen after", tag_of(current + 16), key, current, 16, 16, current + 16), ("window 16/16 refuses seventeen before", tag_of(current - 17), key, current, 16, 16, None),
    ("window before = 17 is refused", tag_of(current), key, current, 17, 1, "REFUSED"), ("window after = 17 is refused", tag_of(current), key, current, 1, 17, "REFUSED"),
    ("window before = -1 is refused", tag_of(current), key, current, -1, 1, "REFUSED"), ("window before = 1.5 is refused", tag_of(current), key, current, 1.5, 1, "REFUSED"),
    ("window before as text is refused", tag_of(current), key, current, "1", 1, "REFUSED"), ("window before as true is refused", tag_of(current), key, current, True, 1, "REFUSED"),
    ("period 0: its own tag", tag_of(0), key, 0, None, None, 0), ("period 0: the next period is inside the window", tag_of(1), key, 0, None, None, 1),
    ("period 0: nothing before it (no wrap-around from 2^64 - 1)", tag_of(MAXIMUM_PERIOD), key, 0, None, None, None),
    ("period 2^64-1: its own tag", tag_of(MAXIMUM_PERIOD), key, MAXIMUM_PERIOD, None, None, MAXIMUM_PERIOD),
    ("period 2^64-1: the previous period is inside the window", tag_of(MAXIMUM_PERIOD - 1), key, MAXIMUM_PERIOD, None, None, MAXIMUM_PERIOD - 1),
    ("period 2^64-1: nothing after it (no wrap-around to 0)", tag_of(0), key, MAXIMUM_PERIOD, None, None, None),
    ("wrong key", tag_of(current, other_key), key, current, None, None, None), ("upper-case digits", tag_of(current).upper(), key, current, None, None, None),
    ("one digit short", tag_of(current)[:-1], key, current, None, None, None), ("one digit long", tag_of(current) + "0", key, current, None, None, None),
    ("non-hexadecimal text of the right length", "z" * 32, key, current, None, None, None), ("empty text", "", key, current, None, None, None),
    ("leading space", " " + tag_of(current)[:-1], key, current, None, None, None), ("trailing newline in place of the last digit", tag_of(current)[:-1] + "\n", key, current, None, None, None),
    ("a 0x prefix", "0x" + tag_of(current)[2:], key, current, None, None, None), ("not text", 12345, key, current, None, None, None),
    ("current period above 2^64-1 is refused", tag_of(current), key, 2 ** 64, None, None, "REFUSED"), ("current period below 0 is refused", tag_of(current), key, -1, None, None, "REFUSED"),
    ("key shorter than 16 octets is refused", tag_of(current), bytes(15), current, None, None, "REFUSED"), ("a key of exactly 16 zero octets works",
     tag_of(current, bytes(16)), bytes(16), current, None, None, current)]
  operations = []
  for description, observed, with_key, current_period, before, after, expected in table:
    operation = {"op": "recognize", "observed_tag": observed, "key_hex": with_key.hex(), "current_period": str(current_period)}
    if before is not None:
      operation["periods_before"] = before
    if after is not None:
      operation["periods_after"] = after
    operations.append(operation)
  python_outcomes, javascript_outcomes = run_both(operations)
  for (description, _, _, _, _, _, expected), python_outcome, javascript_outcome in zip(table, python_outcomes, javascript_outcomes):
    for side_name, outcome in (("python", python_outcome), ("javascript", javascript_outcome)):
      if expected == "REFUSED":
        if outcome["ok"]:
          raise AssertionError(f"'{description}': {side_name} ACCEPTED it ({outcome['value']!r}); it must be refused")
      else:
        wanted = None if expected is None else str(expected)
        if not outcome["ok"] or outcome["value"] != wanted:
          raise AssertionError(f"'{description}': {side_name} returned {outcome}; expected {wanted!r}")
  print(f"      {len(table)} recognition cases give the expected answer in both languages")
  evidence["recognition_table_cases"] = len(table)
  print("      PASS")

  print_check_banner(6, check_count, "1000 seeded recognitions equal the expectation computed here")
  recognition_operations, expectations = [], []
  for _ in range(1000):
    chosen_key = bytes(random_generator.getrandbits(8) for _ in range(random_generator.randint(16, 40)))
    current_period = random_generator.choice([random_generator.getrandbits(64), random_generator.randrange(0, 20), MAXIMUM_PERIOD - random_generator.randrange(0, 20)])
    window_before, window_after = random_generator.randint(0, 3), random_generator.randint(0, 3)
    offset = random_generator.randint(-5, 5)
    observed_period = current_period + offset
    use_other_key = random_generator.random() < 0.2
    if 0 <= observed_period <= MAXIMUM_PERIOD:
      observed = expected_tag_hex(bytes(reversed(chosen_key)) if use_other_key else chosen_key, observed_period)
    else:
      observed = expected_tag_hex(chosen_key, random_generator.getrandbits(64))
    inside_window = (-window_before <= offset <= window_after) and 0 <= observed_period <= MAXIMUM_PERIOD
    recognised = inside_window and not use_other_key
    if use_other_key and bytes(reversed(chosen_key)) == chosen_key:
      recognised = inside_window
    recognition_operations.append({"op": "recognize", "observed_tag": observed, "key_hex": chosen_key.hex(), "current_period": str(current_period),
                                   "periods_before": window_before, "periods_after": window_after})
    expectations.append(str(observed_period) if recognised else None)
  python_outcomes, javascript_outcomes = run_both(recognition_operations)
  for operation, expected, python_outcome, javascript_outcome in zip(recognition_operations, expectations, python_outcomes, javascript_outcomes):
    if not (python_outcome["ok"] and javascript_outcome["ok"] and python_outcome["value"] == expected and javascript_outcome["value"] == expected):
      raise AssertionError(f"recognition differs from the expectation: {operation} expected {expected}, python {python_outcome}, javascript {javascript_outcome}")
  recognised_count = sum(1 for expected in expectations if expected is not None)
  print(f"      1000 recognitions ({recognised_count} recognised, {1000 - recognised_count} not): Python == JavaScript == expectation")
  evidence["random_recognitions"] = {"total": 1000, "recognised": recognised_count}
  print("      PASS")

  print_check_banner(7, check_count, "no repeats among 20 000 consecutive tags; two keys share none")
  tag_key_one, tag_key_two = bytes(range(32)), bytes(range(1, 33))
  first_tags = [expected_tag_hex(tag_key_one, period) for period in range(20000)]
  second_tags = {expected_tag_hex(tag_key_two, period) for period in range(20000)}
  if len(set(first_tags)) != 20000 or len(second_tags) != 20000 or set(first_tags) & second_tags:
    raise AssertionError("tags repeated within one key or shared between two keys")
  ones = sum(bin(int(tag, 16)).count("1") for tag in first_tags)
  print(f"      20000 distinct tags per key, none shared; REPORTED share of 1 bits: {ones / (20000 * 128):.4f}")
  sample_operations = [{"op": "tag", "key_hex": tag_key_one.hex(), "period": str(period)} for period in range(0, 20000, 97)]
  python_outcomes, javascript_outcomes = run_both(sample_operations)
  for operation, python_outcome in zip(sample_operations, python_outcomes):
    if python_outcome["value"] != first_tags[int(operation["period"])]:
      raise AssertionError("the library's tag differs from the tag computed here in the no-repeat sample")
  evidence["no_repeats"] = {"tags_per_key": 20000, "repeats": 0, "shared_between_two_keys": 0, "share_of_one_bits": ones / (20000 * 128)}
  print("      PASS")

  print_check_banner(8, check_count, "negative controls: wrong period, wrong key and a flipped digit are not recognised")
  genuine = tag_of(5000)
  flipped_digit = genuine[:5] + ("0" if genuine[5] != "0" else "1") + genuine[6:]
  control_operations = [
    {"op": "recognize", "observed_tag": tag_of(5100), "key_hex": key.hex(), "current_period": "5000"}, {"op": "recognize", "observed_tag": tag_of(5000, other_key), "key_hex": key.hex(), "current_period": "5000"},
    {"op": "recognize", "observed_tag": flipped_digit, "key_hex": key.hex(), "current_period": "5000"}, {"op": "recognize", "observed_tag": genuine, "key_hex": key.hex(), "current_period": "5000"}]
  python_outcomes, javascript_outcomes = run_both(control_operations)
  if [outcome["value"] for outcome in python_outcomes] != [None, None, None, "5000"]:
    raise AssertionError(f"negative controls behaved wrongly: {python_outcomes}")
  flipped = copy.deepcopy(python_outcomes)
  flipped[3]["value"] = None
  if parity.compare_outcome_lists(python_outcomes, flipped)["disagreement_count"] != 1:
    raise AssertionError("negative control failed: a flipped verdict was not reported as exactly one disagreement")
  print("      far period / wrong key / flipped digit: not recognised; the genuine tag: recognised; a flipped verdict is reported as 1 disagreement")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c1_5_r6_rotating_tags", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 R6 ROTATING TAGS (C1.5) CHECKS PASS ===")


if __name__ == "__main__":
  main()
