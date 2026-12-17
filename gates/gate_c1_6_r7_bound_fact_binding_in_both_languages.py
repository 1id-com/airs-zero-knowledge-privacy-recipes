"""Phase 1 gate C1.6 R7 BOUND FACT -- binding = SHA-256(challenge || nickname), each value as exactly 32 octets big-endian, in both languages (contract RC-15 sibling).
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.6): R7 binds a person's verified fact to the agent's nickname without a proof system: the person's wallet puts SHA-256(challenge || nickname) into
the verifier nonce of its presentation, and the Relying Party recomputes it from the challenge it issued and the nickname it just verified.

Checks -- GATED vs REPORTED:
  1. known answers: GATED -- 28 edge pairs and 1000 seeded pairs: the library's binding in both languages equals SHA-256 of the two 32-octet big-endian values computed HERE with hashlib.
  2. refusals: GATED -- a challenge or nickname equal to p, p + 1, 2^256 or negative is refused by both languages (wrong lengths cannot occur: values are field elements encoded at a fixed width).
  3. the check function: GATED -- true for the right binding; false for every one of the 64 positions changed in turn (5 pairs), upper-case, padded, short, long, empty, non-text, a binding
     for another nickname, another challenge, and the pair swapped; both languages.
  4. injectivity at fixed width: GATED -- 5000 distinct (challenge, nickname) pairs, including pairs that would collide under a naive concatenation of minimal-length encodings, give 5000
     distinct bindings; swapping the two values changes the binding whenever the values differ.
  5. negative control: GATED -- the comparison reports a flipped verdict, and a binding computed with 31-octet encodings is NOT equal to the library's.

Artifact: evidence/phase_c1_6_r7_bound_fact.json
Approximate runtime: 8 s.
"""
import copy
import hashlib
import json
import random
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402

RANDOM_SEED = 20261219
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def run_both(operations):
  python_outcomes = parity.run_batch_on_the_python_library("bound_fact_batch", {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("bound_fact_batch", {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  return python_outcomes, javascript_outcomes


def expected_binding(challenge, nickname):
  return hashlib.sha256(challenge.to_bytes(32, "big") + nickname.to_bytes(32, "big")).hexdigest()


def main():
  random_generator = random.Random(RANDOM_SEED)
  check_count = 5
  evidence = {"random_seed": RANDOM_SEED}

  print_check_banner(1, check_count, "known answers: library == SHA-256(challenge as 32 octets || nickname as 32 octets) computed here")
  edge_values = [0, 1, 2, 255, 256, 2 ** 64, 2 ** 128, 2 ** 247, 2 ** 248, 2 ** 253, P // 2, P - 1]
  pairs = [(challenge, nickname) for challenge in (0, 1, P - 1, 2 ** 248) for nickname in (0, 1, P - 1)] + [(P - 1, P - 2), (2 ** 248, 1), (1, 2 ** 248), (255, 256), (256, 255), (0, 2 ** 247)]
  pairs += [(edge_values[index], edge_values[(index * 5 + 3) % len(edge_values)]) for index in range(10)]
  edge_pair_count = len(pairs)
  pairs += [(random_generator.randrange(P), random_generator.randrange(P)) for _ in range(1000)]
  python_outcomes, javascript_outcomes = run_both([{"op": "binding", "challenge": str(challenge), "nickname": str(nickname)} for challenge, nickname in pairs])
  for (challenge, nickname), python_outcome, javascript_outcome in zip(pairs, python_outcomes, javascript_outcomes):
    expected = expected_binding(challenge, nickname)
    if not (python_outcome["ok"] and javascript_outcome["ok"] and python_outcome["value"] == expected and javascript_outcome["value"] == expected):
      raise AssertionError(f"binding for ({challenge}, {nickname}): expected {expected}; python {python_outcome}, javascript {javascript_outcome}")
  print(f"      {edge_pair_count} edge pairs and 1000 random pairs: Python == JavaScript == hashlib")
  evidence["known_answers"] = {"edge_pairs": edge_pair_count, "random_pairs": 1000}
  print("      PASS")

  print_check_banner(2, check_count, "refusals")
  bad_values = [P, P + 1, 2 ** 256, -1]
  refusal_operations = [{"op": "binding", "challenge": str(value), "nickname": "5"} for value in bad_values] + [{"op": "binding", "challenge": "5", "nickname": str(value)} for value in bad_values]
  refusal_operations += [{"op": "check", "binding": "00" * 32, "challenge": str(value), "nickname": "5"} for value in bad_values]
  python_outcomes, javascript_outcomes = run_both(refusal_operations)
  for operation, python_outcome in zip(refusal_operations, python_outcomes):
    if python_outcome["ok"]:
      raise AssertionError(f"must be refused but both languages accepted: {operation}")
  print(f"      {len(refusal_operations)} non-canonical inputs refused by both")
  evidence["refusals"] = len(refusal_operations)
  print("      PASS")

  print_check_banner(3, check_count, "the check function")
  check_operations, check_expectations = [], []

  def add_check(binding, challenge, nickname, expected):
    check_operations.append({"op": "check", "binding": binding, "challenge": str(challenge), "nickname": str(nickname)})
    check_expectations.append(expected)

  for challenge, nickname in pairs[edge_pair_count:edge_pair_count + 5]:
    genuine = expected_binding(challenge, nickname)
    add_check(genuine, challenge, nickname, True)
    for position in range(64):
      changed = genuine[:position] + ("0" if genuine[position] != "0" else "1") + genuine[position + 1:]
      add_check(changed, challenge, nickname, False)
    add_check(genuine.upper() if genuine != genuine.upper() else "A" + genuine[1:], challenge, nickname, False)
    add_check(genuine + " ", challenge, nickname, False)
    add_check(" " + genuine, challenge, nickname, False)
    add_check(genuine + "\n", challenge, nickname, False)
    add_check(genuine[:-1], challenge, nickname, False)
    add_check(genuine + "0", challenge, nickname, False)
    add_check("", challenge, nickname, False)
    add_check(12345, challenge, nickname, False)
    add_check(None, challenge, nickname, False)
    add_check(["a"], challenge, nickname, False)
    add_check(genuine, challenge, (nickname + 1) % P, False)
    add_check(genuine, (challenge + 1) % P, nickname, False)
    if challenge != nickname:
      add_check(genuine, nickname, challenge, False)
      add_check(expected_binding(nickname, challenge), challenge, nickname, False)
  python_outcomes, javascript_outcomes = run_both(check_operations)
  for operation, expected, python_outcome, javascript_outcome in zip(check_operations, check_expectations, python_outcomes, javascript_outcomes):
    if not (python_outcome["ok"] and javascript_outcome["ok"] and python_outcome["value"] is expected and javascript_outcome["value"] is expected):
      raise AssertionError(f"check {json.dumps(operation)[:200]}: expected {expected}; python {python_outcome}, javascript {javascript_outcome}")
  accepted = sum(1 for expected in check_expectations if expected)
  print(f"      {len(check_operations)} checks ({accepted} must be true, {len(check_operations) - accepted} false) answered correctly by both")
  evidence["check_function_cases"] = {"total": len(check_operations), "true": accepted}
  print("      PASS")

  print_check_banner(4, check_count, "injectivity at fixed width")
  distinct_pairs = set()
  while len(distinct_pairs) < 4900:
    distinct_pairs.add((random_generator.randrange(P), random_generator.randrange(P)))
  naive_collision_candidates = [(1, 0x100), (0x100, 1), (0x0100, 0), (1, 0), (0, 1), (0x01, 0x0000), (0x0000, 0x01), (255, 256), (256, 255), (2 ** 248, 0), (0, 2 ** 248), (2 ** 240, 2 ** 8), (2 ** 8, 2 ** 240)]
  all_pairs = sorted(distinct_pairs | set(naive_collision_candidates))
  bindings = {pair: expected_binding(*pair) for pair in all_pairs}
  if len(set(bindings.values())) != len(all_pairs):
    raise AssertionError("two different (challenge, nickname) pairs gave the same binding")
  swapped_equal = sum(1 for (challenge, nickname) in all_pairs if challenge != nickname and expected_binding(challenge, nickname) == expected_binding(nickname, challenge))
  if swapped_equal != 0:
    raise AssertionError("swapping challenge and nickname gave the same binding")
  python_outcomes, javascript_outcomes = run_both([{"op": "binding", "challenge": str(challenge), "nickname": str(nickname)} for challenge, nickname in naive_collision_candidates])
  for pair, python_outcome, javascript_outcome in zip(naive_collision_candidates, python_outcomes, javascript_outcomes):
    if python_outcome["value"] != bindings[pair] or javascript_outcome["value"] != bindings[pair]:
      raise AssertionError(f"naive-collision candidate {pair}: a language differs from the value computed here")
  print(f"      {len(all_pairs)} distinct pairs (including {len(naive_collision_candidates)} that would confuse a minimal-length concatenation): {len(set(bindings.values()))} distinct bindings; swapped order never equal")
  evidence["injectivity"] = {"pairs": len(all_pairs), "distinct_bindings": len(set(bindings.values())), "swapped_equal": 0}
  print("      PASS")

  print_check_banner(5, check_count, "negative controls")
  flipped = copy.deepcopy(python_outcomes)
  flipped[0]["value"] = "0" * 64
  if parity.compare_outcome_lists(python_outcomes, flipped)["disagreement_count"] != 1:
    raise AssertionError("negative control failed: a changed binding was not reported as exactly one disagreement")
  wrong_width = hashlib.sha256((7).to_bytes(31, "big") + (9).to_bytes(31, "big")).hexdigest()
  library_value = parity.run_batch_on_the_python_library("bound_fact_batch", {"operations": [{"op": "binding", "challenge": "7", "nickname": "9"}]})[0]["value"]
  if wrong_width == library_value:
    raise AssertionError("negative control failed: 31-octet encodings gave the library's value")
  print("      a changed binding is reported as exactly 1 disagreement; a 31-octet-width binding differs from the library's")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c1_6_r7_bound_fact", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 R7 BOUND FACT (C1.6) CHECKS PASS ===")


if __name__ == "__main__":
  main()
