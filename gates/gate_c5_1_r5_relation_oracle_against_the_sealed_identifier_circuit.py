"""Phase 5 gate C5.1 R5 RELATION ORACLE -- the compiled R5 "Break-Glass Seal" circuit computes exactly the relation of draft Appendix B and DECISIONS F49, every relation line has a failing
(tampered) case, and the refusals that the relation states (a key off the curve, x = 0, a non-canonical secret or ephemeral secret) are refusals of the circuit itself.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r5-sealed-identifier-for-disclosure-agent). No network.

Case (PHASE_GATES C5.1): the circuit's nine public signals equal an independent Python model on seeded valid cases (first and last identifiers, both namespaces, random ones); every relation
line (the commitment, the sealed entry, the path, the nickname, R, the shared point, the key, the mask) has tampered cases that change an output or fail; refusal cases (key off the curve,
x = 0, r = 0, r = l, r > l, secret 0, secret l); MUTATION META-TEST on the circuit source (tools/mutation_checks_of_the_r5_circuit_for_gate_c5_1.py).

The relation is written IN THIS FILE, line by line, from the draft's Appendix B ("Break-Glass Seal (R5)") and DECISIONS F49: it reads the label TEXTS from spec/hash_domain_separation_labels.json
itself, folds the Merkle path itself, encodes the identifier itself (from the grammar of draft-drake-agent-identity-registry-06 section 3.1, with its OWN copy of the consonants), and uses only the
hash and curve primitives that gates C1.2, M1.2 and P-1.3 already tied to circomlibjs; the one multiplication that is new to R5 (the shared point r * pk of an arbitrary point) is tied to
circomlibjs by check 5 for every (key, r) pair that this gate used. The library's own R5 functions are compared with the relation afterwards (check 5), never the other way round.

Checks -- GATED vs REPORTED:
  1. valid cases: GATED -- 200 seeded cases (the first and the last identifier of both namespaces, r = 1 and r = l - 1, the keys d = 1 and d = l - 1, random ones; lists of 1 to 12 entries in a depth-20
     tree): the nine public signals the circuit gives equal the relation's values, every time.
  2. tampered cases: GATED -- for each of 8 relation lines (wrong secret, wrong identifier, wrong sibling, wrong index bit, wrong scope used, wrong challenge used, wrong ephemeral secret used,
     wrong Disclosure Agent key used) 30 cases: the circuit's outputs equal the relation on the tampered inputs and differ from the honest claim in exactly the signals that the line feeds;
     two more lines (a wrong nickname claimed, a wrong box claimed) 30 cases each differ from the circuit.
  3. refusals of the circuit itself: GATED -- no witness exists for a key off the curve, the neutral point (0, 1), the point of order two (0, -1), the six points of order 4 or 8 (a key with no
     part in the prime-order subgroup; measured: circomlib's unconditional doubling chain reaches a point of order two), r = 0, r = l, r = l + 5, r = 2^253, secret = 0, secret = l,
     secret = l + 5 and secret = 2^253; each refusal case has an honest twin that the circuit accepts. LABEL CONFUSION: a list that holds R1-style entries (the commitment itself)
     does not give the root that the R5 circuit computes for the same secret and identifier. DOCUMENTED NON-REFUSAL: a key with a part in the prime-order subgroup AND a part of small
     order (the honest key plus a torsion point of order 2, 4 or 8: 7 keys) is NOT refused by the circuit and the box is made with r times that key (so the prover, the verifier and the
     openers of the library must refuse it: gate C5.2 (e)); this case proves the hazard is real. (Before this gate was first run, DECISIONS F49 expected ALL small-order keys with
     x not 0 to be accepted; the run showed that pure torsion keys have no proof, and the text was corrected, not the case weakened: the obligation "the non-refusal that the library
     must compensate for is real and recorded" is now met by the mixed keys.)
  4. the proof binds every public signal: GATED -- a real proof verifies with its true nine signals, and with ANY ONE of the nine changed by one it does not verify.
  5. the relation oracle is itself checked: GATED -- on 100 samples the library's R5 functions (identifier number, sealed entry, box, nickname) equal this file's relation, the roots and paths equal
     the library tree's, and for EVERY (key, r) pair that this gate used, the shared point of the library's curve arithmetic equals circomlibjs's mulPointEscalar.
  6. the specification and the installed parameters agree with the circuit: GATED -- the verification key has 9 public signals, the recorded public signal order is the one of this file, the
     parameter record names the same circuit and its constraint count equals the count of the compiled R1CS.
  7. negative controls: GATED -- a deliberately wrong claim is reported as failing, and flipping one signal of a circuit outcome is reported as a mismatch.
  8. the constraint system: GATED -- in the compiled R1CS (read by tools/r1cs_wire_probe.py, exact arithmetic, 5 honest witnesses) every wire is pinned to one value except main.challenge, which is
     two-valued (its sign: the reviewed effect of the dummy square that keeps the public input in the proof); a public input that no constraint uses, or a free wire, would fail here and in no witness-level check.

Artifact: evidence/phase_c5_1_r5_relation_oracle.json
Approximate runtime: 2-3 minutes.
"""
import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import (derive_public_key_point_from_canonical_secret_scalar,  # noqa: E402
                                                                                           add_two_baby_jubjub_points, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar)
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import (BABY_JUBJUB_COEFFICIENT_A, BABY_JUBJUB_COEFFICIENT_D,  # noqa: E402
                                                                                           BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point,  # noqa: E402
                                                                                              compute_merkle_tree_node_from_children, compute_scoped_nickname,
                                                                                              compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import (find_parameters_directory, get_recipe_definition,  # noqa: E402
                                                                                                     load_bundled_verification_key, locate_proving_artifact_paths)
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (  # noqa: E402
  compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key, convert_canonical_identifier_text_to_identifier_number)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths  # noqa: E402

RANDOM_SEED = 20261222
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
TREE_DEPTH = 20
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
ORACLE_TOOL = PROJECT_ROOT / "tools" / "node_oracle_circomlibjs_and_circuit_witnesses.mjs"
SIGNAL_NAMES = ["list_root", "nickname", "box_ephemeral_public_key_x", "box_ephemeral_public_key_y", "box_masked_identifier", "scope", "challenge",
                "disclosure_agent_public_key_x", "disclosure_agent_public_key_y"]

# The grammar of draft-drake-agent-identity-registry-06 section 3.1, as this gate's OWN copy (gate C5.0 compares it with the draft's text and with the specification file).
GRAMMAR_CONSONANTS = "bcdfghjkmnpqrstvwxz"
GRAMMAR_NAMESPACE_CODES = {"global": 0, "test": 1}

# The labels are read from the specification file as TEXT and turned into numbers HERE (big-endian integer of the ASCII octets), not taken from the library.
LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
LABEL = {name: int.from_bytes(text.encode("ascii"), "big") for name, text in LABEL_TEXT_BY_NAME.items()}

CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 0  # read by tools/mutation_checks_of_the_r5_circuit_for_gate_c5_1.py to learn in which check a planted defect was caught
EVERY_KEY_AND_EPHEMERAL_SECRET_PAIR_USED_BY_THE_RELATION: List[Tuple[Tuple[int, int], int]] = []  # tied to circomlibjs in check 5


def print_check_banner(check_index, check_count, description):
  global CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW
  CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = check_index
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------ the relation of Appendix B, written out here
def hash_with_label(label_name, *inputs):
  return poseidon_hash_of_field_elements([LABEL[label_name], *inputs])


def compute_roots_of_empty_subtrees():
  roots = [0]
  for _ in range(TREE_DEPTH):
    roots.append(compute_merkle_tree_node_from_children(roots[-1], roots[-1]))
  return roots


EMPTY_SUBTREE_ROOTS = compute_roots_of_empty_subtrees()


def build_path_and_root_by_hand(leaves, leaf_index):
  """Written independently of the library's tree class: level by level, an absent right neighbour is the root of an empty subtree of that height."""
  level = list(leaves)
  siblings, bits = [], []
  position = leaf_index
  for height in range(TREE_DEPTH):
    sibling_position = position ^ 1
    siblings.append(level[sibling_position] if sibling_position < len(level) else EMPTY_SUBTREE_ROOTS[height])
    bits.append(position & 1)
    next_level = []
    for left in range(0, len(level), 2):
      right = level[left + 1] if left + 1 < len(level) else EMPTY_SUBTREE_ROOTS[height]
      next_level.append(compute_merkle_tree_node_from_children(level[left], right))
    level = next_level
    position >>= 1
  return siblings, bits, level[0]


def fold_path_to_root(leaf, siblings, bits):
  current = leaf
  for sibling, bit in zip(siblings, bits):
    current = compute_merkle_tree_node_from_children(sibling, current) if bit == 1 else compute_merkle_tree_node_from_children(current, sibling)
  return current


def identifier_number_by_the_grammar(identifier_text):
  """v = 8 * N + code of the namespace; N = the 20 consonants read in base 19, first most significant (DECISIONS F49 point 2), written here from the grammar."""
  parts = identifier_text.split(":")
  if len(parts) != 4 or parts[0] != "urn" or parts[1] != "aid" or parts[2] not in GRAMMAR_NAMESPACE_CODES or not parts[3].startswith("id-"):
    raise AssertionError("not an urn:aid:<global|test>:id-... identifier")
  namespace, body = parts[2], parts[3]
  consonants = body[len("id-"):].replace("-", "")
  if len(consonants) != 20 or any(letter not in GRAMMAR_CONSONANTS for letter in consonants) or body.count("-") != 4:
    raise AssertionError("the identifier does not satisfy the grammar")
  base_nineteen_number = 0
  for letter in consonants:
    base_nineteen_number = base_nineteen_number * 19 + GRAMMAR_CONSONANTS.index(letter)
  return 8 * base_nineteen_number + GRAMMAR_NAMESPACE_CODES[namespace]


def make_identifier_text(namespace, consonants):
  groups = [consonants[position:position + 5] for position in range(0, 20, 5)]
  return f"urn:aid:{namespace}:id-" + "-".join(groups)


def enrollment_commitment_of(secret):
  """commitment = H(label list_entry, Ax, Ay) with (Ax, Ay) = P(secret): the R1 entry."""
  public_key_x, public_key_y = derive_public_key_point_from_canonical_secret_scalar(secret)
  return hash_with_label("list_entry", public_key_x, public_key_y)


def sealed_entry_of(secret, identifier_number):
  """entry = H(label sealed_entry, commitment, v)."""
  return hash_with_label("sealed_entry", enrollment_commitment_of(secret), identifier_number)


def shared_point_of(disclosure_agent_public_key, ephemeral_secret):
  """S = r * pk. The pair is remembered: check 5 ties every pair that was used to circomlibjs's own multiplication."""
  EVERY_KEY_AND_EPHEMERAL_SECRET_PAIR_USED_BY_THE_RELATION.append((tuple(disclosure_agent_public_key), ephemeral_secret))
  return multiply_baby_jubjub_point_by_unreduced_scalar(disclosure_agent_public_key, ephemeral_secret)


def relation_outputs_for_r5(secret, identifier_number, ephemeral_secret, disclosure_agent_public_key, scope, challenge, siblings, bits):
  """The public signals of R5 in the circuit's order. Computed line by line from Appendix B and F49."""
  list_root = fold_path_to_root(sealed_entry_of(secret, identifier_number), siblings, bits)
  nickname = hash_with_label("scoped_nickname", scope, secret)
  ephemeral_public_key = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret)
  shared_point = shared_point_of(disclosure_agent_public_key, ephemeral_secret)
  box_key = hash_with_label("seal_key", shared_point[0], shared_point[1])
  masked_identifier = (identifier_number + hash_with_label("seal_stream", box_key)) % P
  return [list_root, nickname, ephemeral_public_key[0], ephemeral_public_key[1], masked_identifier, scope, challenge, disclosure_agent_public_key[0], disclosure_agent_public_key[1]]


def relation_holds_for_claim(claimed_signals, computed_signals):
  return [int(value) for value in claimed_signals] == [int(value) for value in computed_signals]


# ------------------------------------------------------------------------------------------------------------------ cases
def make_valid_case(random_source, case_index):
  fixed_identifiers = [make_identifier_text("global", "b" * 20), make_identifier_text("global", "z" * 20), make_identifier_text("test", "b" * 20), make_identifier_text("test", "z" * 20)]
  if case_index < len(fixed_identifiers):
    identifier_text = fixed_identifiers[case_index]
  else:
    identifier_text = make_identifier_text(random_source.choice(["global", "test"]), "".join(random_source.choice(GRAMMAR_CONSONANTS) for _ in range(20)))
  secret = random_source.randrange(1, L)
  ephemeral_secret = {4: 1, 5: L - 1}.get(case_index, random_source.randrange(1, L))
  disclosure_agent_secret = {6: 1, 7: L - 1}.get(case_index, random_source.randrange(1, L))
  disclosure_agent_public_key = derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret)
  leaf_count = random_source.randint(1, 12)
  position = random_source.randrange(leaf_count)
  leaves = [random_source.randrange(1, P) for _ in range(leaf_count)]
  identifier_number = identifier_number_by_the_grammar(identifier_text)
  leaves[position] = sealed_entry_of(secret, identifier_number)
  siblings, bits, root = build_path_and_root_by_hand(leaves, position)
  return {"secret": secret, "identifier_text": identifier_text, "identifier_number": identifier_number, "ephemeral_secret": ephemeral_secret, "disclosure_agent_secret": disclosure_agent_secret,
          "disclosure_agent_public_key": disclosure_agent_public_key, "scope": random_source.randrange(P), "challenge": random_source.randrange(1, P),
          "siblings": siblings, "bits": bits, "root": root, "leaves": leaves, "position": position}


def circuit_input_for_r5(case):
  return {"scope": str(case["scope"]), "challenge": str(case["challenge"]), "disclosure_agent_public_key_x": str(case["disclosure_agent_public_key"][0]),
          "disclosure_agent_public_key_y": str(case["disclosure_agent_public_key"][1]), "secret": str(case["secret"]), "identifier_as_field_element": str(case["identifier_number"]),
          "ephemeral_secret": str(case["ephemeral_secret"]), "sibling_hashes": [str(value) for value in case["siblings"]], "leaf_index_bits": [str(value) for value in case["bits"]]}


def relation_outputs_of_case(case):
  return relation_outputs_for_r5(case["secret"], case["identifier_number"], case["ephemeral_secret"], case["disclosure_agent_public_key"], case["scope"], case["challenge"],
                                 case["siblings"], case["bits"])


def run_witness_tool(wasm_path, inputs, return_all_wires=False):
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": len(SIGNAL_NAMES), "inputs": inputs}
  if return_all_wires:
    request["return_all_wires"] = True
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=900, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the witness tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)["outcomes"]


def run_oracle_tool(request):
  completed = subprocess.run(["node", str(ORACLE_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=600, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the oracle tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)


def require_signals_equal(description, circuit_outcome, expected_signals):
  if circuit_outcome["ok"] is not True:
    raise AssertionError(f"{description}: the circuit refused an input that the relation accepts: {circuit_outcome}")
  if [int(value) for value in circuit_outcome["public_signals"]] != [int(value) for value in expected_signals]:
    raise AssertionError(f"{description}: circuit signals {circuit_outcome['public_signals']} differ from the relation {expected_signals}")


def tampered_copy(case, **changes):
  copy = dict(case, siblings=list(case["siblings"]), bits=list(case["bits"]))
  copy.update(changes)
  return copy


def tamper_r5_case(kind, case, random_source):
  """Returns (tampered case, the indexes of the public signals that must differ from the honest claim). The claim is always the signals of the ORIGINAL (honest) case."""
  if kind == "wrong_secret":
    other_secret = random_source.randrange(1, L)
    while other_secret == case["secret"]:
      other_secret = random_source.randrange(1, L)
    return tampered_copy(case, secret=other_secret), [0, 1]
  if kind == "wrong_identifier":
    other_number = identifier_number_by_the_grammar(make_identifier_text("global", "".join(random_source.choice(GRAMMAR_CONSONANTS) for _ in range(20))))
    while other_number == case["identifier_number"]:
      other_number += 8
    return tampered_copy(case, identifier_number=other_number), [0, 4]
  if kind == "wrong_sibling":
    level = random_source.randrange(TREE_DEPTH)
    siblings = list(case["siblings"])
    siblings[level] = (siblings[level] + 1) % P
    return tampered_copy(case, siblings=siblings), [0]
  if kind == "wrong_index_bit":
    level = random_source.randrange(TREE_DEPTH)
    bits = list(case["bits"])
    bits[level] = 1 - bits[level]
    return tampered_copy(case, bits=bits), [0]
  if kind == "wrong_scope_used":
    return tampered_copy(case, scope=(case["scope"] + 1) % P), [1, 5]
  if kind == "wrong_challenge_used":
    return tampered_copy(case, challenge=(case["challenge"] % (P - 1)) + 1), [6]
  if kind == "wrong_ephemeral_secret_used":
    other_ephemeral_secret = case["ephemeral_secret"] + 1 if case["ephemeral_secret"] + 1 < L else case["ephemeral_secret"] - 1
    return tampered_copy(case, ephemeral_secret=other_ephemeral_secret), [2, 3, 4]
  if kind == "wrong_disclosure_agent_key_used":
    other_secret = random_source.randrange(1, L)
    while other_secret == case["disclosure_agent_secret"]:
      other_secret = random_source.randrange(1, L)
    return tampered_copy(case, disclosure_agent_secret=other_secret, disclosure_agent_public_key=derive_public_key_point_from_canonical_secret_scalar(other_secret)), [4, 7, 8]
  raise AssertionError(f"unknown tamper kind {kind}")


def find_the_eight_points_of_the_torsion_subgroup_by_their_order():
  """The points whose order divides 8 (the cofactor of Baby Jubjub): l times any curve point is one of them. Collected from curve points until all eight are found; the result must be
  exactly one point of order 1, one of order 2, two of order 4 and four of order 8 (a cyclic group of order 8). Returns {order: [points]}."""
  prime = P
  torsion_points = set()
  y_value = 5
  while len(torsion_points) < 8:
    y_value += 1
    if y_value > 5000:
      raise AssertionError("could not find the eight points of the torsion subgroup among the first 5000 y values")
    numerator = (1 - y_value * y_value) % prime
    denominator = (BABY_JUBJUB_COEFFICIENT_A - BABY_JUBJUB_COEFFICIENT_D * y_value * y_value) % prime
    if denominator == 0:
      continue
    x_squared = numerator * pow(denominator, -1, prime) % prime
    if pow(x_squared, (prime - 1) // 2, prime) != 1:
      continue
    x_value = tonelli_shanks_square_root(x_squared, prime)
    for candidate in ((x_value, y_value), ((prime - x_value) % prime, y_value)):
      if is_point_on_baby_jubjub_curve(candidate):
        torsion_points.add(multiply_baby_jubjub_point_by_unreduced_scalar(candidate, L))
  points_by_order = {}
  for point in sorted(torsion_points):
    order = 1
    while multiply_baby_jubjub_point_by_unreduced_scalar(point, order) != BABY_JUBJUB_NEUTRAL_POINT:
      order += 1
    points_by_order.setdefault(order, []).append(point)
  if sorted((order, len(points)) for order, points in points_by_order.items()) != [(1, 1), (2, 1), (4, 2), (8, 4)]:
    raise AssertionError(f"the torsion subgroup found is not cyclic of order 8: {sorted((order, len(points)) for order, points in points_by_order.items())}")
  return points_by_order


def tonelli_shanks_square_root(value, prime):
  quotient, power_of_two = prime - 1, 0
  while quotient % 2 == 0:
    quotient //= 2
    power_of_two += 1
  non_residue = 2
  while pow(non_residue, (prime - 1) // 2, prime) != prime - 1:
    non_residue += 1
  current_exponent, current_root = power_of_two, pow(non_residue, quotient, prime)
  value_power = pow(value, quotient, prime)
  result = pow(value, (quotient + 1) // 2, prime)
  while value_power != 1:
    order_of_value_power, probe = 0, value_power
    while probe != 1:
      probe = probe * probe % prime
      order_of_value_power += 1
    adjustment = pow(current_root, 1 << (current_exponent - order_of_value_power - 1), prime)
    result = result * adjustment % prime
    current_root = adjustment * adjustment % prime
    value_power = value_power * current_root % prime
    current_exponent = order_of_value_power
  if result * result % prime != value:
    raise AssertionError("square root failed")
  return result


def run_the_circuit_checks_1_to_3(r5_wasm, random_source, evidence, check_count):
  """Checks 1 to 3 need only the compiled circuit's witness calculator. main() runs them against the installed circuit;
  tools/mutation_checks_of_the_r5_circuit_for_gate_c5_1.py runs the very same function against circuits with one planted defect and requires it to fail. Returns the 200 valid cases."""
  print_check_banner(1, check_count, "R5: 200 seeded valid cases -- the circuit's nine public signals equal the relation of Appendix B")
  started = time.monotonic()
  valid_cases = [make_valid_case(random_source, index) for index in range(200)]
  outcomes = run_witness_tool(r5_wasm, [circuit_input_for_r5(case) for case in valid_cases])
  for index, (case, outcome) in enumerate(zip(valid_cases, outcomes)):
    expected = relation_outputs_of_case(case)
    if expected[0] != case["root"]:
      raise AssertionError(f"case {index}: the relation's root differs from the root of the path builder")
    require_signals_equal(f"R5 valid case {index}", outcome, expected)
  namespaces_used = sorted({case["identifier_text"].split(":")[2] for case in valid_cases})
  positions_used = sorted({case["position"] for case in valid_cases})
  if namespaces_used != ["global", "test"] or not (1 in {case["ephemeral_secret"] for case in valid_cases} and (L - 1) in {case["ephemeral_secret"] for case in valid_cases}):
    raise AssertionError("the case mix does not cover both namespaces and the smallest and the largest ephemeral secret")
  print(f"      200 of 200 cases equal; namespaces {namespaces_used}; first and last identifiers of both namespaces, r = 1 and r = l - 1, keys d = 1 and d = l - 1 included; list sizes "
        f"{min(len(c['leaves']) for c in valid_cases)}..{max(len(c['leaves']) for c in valid_cases)}, leaf positions {positions_used}, "
        f"left and right children both present: {sorted({bit for c in valid_cases for bit in c['bits']})}; {time.monotonic() - started:.1f} s")
  evidence["valid_cases_equal"] = 200
  print("      PASS")

  print_check_banner(2, check_count, "R5: eight relation lines, each tampered 30 times, and two wrong claims -- every one fails")
  tamper_counts = {}
  for kind in ("wrong_secret", "wrong_identifier", "wrong_sibling", "wrong_index_bit", "wrong_scope_used", "wrong_challenge_used", "wrong_ephemeral_secret_used",
               "wrong_disclosure_agent_key_used"):
    base_cases = valid_cases[:30]
    inputs, claims, expected_differences, expected_computed = [], [], [], []
    for case in base_cases:
      honest_signals = relation_outputs_of_case(case)
      tampered, differing = tamper_r5_case(kind, case, random_source)
      inputs.append(circuit_input_for_r5(tampered))
      claims.append(list(honest_signals))
      expected_differences.append(differing)
      expected_computed.append(relation_outputs_of_case(tampered))
    for index, (claim, differing, computed, outcome) in enumerate(zip(claims, expected_differences, expected_computed, run_witness_tool(r5_wasm, inputs))):
      if relation_holds_for_claim(claim, computed):
        raise AssertionError(f"{kind} case {index}: the tampering did not change the relation's values (the case is vacuous)")
      require_signals_equal(f"{kind} case {index} (circuit equals the relation on the tampered inputs)", outcome, computed)
      circuit_signals = [int(value) for value in outcome["public_signals"]]
      for signal_index in range(len(SIGNAL_NAMES)):
        if signal_index in differing and circuit_signals[signal_index] == claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} equals the claim although the relation line was tampered")
        if signal_index not in differing and circuit_signals[signal_index] != claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} changed although this relation line does not feed it")
    tamper_counts[kind] = len(base_cases)
  for kind, signal_index_to_change in (("wrong_nickname_claimed", 1), ("wrong_box_claimed", 4)):
    claimed_cases = valid_cases[:30]
    outcomes_for_claims = run_witness_tool(r5_wasm, [circuit_input_for_r5(case) for case in claimed_cases])
    for index, (case, outcome) in enumerate(zip(claimed_cases, outcomes_for_claims)):
      claim = list(relation_outputs_of_case(case))
      claim[signal_index_to_change] = (claim[signal_index_to_change] + 1) % P
      if relation_holds_for_claim(claim, [int(value) for value in outcome["public_signals"]]):
        raise AssertionError(f"{kind} case {index}: the circuit's outputs equal a claim that was changed by one")
    tamper_counts[kind] = len(claimed_cases)
  print(f"      {sum(tamper_counts.values())} tampered cases over {len(tamper_counts)} relation lines: each differs from the claim in exactly the signals the line feeds, and the circuit equals the relation")
  evidence["tampered_cases_by_relation_line"] = tamper_counts
  print("      PASS")

  print_check_banner(3, check_count, "R5: the circuit itself refuses a key off the curve, x = 0 keys, a non-canonical ephemeral secret or secret; label confusion does not reach the list")
  honest_base = valid_cases[10]

  def with_change(case, **changes):
    return tampered_copy(case, **changes)

  key_x, key_y = honest_base["disclosure_agent_public_key"]
  refusal_cases = [
    ("the key is off the curve (y changed by one)", honest_base, with_change(honest_base, disclosure_agent_public_key=(key_x, (key_y + 1) % P))),
    ("the key is the neutral point (0, 1)", honest_base, with_change(honest_base, disclosure_agent_public_key=(0, 1))),
    ("the key is the point of order two (0, -1)", honest_base, with_change(honest_base, disclosure_agent_public_key=(0, P - 1))),
    ("r is 0", honest_base, with_change(honest_base, ephemeral_secret=0)),
    ("r is l", honest_base, with_change(honest_base, ephemeral_secret=L)),
    ("r is l + 5 (not canonical)", honest_base, with_change(honest_base, ephemeral_secret=L + 5)),
    ("r is 2^253", honest_base, with_change(honest_base, ephemeral_secret=1 << 253)),
    ("secret is 0", honest_base, with_change(honest_base, secret=0)),
    ("secret is l", honest_base, with_change(honest_base, secret=L)),
    ("secret is l + 5 (not canonical)", honest_base, with_change(honest_base, secret=L + 5)),
    ("secret is 2^253", honest_base, with_change(honest_base, secret=1 << 253)),
  ]
  # A key that is ONLY of small order (order 4 or 8, x not 0) has no proof, whatever r is: circomlib's BitElementMulAny doubles the base point unconditionally (independent of the bits of r),
  # such a base reaches a point of order two after at most two doublings, and MontgomeryDouble's constraint  lamda * (2*B*v) === 3*u^2 + 2*A*u + 1  cannot hold where v = 0 (the right side is 1).
  # Measured here, not assumed; it is an effect of circomlib's internals, so the library does not rely on it (see the mixed keys below, which the circuit does accept).
  torsion_points_by_order = find_the_eight_points_of_the_torsion_subgroup_by_their_order()
  for order in (4, 8):
    for torsion_point in torsion_points_by_order[order]:
      refusal_cases.append((f"the key is a point of order {order} (x not 0, no part in the prime-order subgroup)", honest_base, with_change(honest_base, disclosure_agent_public_key=torsion_point)))
  twin_outcomes = run_witness_tool(r5_wasm, [circuit_input_for_r5(twin) for _, twin, _ in refusal_cases])
  refusal_outcomes = run_witness_tool(r5_wasm, [circuit_input_for_r5(refused) for _, _, refused in refusal_cases])
  for (description, twin, _), twin_outcome, refusal_outcome in zip(refusal_cases, twin_outcomes, refusal_outcomes):
    require_signals_equal(f"honest twin of the refusal case '{description}'", twin_outcome, relation_outputs_of_case(twin))
    if refusal_outcome["ok"] is not False:
      raise AssertionError(f"the circuit accepted a case that it must refuse: {description}: {refusal_outcome}")
  print(f"      {len(refusal_cases)} cases are refused by the circuit itself ({', '.join(description for description, _, _ in refusal_cases[:3])}, ...); each honest twin is accepted")
  evidence["circuit_refusals"] = [description for description, _, _ in refusal_cases]
  # The key that the circuit does NOT refuse: a point with a part in the prime-order subgroup AND a part of small order (the honest key plus a torsion point of order 2, 4 or 8).
  # Excluding it inside the circuit would take a multiplication by the group order; the library's prover, verifier and openers refuse it instead (gate C5.2 (e)).
  mixed_key_cases = []
  for order in (2, 4, 8):
    for torsion_point in torsion_points_by_order[order]:
      mixed_key = add_two_baby_jubjub_points(honest_base["disclosure_agent_public_key"], torsion_point)
      if multiply_baby_jubjub_point_by_unreduced_scalar(mixed_key, L) == BABY_JUBJUB_NEUTRAL_POINT or not is_point_on_baby_jubjub_curve(mixed_key):
        raise AssertionError("a mixed key of this gate is in the prime-order subgroup or off the curve: the case would be vacuous")
      mixed_key_cases.append((order, with_change(honest_base, disclosure_agent_public_key=mixed_key)))
  mixed_key_outcomes = run_witness_tool(r5_wasm, [circuit_input_for_r5(mixed_case) for _, mixed_case in mixed_key_cases])
  for (order, mixed_case), mixed_outcome in zip(mixed_key_cases, mixed_key_outcomes):
    require_signals_equal(f"a key made of the honest key and a torsion point of order {order} is accepted by the circuit (and the box is made with r times that key)", mixed_outcome, relation_outputs_of_case(mixed_case))
  print(f"      {len([None for order in (4, 8) for _ in torsion_points_by_order[order]])} keys of small order only have no proof (included in the refusals above); "
        f"documented non-refusal: {len(mixed_key_cases)} keys with a prime-order part AND a small-order part ARE accepted by the circuit (so the library's prover, verifier and openers must refuse them: gate C5.2 (e))")
  evidence["keys_of_small_order_only_have_no_proof"] = [{"order": order, "x_is_zero": point[0] == 0} for order in (4, 8) for point in torsion_points_by_order[order]]
  evidence["keys_with_a_prime_order_part_and_a_small_order_part_are_accepted_by_the_circuit_so_the_library_must_refuse_them"] = len(mixed_key_cases)
  confusion_case = tampered_copy(honest_base)
  confusion_leaves = list(honest_base["leaves"])
  confusion_leaves[honest_base["position"]] = enrollment_commitment_of(honest_base["secret"])
  confusion_siblings, confusion_bits, confusion_root = build_path_and_root_by_hand(confusion_leaves, honest_base["position"])
  confusion_case.update(siblings=confusion_siblings, bits=confusion_bits)
  confusion_outcome = run_witness_tool(r5_wasm, [circuit_input_for_r5(confusion_case)])[0]
  if confusion_outcome["ok"] is not True:
    raise AssertionError("label confusion case: the circuit unexpectedly refused (it has no way to know which list it is offered)")
  if int(confusion_outcome["public_signals"][0]) == confusion_root:
    raise AssertionError("LABEL CONFUSION: the R5 circuit computed the root of a list that holds R1 entries for the same secret")
  require_signals_equal("label confusion case (the circuit equals the relation on its own inputs)", confusion_outcome, relation_outputs_of_case(confusion_case))
  print("      label confusion: with an R1-style list the circuit's list_root is not the list's root (the proof could never be offered against that list)")
  evidence["label_confusion_root_differs"] = True
  print("      PASS")
  return valid_cases


REVIEWED_WIRE_LABEL_THAT_IS_NOT_PINNED_TO_ONE_VALUE = "main.challenge"


def run_the_structural_check_8_every_wire_is_pinned_except_the_reviewed_one(wasm_path, r1cs_path, evidence, check_count):
  """Check 8 (as gate C2.8 does for R1 and R2): with exact arithmetic, over honest witnesses, which wires of the compiled constraint system can be changed alone without breaking a constraint?
  Every wire must be pinned to one value except `main.challenge`, which is two-valued (its sign), the reviewed effect of the dummy square that keeps the public input in the proof. A public
  input that no constraint uses ('in_no_constraint': a proof for one challenge would then verify for any other) or a wire that is free would be caught here, and by no witness-level check."""
  print_check_banner(8, check_count, "R5: the constraint system pins every wire except the one reviewed wire (main.challenge, two-valued)")
  import r1cs_wire_probe as probe  # noqa: E402  (development tool, imported late: the checks 1 to 7 do not need it)
  r1cs_path = Path(r1cs_path)
  system = probe.read_r1cs_file(r1cs_path)
  labels_per_wire = probe.read_every_label_of_every_wire_from_symbol_file(r1cs_path.with_suffix(".sym"))
  wire_of_label = {label: wire_number for wire_number, labels in labels_per_wire.items() for label in labels}
  expected_input_labels = ["main.scope", "main.challenge", "main.disclosure_agent_public_key_x", "main.disclosure_agent_public_key_y", "main.secret", "main.identifier_as_field_element",
                           "main.ephemeral_secret"] + [f"main.sibling_hashes[{level}]" for level in range(TREE_DEPTH)] + [f"main.leaf_index_bits[{level}]" for level in range(TREE_DEPTH)]
  expected_output_labels = ["main.list_root", "main.nickname", "main.box_ephemeral_public_key_x", "main.box_ephemeral_public_key_y", "main.box_masked_identifier"]
  missing_labels = [label for label in expected_input_labels + expected_output_labels if label not in wire_of_label]
  if missing_labels:
    raise AssertionError(f"these inputs or outputs have no wire (the optimiser removed them from the constraint system): {missing_labels}")
  if system.number_of_private_inputs != 3 + 2 * TREE_DEPTH:
    raise AssertionError(f"the constraint file declares {system.number_of_private_inputs} private inputs; the circuit source has {3 + 2 * TREE_DEPTH}")
  random_source = random.Random(RANDOM_SEED + 8)
  cases = [make_valid_case(random_source, index) for index in (0, 1, 4, 6, 20)]
  outcomes = run_witness_tool(wasm_path, [circuit_input_for_r5(case) for case in cases], return_all_wires=True)
  witnesses = []
  for case, outcome in zip(cases, outcomes):
    if outcome["ok"] is not True:
      raise AssertionError("the circuit refused an honest case in the structural check")
    witness = [int(value) for value in outcome["all_wires"]]
    unsatisfied = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, witness)
    if unsatisfied:
      raise AssertionError(f"the honest witness does not satisfy the parsed constraints (the parser or the circuit is wrong): constraints {unsatisfied[:5]}")
    witnesses.append(witness)
  per_witness = [probe.classify_every_wire_under_single_wire_changes(system, witness) for witness in witnesses]
  combined = {wire_number: probe.combine_the_kinds_of_one_wire_over_several_witnesses([classification[wire_number].kind for classification in per_witness])
              for wire_number in range(1, system.number_of_wires)}
  not_pinned = {wire_number: kind for wire_number, kind in combined.items() if kind != "pinned"}
  challenge_wire = wire_of_label[REVIEWED_WIRE_LABEL_THAT_IS_NOT_PINNED_TO_ONE_VALUE]
  if set(not_pinned) != {challenge_wire}:
    raise AssertionError("the wires that the constraints do not pin are not exactly the reviewed one (main.challenge): "
                         + json.dumps({str(wire): [labels_per_wire.get(wire), kind] for wire, kind in not_pinned.items()})[:1500])
  if not_pinned[challenge_wire] != "two_valued":
    raise AssertionError(f"main.challenge is not 'two_valued' but '{not_pinned[challenge_wire]}'")
  for witness, classification in zip(witnesses, per_witness):
    if classification[challenge_wire].the_other_value_that_keeps_the_system_satisfied_as_a_change != (-2 * witness[challenge_wire]) % P:
      raise AssertionError("the other value of main.challenge is not its sign-flipped value (change = -2 * challenge)")
  pinned_in_every_witness = sum(1 for wire_number in range(1, system.number_of_wires) if all(classification[wire_number].kind == "pinned" for classification in per_witness))
  print(f"      {system.number_of_wires - 1} wires probed with {len(witnesses)} honest witnesses: {pinned_in_every_witness} pinned in every witness, "
        f"{sum(1 for kind in combined.values() if kind == 'pinned') - pinned_in_every_witness} pinned in some only (value-dependent); exactly one wire is not pinned to a single value: "
        "main.challenge (two_valued, the other value is its sign-flipped self) -- the dummy square that keeps the public input in the proof")
  evidence["check_8"] = {"wires_probed": system.number_of_wires - 1, "pinned_in_every_witness": pinned_in_every_witness, "witnesses": len(witnesses),
                         "not_pinned_reviewed_allow_list": {REVIEWED_WIRE_LABEL_THAT_IS_NOT_PINNED_TO_ONE_VALUE: "two_valued"}}
  print("      PASS")


def main():
  check_count = 8
  random_source = random.Random(RANDOM_SEED)
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED, "written_by_gate": "gate_c5_1_r5_relation_oracle_against_the_sealed_identifier_circuit"}
  r5_definition = get_recipe_definition("sealed-identifier-for-disclosure-agent")
  r5_wasm, r5_zkey = locate_proving_artifact_paths(r5_definition)
  r5_verification_key = load_bundled_verification_key(r5_definition)
  valid_cases = run_the_circuit_checks_1_to_3(r5_wasm, random_source, evidence, check_count)

  print_check_banner(4, check_count, "a real R5 proof binds every public signal")
  honest_case = valid_cases[0]
  proof_and_signals = NodeSnarkjsGroth16ProverWorkerClient().generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(r5_wasm, r5_zkey), circuit_input_for_r5(honest_case))
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  true_signals = list(proof_and_signals.public_signals_as_decimal_strings)
  if [int(value) for value in true_signals] != relation_outputs_of_case(honest_case):
    raise AssertionError("the proof's public signals differ from the relation")
  if not verifier.verify_groth16_proof_given_in_snarkjs_json_form(r5_verification_key, proof_and_signals.proof_in_snarkjs_json_form, true_signals).proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise AssertionError("the genuine proof was not accepted by the Python verifier")
  for signal_index, signal_name in enumerate(SIGNAL_NAMES):
    changed = list(true_signals)
    changed[signal_index] = str((int(changed[signal_index]) + 1) % P)
    verdict = verifier.verify_groth16_proof_given_in_snarkjs_json_form(r5_verification_key, proof_and_signals.proof_in_snarkjs_json_form, changed)
    if verdict.proof_is_valid_for_this_verification_key_and_these_public_signals:
      raise AssertionError(f"the proof still verified after the public signal {signal_name} was changed")
  print(f"      the genuine proof verifies; changing each of the {len(SIGNAL_NAMES)} public signals by one makes it fail ({len(SIGNAL_NAMES)} of {len(SIGNAL_NAMES)})")
  evidence["signals_bound_by_the_proof"] = SIGNAL_NAMES
  print("      PASS")

  print_check_banner(5, check_count, "the relation oracle is itself checked against the library's functions, tree and circomlibjs")
  for sample in valid_cases[:100]:
    library_tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, sample["leaves"])
    if library_tree.root != sample["root"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the root")
    library_path = library_tree.authentication_path_for_leaf_index(sample["position"])
    if list(library_path.sibling_hashes_from_leaf_level_upwards) != sample["siblings"] or list(library_path.leaf_index_bits_from_leaf_level_upwards) != sample["bits"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the path")
    if convert_canonical_identifier_text_to_identifier_number(sample["identifier_text"]) != sample["identifier_number"]:
      raise AssertionError("the library's identifier number differs from the number this gate makes from the grammar")
    library_commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(sample["secret"]))
    if compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(library_commitment, sample["identifier_number"]) != sample["leaves"][sample["position"]]:
      raise AssertionError("the library's sealed entry differs from the relation's")
    library_box = compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(sample["identifier_number"], sample["disclosure_agent_public_key"], sample["ephemeral_secret"])
    library_signals = [sample["root"], compute_scoped_nickname(sample["scope"], sample["secret"]), library_box.ephemeral_public_key[0], library_box.ephemeral_public_key[1],
                       library_box.masked_identifier_number, sample["scope"], sample["challenge"], sample["disclosure_agent_public_key"][0], sample["disclosure_agent_public_key"][1]]
    if library_signals != relation_outputs_of_case(sample):
      raise AssertionError("the library's nickname and box differ from the relation's")
  pairs = sorted(set(EVERY_KEY_AND_EPHEMERAL_SECRET_PAIR_USED_BY_THE_RELATION))
  oracle_reply = run_oracle_tool({"command": "babyjub_multiply_points", "items": [{"point": [str(key[0]), str(key[1])], "scalar": str(scalar)} for key, scalar in pairs]})
  for (key, scalar), oracle_point in zip(pairs, oracle_reply["points"]):
    if multiply_baby_jubjub_point_by_unreduced_scalar(key, scalar) != (int(oracle_point[0]), int(oracle_point[1])):
      raise AssertionError("the library's curve multiplication differs from circomlibjs for a (key, r) pair that the relation used")
  print(f"      identifier numbers, sealed entries, boxes, nicknames, roots and paths of 100 samples equal the library's; the shared point of all {len(pairs)} (key, r) pairs used equals circomlibjs")
  evidence["key_and_ephemeral_secret_pairs_tied_to_circomlibjs"] = len(pairs)
  print("      PASS")

  print_check_banner(6, check_count, "the specification and the installed parameters agree with the circuit")
  if r5_verification_key["nPublic"] != len(SIGNAL_NAMES):
    raise AssertionError(f"the R5 verification key has {r5_verification_key['nPublic']} public signals; expected {len(SIGNAL_NAMES)}")
  if list(r5_definition.public_signal_order) != SIGNAL_NAMES:
    raise AssertionError(f"the recorded public signal order is {list(r5_definition.public_signal_order)}; the circuit gives {SIGNAL_NAMES}")
  if r5_definition.tree_depth != TREE_DEPTH:
    raise AssertionError("the recorded tree depth is not 20")
  record = json.loads((find_parameters_directory(r5_definition.parameters_directory_name) / "parameter_files_record.json").read_text(encoding="utf-8"))
  if record["circuit_name"] != r5_definition.circuit_name:
    raise AssertionError("the parameter record names another circuit")
  r1cs_info = subprocess.run(["node", "node_modules/snarkjs/build/cli.cjs", "r1cs", "info", str(PROJECT_ROOT / "build" / "circuits" / r5_definition.circuit_name / f"{r5_definition.circuit_name}.r1cs")],
                             capture_output=True, text=True, timeout=300, cwd=PROJECT_ROOT)
  if r1cs_info.returncode != 0 or f"# of Constraints: {record['constraint_count']}" not in r1cs_info.stdout + r1cs_info.stderr:
    raise AssertionError(f"snarkjs r1cs info does not report the {record['constraint_count']} constraints of the parameter record: {(r1cs_info.stdout + r1cs_info.stderr)[-300:]}")
  print(f"      verification key: {r5_verification_key['nPublic']} public signals; order {SIGNAL_NAMES}; depth 20; the parameter record says {record['constraint_count']} constraints and snarkjs agrees")
  evidence["constraint_count"] = record["constraint_count"]
  print("      PASS")

  print_check_banner(7, check_count, "negative controls")
  honest_signals = relation_outputs_of_case(honest_case)
  wrong_claim = list(honest_signals)
  wrong_claim[0] = (wrong_claim[0] + 1) % P
  if relation_holds_for_claim(wrong_claim, honest_signals):
    raise AssertionError("negative control failed: a claim differing in the root was reported as holding")
  print("      a claim that differs by one in the root is reported as failing")
  flipped_outcome = {"ok": True, "public_signals": list(true_signals)}
  flipped_outcome["public_signals"][4] = str((int(flipped_outcome["public_signals"][4]) + 1) % P)
  try:
    require_signals_equal("control", flipped_outcome, honest_signals)
  except AssertionError:
    print("      a circuit outcome with one signal changed by one is reported as a mismatch")
  else:
    raise AssertionError("negative control failed: a changed circuit outcome was reported as equal to the relation")
  print("      PASS")

  real_r1cs_path = PROJECT_ROOT / "build" / "circuits" / r5_definition.circuit_name / f"{r5_definition.circuit_name}.r1cs"
  run_the_structural_check_8_every_wire_is_pinned_except_the_reviewed_one(r5_wasm, real_r1cs_path, evidence, check_count)

  artifact_path = toolchain.write_evidence_json("phase_c5_1_r5_relation_oracle", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 5 R5 RELATION ORACLE (C5.1) CHECKS PASS ===")


if __name__ == "__main__":
  main()
