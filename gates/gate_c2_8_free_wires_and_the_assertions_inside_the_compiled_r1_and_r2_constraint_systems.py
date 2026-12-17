"""Phase 2 gate C2.8 FREE-WIRE PROBE AND THE ASSERTIONS INSIDE THE COMPILED CONSTRAINT SYSTEMS -- is every wire of the O2-compiled R1 and R2 pinned by the constraints, and does
the optimised constraint system still refuse what the circuit source refuses? (DECISIONS F15: the circuits are compiled with the optimiser at level O2, which rewrites the
constraints; "an optimiser could in principle drop a constraint".)
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`) and the circuits compiled (`make circuits`:
build/circuits/<name>/<name>.r1cs). No network. circom, snarkjs and node run under the project's guardrails or as short child processes.

The constraint files are read by tools/r1cs_wire_probe.py (written for this gate; the binary format and the arithmetic are documented there). Everything is cross-checked against snarkjs,
which is an independent implementation. The expectations below are written HERE, by hand, from the circuit source (circuits/shared/airs_scoped_nickname_from_list_membership.circom
and airs_list_membership_without_nickname.circom); none is copied from a tool's output.

Checks -- GATED vs REPORTED:
  1. the constraint files and the probe's reading of them: GATED -- the .r1cs that is probed has the SHA-256 recorded when the installed keys were made; the parsed numbers (constraints, wires,
     public outputs, public inputs, private inputs) equal the record and snarkjs's own `r1cs info`; 7 honest witnesses per circuit (random ones, secret 1 and l - 1, index bits all 0 and
     all 1) made by the INSTALLED witness calculator satisfy every parsed constraint, and snarkjs `wtns check` agrees on the written files; a witness with one wire changed is rejected by both.
  2. every wire is pinned: GATED -- for R1 and R2 the probe finds exactly ONE wire that the constraints do not pin to a single value: the public input `challenge`, which only the dummy
     square `challenge * challenge` constrains, so it is fixed up to its sign (the other value is -2 * challenge as a change). That is intended (it keeps the public input inside the
     proof; the verification key binds the input value itself) and is the whole reviewed allow-list; an unlisted wire, or the listed wire in another kind, fails. REPORTED: how many
     wires are pinned in every witness and how many only in some.
  3. snarkjs agrees with the probe's verdicts: GATED -- for 18 wires per circuit (outputs, public inputs, the secret, first and last siblings and index bits, random inner wires) the
     change by +1 breaks the system according to the probe and to snarkjs; `challenge` changed to its sign-flipped value is accepted by both, and by that value + 1 rejected by both.
  4. the probe has teeth: GATED -- on small circuits compiled with the same optimiser level and written to be under-constrained: an output assigned with `<--` and never constrained
     and an input nothing uses are reported as in_no_constraint, a value known only up to its sign as two_valued, a wire that is free only while another wire is 0 as free for ONE witness
     and pinned once a second witness is taken; a fully constrained circuit gives no finding; snarkjs accepts the change of the unconstrained output (cross-method) and rejects the change
     of the constrained one.
  5. dropping a constraint: GATED -- for each of the circuits' constraints, the probe is run as if that one constraint had not been compiled. Dropping any constraint that holds a public
     output wire or the `challenge` wire is seen. REPORTED, with its limit stated: how many of all constraints drops are seen (a dropped constraint is seen only when some wire is left
     without a pin; most constraints are one of several that pin their wires, so the probe is NOT a proof that nothing was dropped; checks 6 and 7 cover the assertion constraints).
  6. the bits are bits: GATED -- the 20 index bits and the 253 bits of the secret each have a constraint that makes them 0 or 1 (for the one bit that the optimiser replaced by a
     combination of other wires, the combination is looked for); negative control: a planted selector without a booleanity line is not found, the same circuit with the line is.
  7. the compiled constraints still refuse what the source refuses: GATED -- a "twin" of each circuit with the three assertion lines of the source removed (index bits are bits; the secret
     is not 0; the secret is at most l - 1) is compiled WITHOUT optimisation, so that its witness calculator gives a value for every signal. It makes full assignments for inputs that the
     installed calculator refuses (index bit 2 or p - 1; secret 0, l, l + 1, 2^253 - 1) and for valid ones. The O2 constraint system of the real circuit is evaluated on each assignment (the
     values are carried over by signal name): every valid one is satisfied, every forged one violates at least one constraint (for an index bit: a booleanity constraint of that very bit),
     and snarkjs agrees. Negative control: the O2 system of the twin itself accepts every forged assignment of its own calculator. REPORTED: which constraints are violated.

  8. the gate's own teeth: GATED -- a copy of each real system with ONE constraint removed (the booleanity constraint of index bit 7; the range-check constraint that forged secret l violates;
     the only constraint of the list root) makes the checks above fail: the shape search finds no booleanity constraint for that bit, the forged assignments of check 7 are accepted, and the
     probe reports the list root as in_no_constraint.

LIMITS (stated so that nobody reads more into this gate than it proves): the probe changes ONE wire at a time, so it does not find a circuit in which several wires can be changed together
consistently; a missing range check on a wire that other constraints pin looks "pinned"; and check 7 tests the three assertion families of R1/R2, not every definitional constraint.
An independent solver-based determinacy analysis (for example Ecne or Picus) and a human circuit review are planned before any use beyond development (DECISIONS F15, Phase 9).

Artifact: evidence/phase_c2_8_free_wire_probe_and_r1cs_assertions.json
Approximate runtime: 2-4 minutes.
"""
import json
import random
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import r1cs_wire_probe as probe  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition, locate_proving_artifact_paths  # noqa: E402

RANDOM_SEED = 20261220
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
TREE_DEPTH = 20
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_8"
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
WITNESS_CHECK_TOOL = PROJECT_ROOT / "tools" / "node_check_witness_files_against_an_r1cs.mjs"
SHARED_CIRCUITS_DIRECTORY = PROJECT_ROOT / "circuits" / "shared"
SHARED_SOURCE_NAME_WITH_THE_ASSERTIONS = "airs_scoped_nickname_from_list_membership.circom"
SHARED_SOURCE_NAME_OF_R2_THAT_INCLUDES_IT = "airs_list_membership_without_nickname.circom"
# The three assertion lines of the shared circuit source, exactly as written there. Each is removed (once) in the twins of check 7.
ASSERTION_LINES_OF_THE_SHARED_SOURCE = (
  "  secret_is_greater_than_l_minus_one.out === 0;\n",  # the secret is at most l - 1 (canonical)
  "  secret_is_zero.out === 0;\n",  # the secret is not 0
  "    leaf_index_bits[level] * (leaf_index_bits[level] - 1) === 0;\n",  # every index bit is 0 or 1
)
CHALLENGE_LABEL = "main.challenge"


class CircuitUnderTest(NamedTuple):
  short_name: str
  recipe_name: str
  parameters_directory_name: str
  circuit_name: str
  has_scope: bool
  number_of_public_signals: int
  record: Dict[str, Any]
  r1cs_path: Path
  installed_wasm_path: Path
  main_source_path: Path
  system: probe.R1csSystem
  labels_per_wire: Dict[int, List[str]]
  wire_of_label: Dict[str, int]


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def load_circuit_under_test(short_name: str, recipe_name: str, parameters_directory_name: str, has_scope: bool, number_of_public_signals: int) -> CircuitUnderTest:
  record = json.loads((PROJECT_ROOT / "parameters" / parameters_directory_name / "parameter_files_record.json").read_text())
  circuit_name = record["circuit_name"]
  build_directory = PROJECT_ROOT / "build" / "circuits" / circuit_name
  r1cs_path = build_directory / f"{circuit_name}.r1cs"
  require_that(r1cs_path.is_file(), f"the compiled constraint file of {short_name} is missing; run `make circuits`", str(r1cs_path))
  system = probe.read_r1cs_file(r1cs_path)
  labels_per_wire = probe.read_every_label_of_every_wire_from_symbol_file(build_directory / f"{circuit_name}.sym")
  wire_of_label = {label: wire_number for wire_number, labels in labels_per_wire.items() for label in labels}
  installed_wasm_path, _installed_proving_key_path = locate_proving_artifact_paths(get_recipe_definition(recipe_name))
  return CircuitUnderTest(short_name, recipe_name, parameters_directory_name, circuit_name, has_scope, number_of_public_signals, record, r1cs_path, Path(installed_wasm_path),
                          PROJECT_ROOT / record["main_source"], system, labels_per_wire, wire_of_label)


def make_circuit_input(random_source: random.Random, has_scope: bool, secret: Optional[int] = None, index_bits: Optional[Sequence[int]] = None) -> Dict[str, Any]:
  """The inputs of R1 or R2. The list root is an OUTPUT of the circuit, so any siblings do: the probe needs consistent wires, not a real list."""
  circuit_input: Dict[str, Any] = {
    "challenge": str(random_source.randrange(1, P)), "secret": str(random_source.randrange(1, L) if secret is None else secret),
    "sibling_hashes": [str(random_source.randrange(P)) for _ in range(TREE_DEPTH)],
    "leaf_index_bits": [str(random_source.randrange(2) if index_bits is None else index_bits[level]) for level in range(TREE_DEPTH)]}
  if has_scope:
    circuit_input["scope"] = str(random_source.randrange(P))
  return circuit_input


def run_the_witness_calculator(wasm_path: Path, circuit_inputs: Sequence[Dict[str, Any]], number_of_public_signals: int) -> List[Dict[str, Any]]:
  """One outcome per input: {"ok": True, "all_wires": [int, ...]} or {"ok": False, "error_message": text}."""
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": number_of_public_signals, "inputs": list(circuit_inputs), "return_all_wires": True}
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=900, cwd=PROJECT_ROOT)
  require_that(completed.returncode == 0, "the witness tool failed", completed.stderr[-600:])
  outcomes = json.loads(completed.stdout)["outcomes"]
  return [{"ok": True, "all_wires": [int(value) for value in outcome["all_wires"]]} if outcome["ok"] else {"ok": False, "error_message": outcome["error_message"]} for outcome in outcomes]


def ask_snarkjs_whether_witnesses_satisfy_the_constraint_file(r1cs_path: Path, witness_values_list: Sequence[Sequence[int]], file_stem: str) -> List[bool]:
  directory = SCRATCH_DIRECTORY / "witness_files"
  directory.mkdir(parents=True, exist_ok=True)
  paths = []
  for index, witness_values in enumerate(witness_values_list):
    path = directory / f"{file_stem}_{index:03d}.wtns"
    probe.write_witness_file(path, witness_values, P)
    paths.append(str(path))
  completed = subprocess.run(["node", str(WITNESS_CHECK_TOOL)], input=json.dumps({"r1cs_path": str(r1cs_path), "witness_paths": paths}), capture_output=True, text=True, timeout=900,
                             cwd=PROJECT_ROOT)
  require_that(completed.returncode == 0, "the snarkjs witness check tool failed", completed.stderr[-600:])
  results = json.loads(completed.stdout)["results"]
  require_that([result["witness_path"] for result in results] == paths, "the snarkjs witness check tool answered for other files than asked")
  return [result["snarkjs_says_the_witness_satisfies_every_constraint"] for result in results]


def read_the_numbers_that_snarkjs_reports_for_a_constraint_file(r1cs_path: Path, label: str) -> Dict[str, int]:
  result = toolchain.run_snarkjs_under_guardrails(["r1cs", "info", str(r1cs_path)], f"c2_8_r1cs_info_{label}")
  toolchain.raise_unless_guarded_run_succeeded(result, "snarkjs r1cs info")
  text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  numbers = {}
  for key, label_text in (("constraints", "# of Constraints:"), ("wires", "# of Wires:"), ("public_inputs", "# of Public Inputs:"), ("private_inputs", "# of Private Inputs:"),
                          ("outputs", "# of Outputs:")):
    match = re.search(re.escape(label_text) + r"\s*(\d+)", text)
    require_that(match is not None, f"snarkjs r1cs info did not report '{label_text}'", text[-400:])
    numbers[key] = int(match.group(1))
  return numbers


class Material:
  """What the checks share: the two circuits, and the honest witnesses made by the installed witness calculators."""

  def __init__(self) -> None:
    self.random_source = random.Random(RANDOM_SEED)
    self.circuits = [load_circuit_under_test("R1", "scoped-nickname-presentation", "r1-scoped-nickname-presentation", True, 4),
                     load_circuit_under_test("R2", "list-membership-property-proof", "r2-list-membership-property-proof", False, 2)]
    self.honest_inputs: Dict[str, List[Dict[str, Any]]] = {}
    self.honest_witnesses: Dict[str, List[List[int]]] = {}
    self.index_bit_constraint_numbers: Dict[str, Dict[int, int]] = {}  # filled by check 6, read by check 7 and 8
    self.assignments_of_check_7: Dict[str, Dict[str, List[int]]] = {}  # circuit -> case name -> full assignment for the REAL system; filled by check 7, read by check 8
    self.violated_constraints_of_check_7: Dict[str, Dict[str, List[int]]] = {}  # circuit -> case name -> violated constraint numbers of the real system


def build_shared_material() -> Material:
  """A function of its own so that the gate mutation tool can run the same checks (tools/mutation_checks_of_the_phase_2_gates.py)."""
  return Material()


def circuit_of(material: Material, short_name: str) -> CircuitUnderTest:
  return [circuit for circuit in material.circuits if circuit.short_name == short_name][0]


# ------------------------------------------------------------------------------------------------------------------ check 1
def check_1_the_constraint_files_and_the_probes_reading_of_them(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_1"] = {}
  for circuit in material.circuits:
    record = circuit.record
    require_that(toolchain.sha256_hex_of_file(circuit.r1cs_path) == record["r1cs_sha256"],
                 f"{circuit.short_name}: the constraint file that is probed is not the one the installed keys were made from (SHA-256 differs from the record)")
    system = circuit.system
    reported = read_the_numbers_that_snarkjs_reports_for_a_constraint_file(circuit.r1cs_path, circuit.short_name)
    parsed = {"constraints": len(system.constraints), "wires": system.number_of_wires, "public_inputs": system.number_of_public_inputs, "private_inputs": system.number_of_private_inputs,
              "outputs": system.number_of_public_outputs}
    require_that(parsed == reported, f"{circuit.short_name}: the probe's reading of the constraint file differs from snarkjs's", f"probe {parsed}, snarkjs {reported}")
    require_that(parsed["constraints"] == record["constraint_count"] and parsed["public_inputs"] == record["public_input_count"] and parsed["private_inputs"] == record["private_input_count"] and
                 parsed["outputs"] == record["output_count"], f"{circuit.short_name}: the parsed numbers differ from the parameter record", str(parsed))
    require_that(system.field_prime == P, f"{circuit.short_name}: the constraint file is not over the BN254 scalar field")

    random_source = material.random_source
    inputs = [make_circuit_input(random_source, circuit.has_scope) for _ in range(3)]
    inputs.append(make_circuit_input(random_source, circuit.has_scope, secret=1))
    inputs.append(make_circuit_input(random_source, circuit.has_scope, secret=L - 1))
    inputs.append(make_circuit_input(random_source, circuit.has_scope, index_bits=[0] * TREE_DEPTH))
    inputs.append(make_circuit_input(random_source, circuit.has_scope, index_bits=[1] * TREE_DEPTH))
    outcomes = run_the_witness_calculator(circuit.installed_wasm_path, inputs, circuit.number_of_public_signals)
    for index, outcome in enumerate(outcomes):
      require_that(outcome["ok"], f"{circuit.short_name}: the installed witness calculator refused honest input {index}", str(outcome))
      violated = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, outcome["all_wires"])
      require_that(not violated, f"{circuit.short_name}: honest witness {index} violates parsed constraints {violated[:5]} (the probe's reading is wrong, or the files do not belong together)")
    witnesses = [outcome["all_wires"] for outcome in outcomes]
    material.honest_inputs[circuit.short_name] = inputs
    material.honest_witnesses[circuit.short_name] = witnesses
    # cross-method: snarkjs on two honest files, and on a file with one inner wire changed
    changed = list(witnesses[0])
    inner_wire = system.number_of_wires // 2
    changed[inner_wire] = (changed[inner_wire] + 1) % P
    snarkjs_answers = ask_snarkjs_whether_witnesses_satisfy_the_constraint_file(circuit.r1cs_path, [witnesses[0], witnesses[3], changed], f"check1_{circuit.short_name}")
    require_that(snarkjs_answers == [True, True, False], f"{circuit.short_name}: snarkjs's verdicts on two honest witnesses and one changed witness are not [True, True, False]", str(snarkjs_answers))
    require_that(probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, changed) != [], f"{circuit.short_name}: the probe does not see the changed wire")
    evidence["check_1"][circuit.short_name] = dict(parsed, honest_witnesses=len(witnesses), r1cs_sha256=record["r1cs_sha256"])
    print(f"      {circuit.short_name}: {parsed['constraints']} constraints over {parsed['wires']} wires ({parsed['outputs']} public outputs, {parsed['public_inputs']} public inputs, "
          f"{parsed['private_inputs']} private inputs) -- the numbers equal the record and snarkjs's; the file has the SHA-256 of the one the installed keys were made from;")
    print(f"        {len(witnesses)} honest witnesses (installed calculator) satisfy every constraint; snarkjs agrees on two of them and rejects a copy with one wire changed")


# ------------------------------------------------------------------------------------------------------------------ check 2
def classify_over_all_honest_witnesses_of_a_system(system: probe.R1csSystem, witnesses: Sequence[Sequence[int]]) -> Tuple[Dict[int, str], List[Dict[int, probe.WireKindUnderSingleWireChanges]]]:
  per_witness = [probe.classify_every_wire_under_single_wire_changes(system, witness) for witness in witnesses]
  combined = {wire_number: probe.combine_the_kinds_of_one_wire_over_several_witnesses([classification[wire_number].kind for classification in per_witness])
              for wire_number in range(1, system.number_of_wires)}
  return combined, per_witness


def check_2_every_wire_is_pinned_except_the_reviewed_one(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_2"] = {}
  for circuit in material.circuits:
    witnesses = material.honest_witnesses[circuit.short_name]
    combined, per_witness = classify_over_all_honest_witnesses_of_a_system(circuit.system, witnesses)
    private_input_labels = ["main.secret"] + [f"main.sibling_hashes[{level}]" for level in range(TREE_DEPTH)] + [f"main.leaf_index_bits[{level}]" for level in range(TREE_DEPTH)]
    public_labels = ["main.list_root", CHALLENGE_LABEL] + (["main.nickname", "main.scope"] if circuit.has_scope else [])
    require_that(len(private_input_labels) == circuit.system.number_of_private_inputs, f"{circuit.short_name}: the circuit source declares {len(private_input_labels)} private inputs but the constraint file says {circuit.system.number_of_private_inputs}")
    missing_labels = [label for label in private_input_labels + public_labels if label not in circuit.wire_of_label]
    require_that(not missing_labels, f"{circuit.short_name}: these inputs/outputs have no wire (the optimiser removed them from the constraint system)", str(missing_labels))
    not_pinned = {wire_number: kind for wire_number, kind in combined.items() if kind != "pinned"}
    challenge_wire = circuit.wire_of_label[CHALLENGE_LABEL]
    require_that(set(not_pinned) == {challenge_wire}, f"{circuit.short_name}: the wires that the constraints do not pin are not exactly the reviewed one ({CHALLENGE_LABEL})",
                 json.dumps({str(wire): [circuit.labels_per_wire.get(wire), kind] for wire, kind in not_pinned.items()}))
    require_that(not_pinned[challenge_wire] == "two_valued", f"{circuit.short_name}: {CHALLENGE_LABEL} is not 'two_valued' but '{not_pinned[challenge_wire]}'")
    for witness, classification in zip(witnesses, per_witness):
      expected_other_change = (-2 * witness[challenge_wire]) % P
      require_that(classification[challenge_wire].the_other_value_that_keeps_the_system_satisfied_as_a_change == expected_other_change,
                   f"{circuit.short_name}: the other value of {CHALLENGE_LABEL} is not its sign-flipped value (change = -2 * challenge)")
    pinned_everywhere = sum(1 for classification_wire in range(1, circuit.system.number_of_wires)
                            if all(classification[classification_wire].kind == "pinned" for classification in per_witness))
    pinned_only_in_some = sum(1 for wire_number, kind in combined.items() if kind == "pinned") - pinned_everywhere
    evidence["check_2"][circuit.short_name] = {"wires_probed": circuit.system.number_of_wires - 1, "pinned_in_every_witness": pinned_everywhere, "pinned_only_in_some_witnesses": pinned_only_in_some,
                                               "not_pinned_reviewed_allow_list": {CHALLENGE_LABEL: "two_valued"}, "witnesses": len(witnesses)}
    print(f"      {circuit.short_name}: {circuit.system.number_of_wires - 1} wires probed with {len(witnesses)} honest witnesses: {pinned_everywhere} pinned in every witness, {pinned_only_in_some} pinned in some only (value-dependent);")
    print(f"        exactly one wire is not pinned to a single value: {CHALLENGE_LABEL} (two_valued, the other value is its sign-flipped self) -- the dummy square that keeps the public input in the proof")


# ------------------------------------------------------------------------------------------------------------------ check 3
def check_3_snarkjs_agrees_with_the_probe_on_changed_witnesses(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_3"] = {}
  for circuit in material.circuits:
    system = circuit.system
    witness = material.honest_witnesses[circuit.short_name][0]
    random_source = random.Random(RANDOM_SEED + 3)
    named_wires = [circuit.wire_of_label[label] for label in ("main.list_root", "main.secret", "main.sibling_hashes[0]", "main.sibling_hashes[19]", "main.leaf_index_bits[0]", "main.leaf_index_bits[19]")]
    if circuit.has_scope:
      named_wires += [circuit.wire_of_label["main.nickname"], circuit.wire_of_label["main.scope"]]
    challenge_wire = circuit.wire_of_label[CHALLENGE_LABEL]
    inner_wires = random_source.sample([wire_number for wire_number in range(1, system.number_of_wires) if wire_number not in named_wires and wire_number != challenge_wire], 18 - len(named_wires))
    tested_wires = named_wires + inner_wires
    changed_witnesses = []
    for wire_number in tested_wires:
      changed = list(witness)
      changed[wire_number] = (changed[wire_number] + 1) % P
      changed_witnesses.append(changed)
    other_value_change = (-2 * witness[challenge_wire]) % P
    for extra_change in (other_value_change, (other_value_change + 1) % P):
      changed = list(witness)
      changed[challenge_wire] = (changed[challenge_wire] + extra_change) % P
      changed_witnesses.append(changed)
    snarkjs_answers = ask_snarkjs_whether_witnesses_satisfy_the_constraint_file(circuit.r1cs_path, changed_witnesses, f"check3_{circuit.short_name}")
    probe_answers = [not probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, changed) for changed in changed_witnesses]
    expected = [False] * len(tested_wires) + [True, False]
    require_that(probe_answers == expected, f"{circuit.short_name}: the probe's verdicts on the changed witnesses are not the expected ones", json.dumps({"probe": probe_answers, "expected": expected}))
    require_that(snarkjs_answers == expected, f"{circuit.short_name}: snarkjs's verdicts on the changed witnesses are not the expected ones", json.dumps({"snarkjs": snarkjs_answers, "expected": expected}))
    evidence["check_3"][circuit.short_name] = {"wires_changed_by_one": len(tested_wires), "both_reject_each": True, "challenge_sign_flipped_accepted_by_both": True, "challenge_sign_flipped_plus_one_rejected_by_both": True}
    print(f"      {circuit.short_name}: {len(tested_wires)} wires changed by +1 (outputs, public inputs, secret, first and last siblings and index bits, {len(inner_wires)} random inner wires): probe and snarkjs reject every one;")
    print("        challenge changed to its sign-flipped value: accepted by both; to that value + 1: rejected by both")


# ------------------------------------------------------------------------------------------------------------------ check 4
PLANTED_CIRCUIT_SOURCES = {
  "planted_output_assigned_with_arrow_but_never_constrained": """pragma circom 2.0.0;
// PLANTED DEFECTS (gate C2.8 negative control): `<--` assigns without constraining; a PUBLIC input that no constraint uses (the case that the dummy square of R1 and R2 prevents);
// a private input that nothing uses (circom's optimiser removes it from the constraint system altogether: a finding that this gate records).
template PlantedOutputAssignedButNeverConstrained() {
  signal input public_input_that_nothing_uses;
  signal input private_input_that_nothing_uses;
  signal input input_known_only_up_to_its_sign;
  signal output output_assigned_but_never_constrained;
  signal output output_that_is_constrained;
  output_assigned_but_never_constrained <-- public_input_that_nothing_uses * 2 + private_input_that_nothing_uses;
  output_that_is_constrained <== input_known_only_up_to_its_sign * input_known_only_up_to_its_sign;
}
component main {public [public_input_that_nothing_uses]} = PlantedOutputAssignedButNeverConstrained();
""",
  "planted_wire_that_is_free_only_while_a_selector_is_zero": """pragma circom 2.0.0;
// A wire that is free for some witnesses and pinned for others: not a defect, and the probe must not report it once a witness with a non-zero selector is taken.
template PlantedWireThatIsFreeOnlyWhileASelectorIsZero() {
  signal input selector;
  signal input value;
  signal output product;
  product <== selector * value;
}
component main = PlantedWireThatIsFreeOnlyWhileASelectorIsZero();
""",
  "planted_control_every_wire_is_constrained": """pragma circom 2.0.0;
template PlantedControlEveryWireIsConstrained() {
  signal input first_factor;
  signal input second_factor;
  signal output result;
  result <== first_factor * second_factor + first_factor;
}
component main = PlantedControlEveryWireIsConstrained();
""",
  "planted_selector_without_a_booleanity_line": """pragma circom 2.0.0;
// PLANTED DEFECT: the selector is meant to be a bit but nothing says so.
template PlantedSelectorWithoutABooleanityLine() {
  signal input selector;
  signal input left;
  signal input right;
  signal output chosen;
  signal difference_times_selector;
  difference_times_selector <== (right - left) * selector;
  chosen <== left + difference_times_selector;
}
component main = PlantedSelectorWithoutABooleanityLine();
""",
  "planted_selector_with_a_booleanity_line": """pragma circom 2.0.0;
template PlantedSelectorWithABooleanityLine() {
  signal input selector;
  signal input left;
  signal input right;
  signal output chosen;
  selector * (selector - 1) === 0;
  signal difference_times_selector;
  difference_times_selector <== (right - left) * selector;
  chosen <== left + difference_times_selector;
}
component main = PlantedSelectorWithABooleanityLine();
""",
}


class CompiledPlantedCircuit(NamedTuple):
  name: str
  system: probe.R1csSystem
  labels_per_wire: Dict[int, List[str]]
  wire_of_label: Dict[str, int]
  r1cs_path: Path
  wasm_path: Path


def compile_a_planted_circuit(name: str) -> CompiledPlantedCircuit:
  directory = SCRATCH_DIRECTORY / "planted" / name
  shutil.rmtree(directory, ignore_errors=True)
  directory.mkdir(parents=True)
  source_path = directory / f"{name}.circom"
  source_path.write_text(PLANTED_CIRCUIT_SOURCES[name])
  compiled = toolchain.compile_circuit_with_circom2(source_path, directory / "compiled", name, extra_circom_flags=["--O2"])
  system = probe.read_r1cs_file(Path(compiled["r1cs_path"]))
  labels_per_wire = probe.read_every_label_of_every_wire_from_symbol_file(directory / "compiled" / f"{name}.sym")
  wire_of_label = {label: wire_number for wire_number, labels in labels_per_wire.items() for label in labels}
  return CompiledPlantedCircuit(name, system, labels_per_wire, wire_of_label, Path(compiled["r1cs_path"]), Path(compiled["wasm_path"]))


def witness_of_a_planted_circuit(planted: CompiledPlantedCircuit, circuit_input: Dict[str, Any]) -> List[int]:
  outcome = run_the_witness_calculator(planted.wasm_path, [circuit_input], 1)[0]
  require_that(outcome["ok"], f"{planted.name}: the witness calculator refused the input", str(outcome))
  return outcome["all_wires"]


def kinds_by_label_for_a_planted_circuit(planted: CompiledPlantedCircuit, witnesses: Sequence[Sequence[int]]) -> Dict[str, str]:
  combined, _ = classify_over_all_honest_witnesses_of_a_system(planted.system, witnesses)
  return {planted.labels_per_wire[wire_number][0]: kind for wire_number, kind in combined.items()}


def check_4_the_probe_has_teeth(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_4"] = {}
  # A: an output assigned with <-- and never constrained; an input nothing uses; a value known only up to its sign
  circuit_a = compile_a_planted_circuit("planted_output_assigned_with_arrow_but_never_constrained")
  witness_a = witness_of_a_planted_circuit(circuit_a, {"public_input_that_nothing_uses": "11", "private_input_that_nothing_uses": "13", "input_known_only_up_to_its_sign": "7"})
  kinds_a = kinds_by_label_for_a_planted_circuit(circuit_a, [witness_a])
  expected_a = {"main.output_assigned_but_never_constrained": "in_no_constraint", "main.output_that_is_constrained": "pinned", "main.public_input_that_nothing_uses": "in_no_constraint",
                "main.input_known_only_up_to_its_sign": "two_valued"}
  require_that(kinds_a == expected_a, "the probe's findings on the planted under-constrained circuit are not the expected ones", json.dumps({"found": kinds_a, "expected": expected_a}))
  # FINDING (recorded): circom's optimiser removes a private input that no constraint uses from the wire list (its label has no wire), so the probe cannot see it; the real circuits are
  # checked for this separately in check 2 (every one of their private inputs has a wire).
  require_that("main.private_input_that_nothing_uses" not in circuit_a.wire_of_label, "circom now keeps an unused private input as a wire: review the statement of this gate and of check 2")
  # cross-method: snarkjs accepts ANY change of the unconstrained output and rejects the change of the constrained one
  free_wire = circuit_a.wire_of_label["main.output_assigned_but_never_constrained"]
  constrained_wire = circuit_a.wire_of_label["main.output_that_is_constrained"]
  arbitrary_change = 123456789123456789
  changed_free = list(witness_a)
  changed_free[free_wire] = (changed_free[free_wire] + arbitrary_change) % P
  changed_constrained = list(witness_a)
  changed_constrained[constrained_wire] = (changed_constrained[constrained_wire] + 1) % P
  answers = ask_snarkjs_whether_witnesses_satisfy_the_constraint_file(circuit_a.r1cs_path, [witness_a, changed_free, changed_constrained], "check4_a")
  require_that(answers == [True, True, False], "snarkjs does not agree that the unconstrained output is free and the constrained one is not", str(answers))
  require_that(not probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(circuit_a.system, changed_free) and probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(circuit_a.system, changed_constrained),
               "the probe's own evaluation disagrees with snarkjs on the planted circuit")
  print("      planted circuit A: the output assigned with `<--` and the PUBLIC input nothing uses are in_no_constraint, the value known only up to its sign is two_valued, the constrained output is pinned;")
  print("        a PRIVATE input that nothing uses is removed by circom's optimiser from the constraint system (no wire): the probe cannot see it, so check 2 requires every private input of R1 and R2 to have a wire;")
  print("        snarkjs accepts an arbitrary change of the unconstrained output and rejects a change of the constrained one")

  # B: free only while a selector is zero -> one witness reports it, two witnesses do not
  circuit_b = compile_a_planted_circuit("planted_wire_that_is_free_only_while_a_selector_is_zero")
  witness_with_selector_zero = witness_of_a_planted_circuit(circuit_b, {"selector": "0", "value": "5"})
  witness_with_selector_three = witness_of_a_planted_circuit(circuit_b, {"selector": "3", "value": "5"})
  one_witness = kinds_by_label_for_a_planted_circuit(circuit_b, [witness_with_selector_zero])
  two_witnesses = kinds_by_label_for_a_planted_circuit(circuit_b, [witness_with_selector_zero, witness_with_selector_three])
  require_that(one_witness == {"main.product": "pinned", "main.selector": "pinned", "main.value": "free"}, "one witness with selector 0 must show 'value' as free", json.dumps(one_witness))
  require_that(two_witnesses == {"main.product": "pinned", "main.selector": "pinned", "main.value": "pinned"}, "two witnesses (selector 0 and 3) must show every wire as pinned", json.dumps(two_witnesses))
  print("      planted circuit B: a wire that is free while a selector is 0 is reported for one witness and pinned once a witness with a non-zero selector is added (value-dependent freedom is not a defect)")

  # C: control
  circuit_c = compile_a_planted_circuit("planted_control_every_wire_is_constrained")
  witness_c = witness_of_a_planted_circuit(circuit_c, {"first_factor": "5", "second_factor": "9"})
  kinds_c = kinds_by_label_for_a_planted_circuit(circuit_c, [witness_c])
  require_that(set(kinds_c.values()) == {"pinned"}, "a fully constrained circuit must give no finding", json.dumps(kinds_c))
  print(f"      planted circuit C (fully constrained control): {len(kinds_c)} wires, no finding")
  evidence["check_4"] = {"circuit_a_findings": kinds_a, "circuit_b_one_witness": one_witness, "circuit_b_two_witnesses": two_witnesses, "circuit_c_findings": kinds_c}


# ------------------------------------------------------------------------------------------------------------------ check 5
def check_5_what_the_probe_sees_when_one_constraint_is_dropped(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_5"] = {}
  for circuit in material.circuits:
    system = circuit.system
    witnesses = material.honest_witnesses[circuit.short_name]
    analyses = [probe.SingleWireChangeAnalysisOfOneWitness(system, witness) for witness in witnesses]
    baseline = {wire_number: probe.combine_the_kinds_of_one_wire_over_several_witnesses([analysis.kind_of_one_wire(wire_number).kind for analysis in analyses])
                for wire_number in range(1, system.number_of_wires)}
    seen_drops = []
    for constraint_number, (a_side, b_side, c_side) in enumerate(system.constraints):
      wires_in_the_constraint = (set(a_side) | set(b_side) | set(c_side)) - {probe.ONE_WIRE_NUMBER}
      for wire_number in wires_in_the_constraint:
        after = probe.combine_the_kinds_of_one_wire_over_several_witnesses([analysis.kind_of_one_wire(wire_number, constraint_number).kind for analysis in analyses])
        if after != baseline[wire_number]:
          seen_drops.append(constraint_number)
          break
    must_be_seen = set()
    must_be_seen_labels = ["main.list_root", CHALLENGE_LABEL] + (["main.nickname"] if circuit.has_scope else [])
    for label in must_be_seen_labels:
      wire_number = circuit.wire_of_label[label]
      constraints_of_the_wire = analyses[0].numbers_of_the_constraints_that_contain_the_wire(wire_number)
      require_that(len(constraints_of_the_wire) >= 1, f"{circuit.short_name}: {label} is in no constraint at all")
      must_be_seen.update(constraints_of_the_wire if len(constraints_of_the_wire) == 1 else [])
      if len(constraints_of_the_wire) > 1:
        raise AssertionError(f"{circuit.short_name}: {label} is in {len(constraints_of_the_wire)} constraints; this check expects exactly one defining constraint (update the expectation after review)")
    missed = sorted(must_be_seen - set(seen_drops))
    require_that(not missed, f"{circuit.short_name}: dropping the only constraint of a public output (or of challenge) is NOT seen by the probe", str(missed))
    evidence["check_5"][circuit.short_name] = {"constraints": len(system.constraints), "drops_seen_by_the_probe": len(seen_drops), "share_seen": round(len(seen_drops) / len(system.constraints), 4),
                                               "drops_that_must_be_seen_and_are": sorted(must_be_seen)}
    print(f"      {circuit.short_name}: dropping any one of {', '.join(must_be_seen_labels)}'s only constraint ({len(must_be_seen)} constraints) is seen; of ALL {len(system.constraints)} constraints a single drop is seen in "
          f"{len(seen_drops)} cases ({100.0 * len(seen_drops) / len(system.constraints):.1f}%) -- REPORTED: the probe is not a proof that no constraint was dropped (see checks 6 and 7 for the assertion constraints)")


# ------------------------------------------------------------------------------------------------------------------ check 6
def build_the_combination_that_the_optimiser_put_in_place_of_a_missing_secret_bit(circuit: CircuitUnderTest, missing_bit_index: int) -> probe.SparseLinearCombination:
  """The secret is the sum of 2^i * bit_i (i < 253). A bit without a wire of its own is that sum solved for it: bit_k = 2^-k * (secret - sum over the other bits of 2^i * bit_i)."""
  inverse_of_the_weight = pow(pow(2, missing_bit_index, P), -1, P)
  combination: probe.SparseLinearCombination = {circuit.wire_of_label["main.secret"]: inverse_of_the_weight}
  for bit_index in range(253):
    if bit_index == missing_bit_index:
      continue
    bit_wire = circuit.wire_of_label[f"main.derive_public_key.multiply_base8_by_secret.e[{bit_index}]"]
    combination[bit_wire] = (-pow(2, bit_index, P) * inverse_of_the_weight) % P
  return combination


def check_6_the_bits_are_bits(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_6"] = {}
  for circuit in material.circuits:
    system = circuit.system
    index_bit_constraints = {}
    for level in range(TREE_DEPTH):
      wire_number = circuit.wire_of_label[f"main.leaf_index_bits[{level}]"]
      found = probe.constraint_numbers_that_make_a_linear_combination_boolean(system, {wire_number: 1})
      require_that(len(found) == 1, f"{circuit.short_name}: index bit {level} does not have exactly one booleanity constraint", str(found))
      index_bit_constraints[level] = found[0]
    secret_bits_without_a_wire = [bit_index for bit_index in range(253) if f"main.derive_public_key.multiply_base8_by_secret.e[{bit_index}]" not in circuit.wire_of_label]
    require_that(len(secret_bits_without_a_wire) <= 1, f"{circuit.short_name}: more than one secret bit has no wire of its own ({secret_bits_without_a_wire}); extend this check", "")
    secret_bit_constraints = {}
    for bit_index in range(253):
      label = f"main.derive_public_key.multiply_base8_by_secret.e[{bit_index}]"
      target = {circuit.wire_of_label[label]: 1} if label in circuit.wire_of_label else build_the_combination_that_the_optimiser_put_in_place_of_a_missing_secret_bit(circuit, bit_index)
      found = probe.constraint_numbers_that_make_a_linear_combination_boolean(system, target)
      require_that(len(found) >= 1, f"{circuit.short_name}: secret bit {bit_index} has no booleanity constraint", f"(bit without a wire of its own: {bit_index in secret_bits_without_a_wire})")
      secret_bit_constraints[bit_index] = found[0]
    evidence["check_6"][circuit.short_name] = {"index_bits_with_a_constraint": TREE_DEPTH, "secret_bits_with_a_constraint": 253, "secret_bits_replaced_by_a_combination": secret_bits_without_a_wire,
                                               "index_bit_constraint_numbers": index_bit_constraints}
    material.index_bit_constraint_numbers[circuit.short_name] = index_bit_constraints
    print(f"      {circuit.short_name}: all {TREE_DEPTH} index bits and all 253 secret bits have a constraint that makes them 0 or 1"
          f"{' (secret bit ' + str(secret_bits_without_a_wire[0]) + ' was replaced by the optimiser with a combination of the others; the combination is the one that is constrained)' if secret_bits_without_a_wire else ''}")
  # negative control and positive control for the shape search
  without_line = compile_a_planted_circuit("planted_selector_without_a_booleanity_line")
  with_line = compile_a_planted_circuit("planted_selector_with_a_booleanity_line")
  found_without = probe.constraint_numbers_that_make_a_linear_combination_boolean(without_line.system, {without_line.wire_of_label["main.selector"]: 1})
  found_with = probe.constraint_numbers_that_make_a_linear_combination_boolean(with_line.system, {with_line.wire_of_label["main.selector"]: 1})
  require_that(found_without == [], "the shape search must NOT find a booleanity constraint for a selector that has none", str(found_without))
  require_that(len(found_with) == 1, "the shape search must find the booleanity constraint of the selector that has one", str(found_with))
  print("      planted selector without a booleanity line: not found (and the free-wire probe sees nothing wrong with it, which is why this check exists); the same circuit with the line: found")
  evidence["check_6"]["planted_selector_without_line_found"] = found_without
  evidence["check_6"]["planted_selector_with_line_found"] = found_with


# ------------------------------------------------------------------------------------------------------------------ check 7
class ForgedCase(NamedTuple):
  name: str
  is_valid: bool
  secret: Optional[int]
  index_bits: Optional[Sequence[int]]
  index_bit_level_that_is_not_a_bit: Optional[int]


FORGED_AND_VALID_CASES = [
  ForgedCase("valid_random", True, None, None, None),
  ForgedCase("valid_secret_1", True, 1, None, None),
  ForgedCase("valid_secret_l_minus_1", True, L - 1, None, None),
  ForgedCase("index_bit_2_at_level_0", False, None, [2] + [0] * (TREE_DEPTH - 1), 0),
  ForgedCase("index_bit_2_at_level_7", False, None, [0] * 7 + [2] + [0] * (TREE_DEPTH - 8), 7),
  ForgedCase("index_bit_p_minus_1_at_level_19", False, None, [0] * (TREE_DEPTH - 1) + [P - 1], 19),
  ForgedCase("secret_0", False, 0, None, None),
  ForgedCase("secret_l", False, L, None, None),
  ForgedCase("secret_l_plus_1", False, L + 1, None, None),
  ForgedCase("secret_2_to_the_253_minus_1", False, 2 ** 253 - 1, None, None),
]


def build_the_twin_without_the_assertion_lines(circuit: CircuitUnderTest, optimisation_flag: str) -> Dict[str, Any]:
  """Copies the circuit's main source and the shared sources into a scratch directory, removes the three assertion lines from the shared source (each must appear exactly once),
  and compiles the copy. The `include` of the main source finds the copy before the original (checked: the twin must have fewer constraints than the real circuit at O2)."""
  directory = SCRATCH_DIRECTORY / f"twin_{circuit.short_name}_{optimisation_flag.strip('-').lower()}"
  shutil.rmtree(directory, ignore_errors=True)
  directory.mkdir(parents=True)
  shared_text = (SHARED_CIRCUITS_DIRECTORY / SHARED_SOURCE_NAME_WITH_THE_ASSERTIONS).read_text()
  for assertion_line in ASSERTION_LINES_OF_THE_SHARED_SOURCE:
    require_that(shared_text.count(assertion_line) == 1, "an assertion line of the shared source is not there exactly once (the source changed? update this gate after review)", assertion_line.strip())
    shared_text = shared_text.replace(assertion_line, "  // TWIN: assertion line removed by gate C2.8\n")
  (directory / SHARED_SOURCE_NAME_WITH_THE_ASSERTIONS).write_text(shared_text)
  shutil.copy(SHARED_CIRCUITS_DIRECTORY / SHARED_SOURCE_NAME_OF_R2_THAT_INCLUDES_IT, directory / SHARED_SOURCE_NAME_OF_R2_THAT_INCLUDES_IT)
  twin_main_path = directory / "twin_main.circom"
  shutil.copy(circuit.main_source_path, twin_main_path)
  compiled = toolchain.compile_circuit_with_circom2(twin_main_path, directory / "compiled", f"twin_{circuit.short_name}_{optimisation_flag.strip('-')}", extra_circom_flags=[optimisation_flag])
  compiled["labels_per_wire"] = probe.read_every_label_of_every_wire_from_symbol_file(directory / "compiled" / "twin_main.sym")
  compiled["system"] = probe.read_r1cs_file(Path(compiled["r1cs_path"]))
  return compiled


def check_7_the_compiled_constraints_still_refuse_what_the_source_refuses(evidence: Dict[str, Any], material: Material) -> None:
  evidence["check_7"] = {}
  for circuit in material.circuits:
    random_source = random.Random(RANDOM_SEED + 7)
    inputs = [make_circuit_input(random_source, circuit.has_scope, secret=case.secret, index_bits=case.index_bits) for case in FORGED_AND_VALID_CASES]
    # the installed (real) witness calculator: valid inputs yes, forged inputs refused
    installed_outcomes = run_the_witness_calculator(circuit.installed_wasm_path, inputs, circuit.number_of_public_signals)
    for case, outcome in zip(FORGED_AND_VALID_CASES, installed_outcomes):
      require_that(outcome["ok"] == case.is_valid, f"{circuit.short_name}: the installed witness calculator {'refused a valid' if case.is_valid else 'accepted a forged'} input ({case.name})", str(outcome)[:200])
    # the twin compiled without optimisation: a value for every signal, for forged inputs too
    twin_o0 = build_the_twin_without_the_assertion_lines(circuit, "--O0")
    twin_o2 = build_the_twin_without_the_assertion_lines(circuit, "--O2")
    require_that(twin_o2["constraint_count"] < len(circuit.system.constraints),
                 f"{circuit.short_name}: the O2 twin does not have fewer constraints than the real circuit ({twin_o2['constraint_count']} against {len(circuit.system.constraints)}); the assertion lines may not have been removed")
    twin_o0_outcomes = run_the_witness_calculator(Path(twin_o0["wasm_path"]), inputs, circuit.number_of_public_signals)
    twin_o2_outcomes = run_the_witness_calculator(Path(twin_o2["wasm_path"]), inputs, circuit.number_of_public_signals)
    values_in_every_twin_label_form = twin_o0["labels_per_wire"]
    assignments, results = [], []
    for case, twin_o0_outcome, twin_o2_outcome in zip(FORGED_AND_VALID_CASES, twin_o0_outcomes, twin_o2_outcomes):
      require_that(twin_o0_outcome["ok"] and twin_o2_outcome["ok"], f"{circuit.short_name}: a twin (without the assertion lines) refused {case.name}", str((twin_o0_outcome, twin_o2_outcome))[:300])
      values_by_label = {label: twin_o0_outcome["all_wires"][wire_number] for wire_number, labels in values_in_every_twin_label_form.items() for label in labels}
      assignment = probe.build_a_full_assignment_for_a_system_from_values_given_by_signal_label(circuit.labels_per_wire, values_by_label, circuit.system.number_of_wires, P)
      assignments.append(assignment)
      violated = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(circuit.system, assignment)
      violated_in_the_twin = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(twin_o2["system"], twin_o2_outcome["all_wires"])
      if case.is_valid:
        require_that(not violated, f"{circuit.short_name}: the valid case {case.name} violates {violated[:5]} in the real O2 system (the label mapping or the twin is wrong)")
      else:
        require_that(len(violated) >= 1, f"{circuit.short_name}: the real O2 constraint system ACCEPTS the forged case {case.name}: the optimiser dropped what the source asserts")
        if case.index_bit_level_that_is_not_a_bit is not None:
          booleanity_constraint_of_that_bit = material.index_bit_constraint_numbers[circuit.short_name][case.index_bit_level_that_is_not_a_bit]
          require_that(violated == [booleanity_constraint_of_that_bit], f"{circuit.short_name}: {case.name} must violate exactly the booleanity constraint of that index bit",
                       f"violated {violated}, expected [{booleanity_constraint_of_that_bit}]")
      require_that(not violated_in_the_twin, f"{circuit.short_name}: the twin's own O2 system should accept its own calculator's assignment for {case.name} (it lacks the checks) but violates {violated_in_the_twin[:5]}")
      same_assignment_on_the_twin_o2_system = probe.build_a_full_assignment_for_a_system_from_values_given_by_signal_label(twin_o2["labels_per_wire"], values_by_label, twin_o2["system"].number_of_wires, P)
      violated_by_the_same_assignment_in_the_twin = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(twin_o2["system"], same_assignment_on_the_twin_o2_system)
      require_that(not violated_by_the_same_assignment_in_the_twin, f"{circuit.short_name}: the SAME assignment ({case.name}) that the real system refuses must be accepted by the system without the checks",
                   str(violated_by_the_same_assignment_in_the_twin[:5]))
      material.assignments_of_check_7.setdefault(circuit.short_name, {})[case.name] = assignment
      material.violated_constraints_of_check_7.setdefault(circuit.short_name, {})[case.name] = violated
      results.append({"case": case.name, "valid": case.is_valid, "violated_constraints_of_the_real_o2_system": violated,
                      "the_twin_without_the_checks_accepts_its_own_assignment": not violated_in_the_twin})
    answers = ask_snarkjs_whether_witnesses_satisfy_the_constraint_file(circuit.r1cs_path, assignments, f"check7_{circuit.short_name}")
    require_that(answers == [case.is_valid for case in FORGED_AND_VALID_CASES], f"{circuit.short_name}: snarkjs's verdicts on the assignments differ from the expected ones", json.dumps(answers))
    evidence["check_7"][circuit.short_name] = {"twin_o2_constraints": twin_o2["constraint_count"], "real_o2_constraints": len(circuit.system.constraints), "cases": results}
    forged = [result for result in results if not result["valid"]]
    print(f"      {circuit.short_name}: the twin without the 3 assertion lines has {twin_o2['constraint_count']} constraints at O2 (the real circuit {len(circuit.system.constraints)}); the installed calculator refuses all {len(forged)} forged inputs,")
    print(f"        the twin's calculator (no optimisation, a value for every signal) makes full assignments for them; the real O2 constraint system is satisfied by the {len(results) - len(forged)} valid ones and violates constraints for each forged one:")
    for result in forged:
      print(f"          {result['case']}: violates constraint(s) {result['violated_constraints_of_the_real_o2_system']}")
    print("        snarkjs agrees on all assignments; negative control: the O2 system of the twin (no checks) accepts every one of those same assignments")


# ------------------------------------------------------------------------------------------------------------------ check 8
def copy_of_a_system_without_one_constraint(system: probe.R1csSystem, number_of_the_constraint_to_leave_out: int) -> probe.R1csSystem:
  return system._replace(constraints=[constraint for constraint_number, constraint in enumerate(system.constraints) if constraint_number != number_of_the_constraint_to_leave_out])


def check_8_the_checks_above_fail_on_damaged_copies_of_the_real_systems(evidence: Dict[str, Any], material: Material) -> None:
  """The gate's own teeth against the REAL constraint systems: a copy of each system with ONE constraint removed (as if the optimiser had dropped it) must make the checks above fail."""
  evidence["check_8"] = {}
  for circuit in material.circuits:
    system = circuit.system
    results: Dict[str, Any] = {}
    # (a) the booleanity constraint of index bit 7 removed: the shape search (check 6) finds nothing for that bit, and the forged index bit 7 is accepted (check 7 would fail)
    constraint_of_index_bit_7 = material.index_bit_constraint_numbers[circuit.short_name][7]
    damaged = copy_of_a_system_without_one_constraint(system, constraint_of_index_bit_7)
    found_after_the_drop = probe.constraint_numbers_that_make_a_linear_combination_boolean(damaged, {circuit.wire_of_label["main.leaf_index_bits[7]"]: 1})
    require_that(found_after_the_drop == [], f"{circuit.short_name}: with the booleanity constraint of index bit 7 removed, check 6 must find none", str(found_after_the_drop))
    forged_bit = material.assignments_of_check_7[circuit.short_name]["index_bit_2_at_level_7"]
    require_that(probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(damaged, forged_bit) == [], f"{circuit.short_name}: with that constraint removed the forged index bit must be accepted (so that check 7 would fail)")
    results["index_bit_7_booleanity_constraint_removed"] = {"check_6_finds_it": bool(found_after_the_drop), "forged_index_bit_accepted_by_the_damaged_copy": True}
    # (b) the range-check constraint removed: the forged secret l is accepted
    violated_by_secret_l = material.violated_constraints_of_check_7[circuit.short_name]["secret_l"]
    require_that(len(violated_by_secret_l) == 1, f"{circuit.short_name}: the forged secret l must violate exactly one constraint for this check to name it", str(violated_by_secret_l))
    damaged = copy_of_a_system_without_one_constraint(system, violated_by_secret_l[0])
    forged_secret = material.assignments_of_check_7[circuit.short_name]["secret_l"]
    require_that(probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(damaged, forged_secret) == [], f"{circuit.short_name}: with the range-check constraint removed the forged secret l must be accepted (so that check 7 would fail)")
    results["range_check_constraint_removed"] = {"constraint_number": violated_by_secret_l[0], "forged_secret_l_accepted_by_the_damaged_copy": True}
    # (c) the only constraint that defines the list root removed: the probe (check 2) then finds the list root unpinned
    list_root_wire = circuit.wire_of_label["main.list_root"]
    analysis = probe.SingleWireChangeAnalysisOfOneWitness(system, material.honest_witnesses[circuit.short_name][0])
    constraints_of_the_list_root = analysis.numbers_of_the_constraints_that_contain_the_wire(list_root_wire)
    require_that(len(constraints_of_the_list_root) == 1, f"{circuit.short_name}: the list root is expected to be in exactly one constraint", str(constraints_of_the_list_root))
    kind_after_the_drop = analysis.kind_of_one_wire(list_root_wire, constraints_of_the_list_root[0]).kind
    require_that(kind_after_the_drop == "in_no_constraint", f"{circuit.short_name}: with the list root's constraint removed the probe must report the list root as in_no_constraint, not '{kind_after_the_drop}'")
    results["list_root_constraint_removed"] = {"constraint_number": constraints_of_the_list_root[0], "kind_of_the_list_root_afterwards": kind_after_the_drop}
    evidence["check_8"][circuit.short_name] = results
    print(f"      {circuit.short_name}: with one constraint removed from a copy of the real system -- the booleanity constraint of index bit 7 (no. {constraint_of_index_bit_7}), the range check (no. {violated_by_secret_l[0]}), the list root's (no. {constraints_of_the_list_root[0]}) -- "
          "the shape search finds no booleanity constraint for that bit, the forged assignments of check 7 are accepted, and the probe reports the list root as unconstrained")


CHECKS = [
  ("the constraint files and the probe's reading of them (cross-checked with snarkjs)", check_1_the_constraint_files_and_the_probes_reading_of_them),
  ("every wire is pinned by the constraints except the one reviewed wire", check_2_every_wire_is_pinned_except_the_reviewed_one),
  ("snarkjs agrees with the probe on changed witnesses", check_3_snarkjs_agrees_with_the_probe_on_changed_witnesses),
  ("the probe has teeth: planted under-constrained circuits are found", check_4_the_probe_has_teeth),
  ("what the probe sees when one constraint is dropped", check_5_what_the_probe_sees_when_one_constraint_is_dropped),
  ("the index bits and the secret bits are bits", check_6_the_bits_are_bits),
  ("the compiled constraints still refuse what the circuit source refuses (twins without the assertion lines)", check_7_the_compiled_constraints_still_refuse_what_the_source_refuses),
  ("the checks above fail on damaged copies of the real constraint systems (the gate's own teeth)", check_8_the_checks_above_fail_on_damaged_copies_of_the_real_systems),
]


def main():
  check_count = len(CHECKS)
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_8_free_wires_and_the_assertions_inside_the_compiled_r1_and_r2_constraint_systems", "random_seed": RANDOM_SEED}
  shutil.rmtree(SCRATCH_DIRECTORY, ignore_errors=True)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  material = build_shared_material()
  for index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(index, check_count, description)
    started = time.monotonic()
    check(evidence, material)
    print(f"      PASS ({time.monotonic() - started:.0f} s)")
  artifact_path = toolchain.write_evidence_json("phase_c2_8_free_wire_probe_and_r1cs_assertions", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 FREE-WIRE PROBE AND R1CS ASSERTION (C2.8) CHECKS PASS ===")


if __name__ == "__main__":
  main()
