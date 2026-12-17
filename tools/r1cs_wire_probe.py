"""Development tool (NOT part of the released library): reads a compiled circuit's R1CS constraint file and asks, for every wire, whether the constraints pin its value.

Background (DECISIONS F15): the circuits are compiled with the optimiser at level O2, which rewrites the constraints. A defect in that step, or a circuit line written with `<--` instead of
`<==`, could leave a wire that no constraint pins, and a prover could then choose its value freely. This probe looks for exactly that, with exact arithmetic and no guessing.

What is computed (for ONE honest witness, a vector with one value per wire): a constraint is  (A . w) * (B . w) = (C . w)  where A, B, C are sums of wire values times coefficients.
Change ONE wire w by delta and leave every other wire alone. A constraint in which w has the coefficients a (in A), b (in B), c (in C) is still satisfied after the change exactly when
    delta * ( (a*B_value + b*A_value - c) + delta * a*b ) = 0          (because A_value * B_value = C_value before the change)
so, per constraint, the changes that keep it satisfied are:
    * a*b = 0 and a*B_value + b*A_value - c = 0 : EVERY delta (the constraint does not restrict w here, for example because w is multiplied by a wire whose value is 0);
    * a*b = 0 and that sum is not 0              : delta = 0 only (the constraint pins w);
    * a*b != 0                                   : delta = 0 or delta = -(a*B_value + b*A_value - c)/(a*b) (one other value: a square, a boolean, a sign).
The changes that keep ALL constraints that contain w satisfied are the intersection of these sets. The kind of a wire for this witness is therefore one of
    "in_no_constraint"   no constraint contains the wire at all (a public input or output that nothing uses is the typical case);
    "free"               every constraint that contains it lets every delta through (value-dependent: it is pinned for other witnesses unless it is a real defect);
    "two_valued"         exactly one other value keeps the system satisfied (a boolean, or a value known only up to sign);
    "pinned"             no change at all keeps the system satisfied: some constraint fixes the wire given all the other wires.

LIMITS (read before relying on this): it finds wires that are unconstrained or constrained only up to a sign or a choice of two values, and nothing more. It does NOT find a
missing booleanity or range check (a wire that is supposed to be 0 or 1 but is pinned by other constraints looks "pinned"), and it does NOT find a circuit in which several wires can be
changed TOGETHER consistently (that needs a solver such as Ecne or Picus; planned as an independent assurance item before any use beyond development). The booleanity of chosen wires
is checked separately by `find_wires_that_have_a_booleanity_constraint`.

Binary formats (iden3): .r1cs  = "r1cs", version u32, section count u32, then sections (type u32, size u64, data): 1 header [field size n8 u32, prime n8 bytes, number of wires u32,
public outputs u32, public inputs u32, private inputs u32, labels u64, constraints u32], 2 constraints [for each of A, B, C: term count u32, then (wire u32, coefficient n8 bytes)...];
.wtns = "wtns", version u32, section count u32, section 1 [n8 u32, prime n8 bytes, witness size u32], section 2 [the witness, n8 bytes per wire]. All integers little-endian.
If the parser were wrong, the honest witness would not satisfy the parsed system; the gate that uses this tool requires it to, and cross-checks with `snarkjs wtns check`.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

SparseLinearCombination = Dict[int, int]  # wire number -> coefficient (0 <= coefficient < field prime)
ONE_WIRE_NUMBER = 0  # wire 0 is the constant 1 in every circom constraint system


class R1csSystem(NamedTuple):
  field_prime: int
  number_of_wires: int
  number_of_public_outputs: int
  number_of_public_inputs: int
  number_of_private_inputs: int
  constraints: List[Tuple[SparseLinearCombination, SparseLinearCombination, SparseLinearCombination]]


class WireKindUnderSingleWireChanges(NamedTuple):
  kind: str  # "in_no_constraint" | "free" | "two_valued" | "pinned"
  the_other_value_that_keeps_the_system_satisfied_as_a_change: Optional[int]  # only for "two_valued": the value of delta (mod the field prime)


def read_r1cs_file(path: Path) -> R1csSystem:
  data = Path(path).read_bytes()
  if data[0:4] != b"r1cs":
    raise ValueError(f"{path} is not an r1cs file")
  version, section_count = struct.unpack_from("<II", data, 4)
  if version != 1:
    raise ValueError(f"unsupported r1cs version {version}")
  sections: Dict[int, Tuple[int, int]] = {}
  position = 12
  for _ in range(section_count):
    section_type, section_size = struct.unpack_from("<IQ", data, position)
    position += 12
    sections.setdefault(section_type, (position, section_size))
    position += section_size
  if position != len(data):
    raise ValueError("the r1cs file has bytes after its last section")
  header_start, _ = sections[1]
  coefficient_width = struct.unpack_from("<I", data, header_start)[0]
  prime = int.from_bytes(data[header_start + 4:header_start + 4 + coefficient_width], "little")
  number_of_wires, outputs, public_inputs, private_inputs = struct.unpack_from("<IIII", data, header_start + 4 + coefficient_width)
  _labels, number_of_constraints = struct.unpack_from("<QI", data, header_start + 4 + coefficient_width + 16)
  position, section_size = sections[2]
  section_end = position + section_size
  constraints = []

  def read_linear_combination() -> SparseLinearCombination:
    nonlocal position
    term_count = struct.unpack_from("<I", data, position)[0]
    position += 4
    combination: SparseLinearCombination = {}
    for _ in range(term_count):
      wire_number = struct.unpack_from("<I", data, position)[0]
      coefficient = int.from_bytes(data[position + 4:position + 4 + coefficient_width], "little")
      position += 4 + coefficient_width
      if wire_number in combination:
        raise ValueError("a wire appears twice in one linear combination")
      combination[wire_number] = coefficient
    return combination

  for _ in range(number_of_constraints):
    constraints.append((read_linear_combination(), read_linear_combination(), read_linear_combination()))
  if position != section_end:
    raise ValueError("the constraint section does not end where it should")
  return R1csSystem(prime, number_of_wires, outputs, public_inputs, private_inputs, constraints)


def write_witness_file(path: Path, witness_values: Sequence[int], field_prime: int) -> None:
  coefficient_width = 32
  header = struct.pack("<I", coefficient_width) + field_prime.to_bytes(coefficient_width, "little") + struct.pack("<I", len(witness_values))
  body = b"".join((value % field_prime).to_bytes(coefficient_width, "little") for value in witness_values)
  Path(path).write_bytes(b"wtns" + struct.pack("<II", 2, 2) + struct.pack("<IQ", 1, len(header)) + header + struct.pack("<IQ", 2, len(body)) + body)


def read_every_label_of_every_wire_from_symbol_file(path: Path) -> Dict[int, List[str]]:
  """The .sym file has one line per signal label: label number, wire number (-1 when the optimiser removed the signal), component number, name. Several labels can share one wire
  (an alias such as a component input that is just the outer signal); all of them are kept, in file order."""
  labels: Dict[int, List[str]] = {}
  for line in Path(path).read_text(encoding="utf-8").splitlines():
    parts = line.split(",", 3)
    if len(parts) != 4:
      continue
    wire_number = int(parts[1])
    if wire_number >= 0:
      labels.setdefault(wire_number, []).append(parts[3])
  return labels


def read_wire_names_from_symbol_file(path: Path) -> Dict[int, str]:
  """Only the first label of each wire (enough to print a name)."""
  return {wire_number: all_labels[0] for wire_number, all_labels in read_every_label_of_every_wire_from_symbol_file(path).items()}


def evaluate_linear_combination(combination: SparseLinearCombination, witness_values: Sequence[int], field_prime: int) -> int:
  return sum(coefficient * witness_values[wire_number] for wire_number, coefficient in combination.items()) % field_prime


def numbers_of_the_constraints_that_the_witness_does_not_satisfy(system: R1csSystem, witness_values: Sequence[int]) -> List[int]:
  if len(witness_values) != system.number_of_wires or witness_values[ONE_WIRE_NUMBER] != 1:
    raise ValueError("a witness has one value per wire and wire 0 is 1")
  prime = system.field_prime
  unsatisfied = []
  for constraint_number, (a_side, b_side, c_side) in enumerate(system.constraints):
    if evaluate_linear_combination(a_side, witness_values, prime) * evaluate_linear_combination(b_side, witness_values, prime) % prime != evaluate_linear_combination(c_side, witness_values, prime):
      unsatisfied.append(constraint_number)
  return unsatisfied


class SingleWireChangeAnalysisOfOneWitness:
  """Holds what is needed to ask, for one honest witness, what kind a wire is (optionally as if one constraint did not exist: used to ask what the probe would see if the optimiser
  had dropped that constraint). Building it costs one pass over the system; asking about one wire costs the number of constraints that contain it."""

  def __init__(self, system: R1csSystem, witness_values: Sequence[int]) -> None:
    if numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, witness_values):
      raise ValueError("the witness does not satisfy the system; the probe starts from an honest witness")
    self._system = system
    self._prime = system.field_prime
    self._values_of_the_a_and_b_sides: List[Tuple[int, int]] = []
    self._numbers_of_the_constraints_that_contain_each_wire: Dict[int, List[int]] = {wire_number: [] for wire_number in range(1, system.number_of_wires)}
    for constraint_number, (a_side, b_side, c_side) in enumerate(system.constraints):
      self._values_of_the_a_and_b_sides.append((evaluate_linear_combination(a_side, witness_values, self._prime), evaluate_linear_combination(b_side, witness_values, self._prime)))
      for wire_number in set(a_side) | set(b_side) | set(c_side):
        if wire_number != ONE_WIRE_NUMBER:
          self._numbers_of_the_constraints_that_contain_each_wire[wire_number].append(constraint_number)

  def numbers_of_the_constraints_that_contain_the_wire(self, wire_number: int) -> List[int]:
    return self._numbers_of_the_constraints_that_contain_each_wire[wire_number]

  def kind_of_one_wire(self, wire_number: int, number_of_a_constraint_to_leave_out: Optional[int] = None) -> WireKindUnderSingleWireChanges:
    prime = self._prime
    state: object = None  # None: no constraint yet; "all": every constraint so far lets every change through; an int: the one other change they all let through
    for constraint_number in self._numbers_of_the_constraints_that_contain_each_wire[wire_number]:
      if constraint_number == number_of_a_constraint_to_leave_out:
        continue
      a_side, b_side, c_side = self._system.constraints[constraint_number]
      a_value, b_value = self._values_of_the_a_and_b_sides[constraint_number]
      a_coefficient, b_coefficient, c_coefficient = a_side.get(wire_number, 0), b_side.get(wire_number, 0), c_side.get(wire_number, 0)
      product_of_the_a_and_b_coefficients = a_coefficient * b_coefficient % prime
      linear_term = (a_coefficient * b_value + b_coefficient * a_value - c_coefficient) % prime
      if product_of_the_a_and_b_coefficients == 0:
        if linear_term == 0:
          if state is None:
            state = "all"
          continue
        return WireKindUnderSingleWireChanges("pinned", None)
      other_change = (-linear_term * pow(product_of_the_a_and_b_coefficients, -1, prime)) % prime
      if other_change == 0:
        return WireKindUnderSingleWireChanges("pinned", None)
      if state is None or state == "all":
        state = other_change
      elif state != other_change:
        return WireKindUnderSingleWireChanges("pinned", None)
    if state is None:
      return WireKindUnderSingleWireChanges("in_no_constraint", None)
    if state == "all":
      return WireKindUnderSingleWireChanges("free", None)
    return WireKindUnderSingleWireChanges("two_valued", int(state))


def classify_every_wire_under_single_wire_changes(system: R1csSystem, witness_values: Sequence[int]) -> Dict[int, WireKindUnderSingleWireChanges]:
  """For ONE witness that satisfies the system (checked), the kind of every wire except the constant wire 0. See the module text for the arithmetic."""
  analysis = SingleWireChangeAnalysisOfOneWitness(system, witness_values)
  return {wire_number: analysis.kind_of_one_wire(wire_number) for wire_number in range(1, system.number_of_wires)}


def combine_the_kinds_of_one_wire_over_several_witnesses(kinds_per_witness: Sequence[str]) -> str:
  """A wire counts as pinned if ANY of the witnesses pinned it (value-dependent freedom, such as 'multiplied by a zero', is then not a defect). Otherwise the most specific kind that
  every witness agrees on is returned, and "mixed_not_pinned" when the witnesses show different non-pinned kinds."""
  if "pinned" in kinds_per_witness:
    return "pinned"
  distinct = set(kinds_per_witness)
  return distinct.pop() if len(distinct) == 1 else "mixed_not_pinned"


def find_wires_that_have_a_booleanity_constraint(system: R1csSystem) -> List[int]:
  """Wires w for which some constraint says that w is 0 or 1 and nothing else, in the shapes that a bit check has after the optimiser (k, m, n are non-zero constants):
       (k*w) * (m*w - m) = 0        and        (k*w) * (m*w) = n*w with n = k*m        (either side may be the A side or the B side).
  It is looked for by its SHAPE, so a different shape that means the same would be missed (and the gate then fails and says so; it never passes silently)."""
  prime = system.field_prime
  found = set()
  for a_side, b_side, c_side in system.constraints:
    for first, second in ((a_side, b_side), (b_side, a_side)):
      if len(first) != 1:
        continue
      (wire_number, k), = first.items()
      if wire_number == ONE_WIRE_NUMBER or k == 0:
        continue
      if not c_side and len(second) == 2 and wire_number in second and ONE_WIRE_NUMBER in second and second[wire_number] != 0 and (second[wire_number] + second[ONE_WIRE_NUMBER]) % prime == 0:
        found.add(wire_number)
      if len(second) == 1 and wire_number in second and len(c_side) == 1 and wire_number in c_side and c_side[wire_number] == k * second[wire_number] % prime:
        found.add(wire_number)
  return sorted(found)


def constraint_numbers_that_make_a_linear_combination_boolean(system: R1csSystem, target: SparseLinearCombination) -> List[int]:
  """Constraints of the shape  (k * X) * (m * (X - 1)) = 0  (either side first; k and m non-zero constants) for the given linear combination X (wire -> coefficient, wire 0 = constant term).
  This covers a bit that the optimiser kept as a wire (X = that wire) and a bit that it eliminated by substitution (X = the long combination that replaced it)."""
  prime = system.field_prime
  target_wires = {wire_number: coefficient for wire_number, coefficient in target.items() if wire_number != ONE_WIRE_NUMBER and coefficient != 0}
  if not target_wires:
    raise ValueError("a constant is not a bit to check")
  target_constant = target.get(ONE_WIRE_NUMBER, 0)
  anchor_wire = min(target_wires)
  matching = []
  for constraint_number, (a_side, b_side, c_side) in enumerate(system.constraints):
    if c_side:
      continue
    for first, second in ((a_side, b_side), (b_side, a_side)):
      if len(first.keys() - {ONE_WIRE_NUMBER}) != len(target_wires) or anchor_wire not in first or anchor_wire not in second:
        continue
      k = first[anchor_wire] * pow(target_wires[anchor_wire], -1, prime) % prime
      m = second[anchor_wire] * pow(target_wires[anchor_wire], -1, prime) % prime
      if k == 0 or m == 0:
        continue
      first_is_k_times_x = all(first.get(wire_number, 0) == k * coefficient % prime for wire_number, coefficient in target_wires.items()) and first.get(ONE_WIRE_NUMBER, 0) == k * target_constant % prime
      second_is_m_times_x_minus_one = (all(second.get(wire_number, 0) == m * coefficient % prime for wire_number, coefficient in target_wires.items()) and
                                       len(second.keys() - {ONE_WIRE_NUMBER}) == len(target_wires) and second.get(ONE_WIRE_NUMBER, 0) == m * (target_constant - 1) % prime)
      if first_is_k_times_x and second_is_m_times_x_minus_one:
        matching.append(constraint_number)
        break
  return matching


def build_a_full_assignment_for_a_system_from_values_given_by_signal_label(
    labels_of_each_wire_of_the_system: Dict[int, List[str]], values_by_signal_label: Dict[str, int], number_of_wires: int, field_prime: int) -> List[int]:
  """The values of the signals come from ANOTHER compilation of the same circuit (a "twin" compiled without optimisation, so that every signal has a value); the system's own wires
  are filled by signal label. Every wire must get a value, and all labels of one wire that the twin knows must agree: otherwise the mapping is wrong and nothing is concluded."""
  assignment = [0] * number_of_wires
  assignment[ONE_WIRE_NUMBER] = 1
  for wire_number in range(1, number_of_wires):
    known_values = {values_by_signal_label[label] % field_prime for label in labels_of_each_wire_of_the_system.get(wire_number, []) if label in values_by_signal_label}
    if len(known_values) != 1:
      raise ValueError(f"wire {wire_number} (labels {labels_of_each_wire_of_the_system.get(wire_number)}) gets {len(known_values)} different values from the twin; the label mapping cannot be used")
    assignment[wire_number] = known_values.pop()
  return assignment
