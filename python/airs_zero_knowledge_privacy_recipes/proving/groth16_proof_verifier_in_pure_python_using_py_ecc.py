"""Groth16 verifier for BN254 in pure Python on py_ecc: the verification engine of the Python reference implementation.

Strictness (each rule is a deliberate refusal, tested in gate P-1.4): protocol and curve names must be exactly groth16/bn128;
every coordinate and every public signal must be canonical (below the field modulus / the group order, never silently reduced);
proof points must be finite and on their curve; G2 points (proof B and the verification key's beta, gamma, delta) must lie in the
prime-order subgroup; the public signal count must equal nPublic and IC must have nPublic + 1 entries.
Check performed: e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1 with vk_x = IC[0] + sum(public_i * IC[i+1]).
"""
from __future__ import annotations

from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union

from py_ecc.optimized_bn128 import (FQ, FQ2, FQ12, Z2, add, b, b2, curve_order, field_modulus, final_exponentiate, is_on_curve,
                                    multiply, neg, normalize)
from py_ecc.optimized_bn128.optimized_pairing import pairing

from .proof_engine_interfaces import Groth16ProofVerificationEngine, Groth16ProofVerificationOutcome


class _RejectedInput(Exception):
  """Internal: carries the human readable reason for rejecting malformed or non-canonical input."""


def _parse_canonical_integer_below(value: Union[str, int], exclusive_upper_bound: int, description: str) -> int:
  if isinstance(value, bool) or not isinstance(value, (str, int)):
    raise _RejectedInput(f"{description} is not a decimal string or integer")
  if isinstance(value, str):
    if not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0"):
      raise _RejectedInput(f"{description} is not a canonical decimal number")
    value = int(value)
  if not (0 <= value < exclusive_upper_bound):
    raise _RejectedInput(f"{description} is out of range (not canonical)")
  return value


def _parse_finite_g1_point(json_point: Any, description: str):
  if not (isinstance(json_point, (list, tuple)) and len(json_point) == 3):
    raise _RejectedInput(f"{description} is not a 3-element projective point")
  x = _parse_canonical_integer_below(json_point[0], field_modulus, f"{description}.x")
  y = _parse_canonical_integer_below(json_point[1], field_modulus, f"{description}.y")
  z = _parse_canonical_integer_below(json_point[2], field_modulus, f"{description}.z")
  if z != 1:
    raise _RejectedInput(f"{description} is the point at infinity or not in affine form with z = 1")
  point = (FQ(x), FQ(y), FQ.one())
  if not is_on_curve(point, b):
    raise _RejectedInput(f"{description} is not on the G1 curve")
  return point


def _parse_finite_g2_point_in_prime_order_subgroup(json_point: Any, description: str):
  if not (isinstance(json_point, (list, tuple)) and len(json_point) == 3
          and all(isinstance(pair, (list, tuple)) and len(pair) == 2 for pair in json_point)):
    raise _RejectedInput(f"{description} is not a 3-element projective G2 point of Fq2 pairs")
  numbers = [[_parse_canonical_integer_below(item, field_modulus, f"{description}[{i}][{j}]") for j, item in enumerate(pair)]
             for i, pair in enumerate(json_point)]
  if not (numbers[2] == [1, 0]):
    raise _RejectedInput(f"{description} is the point at infinity or not in affine form with z = 1")
  point = (FQ2(numbers[0]), FQ2(numbers[1]), FQ2.one())
  if not is_on_curve(point, b2):
    raise _RejectedInput(f"{description} is not on the G2 twist curve")
  if not (multiply(point, curve_order)[2] == FQ2.zero()):
    raise _RejectedInput(f"{description} is on the twist curve but not in the prime-order subgroup")
  return point


class PurePythonGroth16ProofVerifierUsingPyEcc(Groth16ProofVerificationEngine):
  def verify_groth16_proof_given_in_snarkjs_json_form(
      self, verification_key: Mapping[str, Any], proof: Mapping[str, Any],
      public_signals: Sequence[Union[str, int]]) -> Groth16ProofVerificationOutcome:
    try:
      return self._verify_or_raise_rejection(verification_key, proof, public_signals)
    except _RejectedInput as rejection:
      return Groth16ProofVerificationOutcome(False, str(rejection))
    except (KeyError, TypeError, ValueError, AttributeError) as malformed:
      return Groth16ProofVerificationOutcome(False, f"malformed input: {type(malformed).__name__}: {malformed}")

  def _verify_or_raise_rejection(self, verification_key, proof, public_signals) -> Groth16ProofVerificationOutcome:
    if not (isinstance(verification_key, Mapping) and isinstance(proof, Mapping)):
      raise _RejectedInput("verification key and proof must be JSON objects")
    for document, document_name in ((verification_key, "verification key"), (proof, "proof")):
      if not (document.get("protocol") == "groth16" and document.get("curve") == "bn128"):
        raise _RejectedInput(f"{document_name} is not protocol groth16 on curve bn128")
    if not isinstance(public_signals, (list, tuple)):
      raise _RejectedInput("public signals must be a list")
    number_of_public_signals = verification_key["nPublic"]
    if not (isinstance(number_of_public_signals, int) and number_of_public_signals == len(public_signals)):
      raise _RejectedInput("the number of public signals differs from nPublic of the verification key")
    input_commitment_points_json = verification_key["IC"]
    if not (isinstance(input_commitment_points_json, list) and len(input_commitment_points_json) == number_of_public_signals + 1):
      raise _RejectedInput("IC must have nPublic + 1 entries")
    parsed_public_signals = [
      _parse_canonical_integer_below(signal, curve_order, f"public signal {index}") for index, signal in enumerate(public_signals)]
    alpha_in_g1 = _parse_finite_g1_point(verification_key["vk_alpha_1"], "vk_alpha_1")
    beta_in_g2 = _parse_finite_g2_point_in_prime_order_subgroup(verification_key["vk_beta_2"], "vk_beta_2")
    gamma_in_g2 = _parse_finite_g2_point_in_prime_order_subgroup(verification_key["vk_gamma_2"], "vk_gamma_2")
    delta_in_g2 = _parse_finite_g2_point_in_prime_order_subgroup(verification_key["vk_delta_2"], "vk_delta_2")
    input_commitment_points = [
      _parse_finite_g1_point(point_json, f"IC[{index}]") for index, point_json in enumerate(input_commitment_points_json)]
    proof_a = _parse_finite_g1_point(proof["pi_a"], "pi_a")
    proof_b = _parse_finite_g2_point_in_prime_order_subgroup(proof["pi_b"], "pi_b")
    proof_c = _parse_finite_g1_point(proof["pi_c"], "pi_c")

    public_input_accumulator = input_commitment_points[0]
    for signal_value, commitment_point in zip(parsed_public_signals, input_commitment_points[1:]):
      if signal_value:
        public_input_accumulator = add(public_input_accumulator, multiply(commitment_point, signal_value))

    product_of_miller_loops = FQ12.one()
    for point_in_g2, point_in_g1 in (
        (proof_b, neg(proof_a)), (beta_in_g2, alpha_in_g1), (gamma_in_g2, public_input_accumulator), (delta_in_g2, proof_c)):
      product_of_miller_loops = product_of_miller_loops * pairing(point_in_g2, point_in_g1, final_exponentiate=False)
    if not (final_exponentiate(product_of_miller_loops) == FQ12.one()):
      return Groth16ProofVerificationOutcome(False, "the pairing equation does not hold")
    return Groth16ProofVerificationOutcome(True, None)
