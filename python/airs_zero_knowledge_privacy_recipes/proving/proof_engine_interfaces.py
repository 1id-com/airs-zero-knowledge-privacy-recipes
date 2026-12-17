"""Our own small interfaces in front of every proof-system dependency (DECISIONS F13): the recipes talk only to these."""
from __future__ import annotations

import abc
from typing import Any, Mapping, NamedTuple, Optional, Sequence, Union


class Groth16ProofVerificationOutcome(NamedTuple):
  proof_is_valid_for_this_verification_key_and_these_public_signals: bool
  reason_for_rejection_or_none_when_valid: Optional[str]


class Groth16ProofVerificationEngine(abc.ABC):
  """Verifies one Groth16 proof on BN254 given in snarkjs JSON form. Must never raise for malformed input: it rejects with a reason."""

  @abc.abstractmethod
  def verify_groth16_proof_given_in_snarkjs_json_form(
      self, verification_key: Mapping[str, Any], proof: Mapping[str, Any],
      public_signals: Sequence[Union[str, int]]) -> Groth16ProofVerificationOutcome:
    raise NotImplementedError


class ProverEngineUnavailable(Exception):
  """The proving engine cannot run at all here (for example Node.js or snarkjs is not installed). The message never contains private inputs."""


class ProofGenerationRefused(Exception):
  """The engine ran but refused: bad request, missing circuit files, or no valid witness exists (a circuit assertion failed).

  error_kind is a short fixed word (request_not_valid_json, request_missing_field, circuit_file_not_found, witness_calculation_failed,
  proof_generation_failed, worker_timed_out, worker_crashed, worker_reply_not_understood); the message never contains private inputs.
  """

  def __init__(self, error_kind: str, safe_message: str):
    super().__init__(f"{error_kind}: {safe_message}")
    self.error_kind = error_kind
    self.safe_message = safe_message


class CircuitArtifactPaths(NamedTuple):
  compiled_witness_calculator_wasm_path: str
  proving_key_zkey_path: str


class Groth16ProofAndPublicSignals(NamedTuple):
  proof_in_snarkjs_json_form: Mapping[str, Any]
  public_signals_as_decimal_strings: Sequence[str]


class Groth16ProofGenerationEngine(abc.ABC):
  """Makes one Groth16 proof from a circuit's compiled artifacts and its input (public and private signals as decimal strings)."""

  @abc.abstractmethod
  def generate_groth16_proof_from_circuit_input(
      self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input: Mapping[str, Any]) -> Groth16ProofAndPublicSignals:
    raise NotImplementedError
