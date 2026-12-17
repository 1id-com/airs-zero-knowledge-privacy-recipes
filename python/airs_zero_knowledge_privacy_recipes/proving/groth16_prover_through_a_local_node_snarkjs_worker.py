"""Groth16 proof generation for the Python reference implementation: a local Node.js worker running snarkjs (Phase A engine).

The private circuit input travels to the worker on its standard input only (never on the command line, never in the environment, never
in a file), the worker proves in memory, and errors are scrubbed of long numbers in the worker and again here. The caller never sees a
traceback that contains the request.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any, List, Mapping, Optional

from .proof_engine_interfaces import (CircuitArtifactPaths, Groth16ProofAndPublicSignals, Groth16ProofGenerationEngine, ProofGenerationRefused,
                                      ProverEngineUnavailable)

WORKER_SCRIPT_PATH = Path(__file__).resolve().parent / "node_worker" / "groth16_prover_worker_for_python.mjs"
ENVIRONMENT_VARIABLE_FOR_THE_NODE_EXECUTABLE = "AIRS_ZKPR_NODE_EXECUTABLE"
ENVIRONMENT_VARIABLE_FOR_THE_SNARKJS_PACKAGE_DIRECTORY = "AIRS_ZKPR_SNARKJS_PACKAGE_DIRECTORY"
MAXIMUM_CHARACTERS_OF_WORKER_TEXT_KEPT_IN_AN_ERROR = 300


def _scrub_long_numbers(text: str) -> str:
  return re.sub(r"[0-9a-fA-F]{16,}", "<hex>", re.sub(r"[0-9]{8,}", "<number>", text))[:MAXIMUM_CHARACTERS_OF_WORKER_TEXT_KEPT_IN_AN_ERROR]


def locate_snarkjs_package_directory() -> Path:
  explicit = os.environ.get(ENVIRONMENT_VARIABLE_FOR_THE_SNARKJS_PACKAGE_DIRECTORY)
  candidates = [Path(explicit)] if explicit else []
  here = Path(__file__).resolve()
  candidates += [parent / "node_modules" / "snarkjs" for parent in here.parents]  # development tree: climbs to <root>/node_modules
  candidates.append(Path.cwd() / "node_modules" / "snarkjs")
  for candidate in candidates:
    if (candidate / "main.js").is_file():
      return candidate
  raise ProverEngineUnavailable("snarkjs package not found: set " + ENVIRONMENT_VARIABLE_FOR_THE_SNARKJS_PACKAGE_DIRECTORY + " or run npm install")


class NodeSnarkjsGroth16ProverWorkerClient(Groth16ProofGenerationEngine):
  def __init__(self, node_executable: Optional[str] = None, snarkjs_package_directory: Optional[Path] = None,
               timeout_seconds: float = 900.0, maximum_node_heap_megabytes: int = 4096, single_thread: bool = False,
               extra_node_arguments: Optional[List[str]] = None, extra_environment_variables: Optional[Mapping[str, str]] = None,
               working_directory: Optional[Path] = None):
    self.node_executable = node_executable or os.environ.get(ENVIRONMENT_VARIABLE_FOR_THE_NODE_EXECUTABLE) or shutil.which("node")
    self.snarkjs_package_directory = snarkjs_package_directory
    self.timeout_seconds = timeout_seconds
    self.maximum_node_heap_megabytes = maximum_node_heap_megabytes
    self.single_thread = single_thread
    self.extra_node_arguments = list(extra_node_arguments or [])
    self.extra_environment_variables = dict(extra_environment_variables or {})
    self.working_directory = working_directory

  def generate_groth16_proof_from_circuit_input(
      self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input: Mapping[str, Any]) -> Groth16ProofAndPublicSignals:
    if not self.node_executable or not (os.path.isfile(self.node_executable) and os.access(self.node_executable, os.X_OK)):
      raise ProverEngineUnavailable(f"Node.js executable not found or not executable: {self.node_executable!r}")
    snarkjs_directory = self.snarkjs_package_directory or locate_snarkjs_package_directory()
    request_bytes = json.dumps({
      "snarkjs_package_directory": str(snarkjs_directory), "wasm_path": str(circuit_artifact_paths.compiled_witness_calculator_wasm_path),
      "zkey_path": str(circuit_artifact_paths.proving_key_zkey_path), "circuit_input": circuit_input, "single_thread": self.single_thread}).encode("utf-8")
    environment = dict(os.environ)
    environment.update(self.extra_environment_variables)
    command = [self.node_executable, f"--max-old-space-size={self.maximum_node_heap_megabytes}"] + self.extra_node_arguments + [str(WORKER_SCRIPT_PATH)]
    try:
      process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment,
                                 cwd=self.working_directory, start_new_session=True)
    except OSError as error:
      raise ProverEngineUnavailable(f"could not start Node.js: {type(error).__name__}") from None
    try:
      standard_output, standard_error = process.communicate(request_bytes, timeout=self.timeout_seconds)
    except subprocess.TimeoutExpired:
      os.killpg(process.pid, signal.SIGKILL)
      process.communicate()
      raise ProofGenerationRefused("worker_timed_out", f"the prover worker did not answer within {self.timeout_seconds} seconds and was killed") from None
    finally:
      if process.poll() is None:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    try:
      reply = json.loads(standard_output.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
      raise ProofGenerationRefused(
        "worker_crashed" if process.returncode else "worker_reply_not_understood",
        "the prover worker ended with exit code " + str(process.returncode) + "; its error output (scrubbed): "
        + _scrub_long_numbers(standard_error.decode("utf-8", "replace"))) from None
    if not (isinstance(reply, dict) and reply.get("ok") is True and process.returncode == 0):
      raise ProofGenerationRefused(str(reply.get("error_kind", "worker_reply_not_understood")) if isinstance(reply, dict) else "worker_reply_not_understood",
                                   _scrub_long_numbers(str(reply.get("error_message", "")) if isinstance(reply, dict) else ""))
    return Groth16ProofAndPublicSignals(reply["proof"], [str(value) for value in reply["public_signals"]])
