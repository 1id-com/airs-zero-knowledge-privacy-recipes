"""Development tool (NOT released): the Python side of the Node session that the Phase 7 gates (C7.3 to C7.7) use to drive the PUBLIC functions and classes of the JavaScript recipes (R11 to R15) in
sequences with state (a ballot box, a mint, a log, a registrar). The server is `tools/node_session_server_that_lets_the_phase_7_gates_drive_the_javascript_recipes_one_call_at_a_time.mjs`; its
header describes the requests. This file contains no cryptography and no recipe logic.

  with NodeSessionDrivingTheJavascriptRecipes({"r11": "recipes/r11-secret-ballot/javascript/secret_ballot.mjs"}) as session:
    dealing = session.call("r11", "deal_the_tally_key_to_the_authorities", options={...})          # a plain value or a JavascriptReference
    box = session.new("r11", "BallotBox", options={...})
    verdict = session.method(box, "accept_a_ballot", options={...})
    scalar = session.get(share_reference, "share_scalar")                                           # a BigInt arrives as a Python int

Values going to JavaScript: a Python int is a JSON number (a Number in JavaScript; at most 2**53 - 1), a float with a fraction is a Number (a whole-valued float is refused), `AsBigInt(n)` is a BigInt, `AsDoubleNumber(n)` is the Number that `JSON.parse` makes of n (possibly above 2**53 - 1), bytes are a Buffer, a JavascriptReference is the object it names, `UNDEFINED` is
undefined, `AsMap(dict)` is a Map, `AsSet(list)` is a Set, lists and dicts are copied. An object result that must stay in Node (so that it can be handed back unchanged) is requested with
`keep_the_object_result_in_node_and_return_its_reference=True`. Values coming back: a BigInt is an int, a Buffer is bytes, a class instance is a JavascriptReference, undefined is None, a Map is a dict, a Set is a set.
A refusal of a recipe (an exception thrown in JavaScript) is raised here as JavascriptCallRefused with the error name and the reason code of the recipe, so a gate can compare it with the Python
exception of the same call.
"""
from __future__ import annotations

import json
import math
import os
import selectors
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_PATH = PROJECT_ROOT / "tools" / "node_session_server_that_lets_the_phase_7_gates_drive_the_javascript_recipes_one_call_at_a_time.mjs"
THREAD_CAP_PRELOAD_SCRIPT = PROJECT_ROOT / "tools" / "node_cap_threads.mjs"
LARGEST_INTEGER_THAT_A_JAVASCRIPT_NUMBER_HOLDS_EXACTLY = 2 ** 53 - 1


class AsBigInt(NamedTuple):
  """A Python integer that JavaScript receives as a BigInt (scalars, field elements, share values)."""
  value: int


class AsDoubleNumber(NamedTuple):
  """A Python integer that JavaScript receives as a Number even when it is above 2**53 - 1: the nearest double, which is what `JSON.parse` makes of the same digits (a program that reads JSON from the
  network meets exactly this). A plain Python int above that limit is refused by the encoder, so that a Number and a BigInt cannot be mixed up unnoticed; this wrapper is the explicit way to test what a
  recipe does with a number that a JavaScript program could not keep exactly."""
  value: int


class AsMap(NamedTuple):
  """A Python dict that JavaScript receives as a Map (the group information of FROST holds one)."""
  entries: Dict[Any, Any]


class AsSet(NamedTuple):
  """A Python list that JavaScript receives as a Set."""
  items: List[Any]


class _Undefined:
  def __repr__(self) -> str:
    return "UNDEFINED"


UNDEFINED = _Undefined()


class JavascriptReference(NamedTuple):
  """An object that stays in the Node process (a class instance: a box, a registry, a key share). Pass it back to JavaScript as an argument, call its methods, read its properties."""
  reference_number: int
  class_name: str


class JavascriptCallRefused(Exception):
  """The JavaScript side threw: `error_name` is the name of the error class (for example SecretBallotRefused), `reason_code` the recipe's reason code when it has one."""

  def __init__(self, error_name: str, reason_code: Optional[str], message: str) -> None:
    super().__init__(f"{error_name}: {reason_code}: {message}" if reason_code else f"{error_name}: {message}")
    self.error_name = error_name
    self.reason_code = reason_code
    self.message = message


def _encode_a_value_for_javascript(value: Any) -> Any:
  if value is UNDEFINED:
    return {"$undefined": True}
  if value is None or isinstance(value, (str, bool)):
    return value
  if isinstance(value, AsBigInt):
    return {"$bigint": str(value.value)}
  if isinstance(value, AsDoubleNumber):
    return float(value.value)  # json.dumps writes it as digits with ".0" or an exponent, and JSON.parse in the Node process reads it as the nearest double
  if isinstance(value, int):
    if abs(value) > LARGEST_INTEGER_THAT_A_JAVASCRIPT_NUMBER_HOLDS_EXACTLY:
      raise ValueError("an integer above 2**53 - 1 must be wrapped in AsBigInt")
    return value
  if isinstance(value, float):
    # a number with a fraction is the same Number in both languages; a whole-valued float is refused because JSON.parse cannot tell it from an integer (a gate that means an integer sends an int)
    if not math.isfinite(value) or value == int(value):
      raise ValueError("a float sent to JavaScript must be finite and have a fraction; a whole number is sent as an int, AsBigInt or AsDoubleNumber")
    return value
  if isinstance(value, (bytes, bytearray)):
    return {"$hex": bytes(value).hex()}
  if isinstance(value, JavascriptReference):
    return {"$reference": value.reference_number}
  if isinstance(value, AsMap):
    return {"$map": [[_encode_a_value_for_javascript(key), _encode_a_value_for_javascript(item)] for key, item in value.entries.items()]}
  if isinstance(value, AsSet):
    return {"$set": [_encode_a_value_for_javascript(item) for item in value.items]}
  if isinstance(value, (list, tuple)):
    return [_encode_a_value_for_javascript(item) for item in value]
  if isinstance(value, dict):
    if not all(isinstance(key, str) for key in value):
      raise ValueError("the keys of an object sent to JavaScript are texts")
    return {key: _encode_a_value_for_javascript(item) for key, item in value.items()}
  raise ValueError(f"a value of type {type(value).__name__} cannot be sent to JavaScript")


def _decode_a_value_from_javascript(value: Any) -> Any:
  if isinstance(value, list):
    return [_decode_a_value_from_javascript(item) for item in value]
  if isinstance(value, dict):
    keys = set(value)
    if keys == {"$bigint"}:
      return int(value["$bigint"])
    if keys == {"$hex"}:
      return bytes.fromhex(value["$hex"])
    if keys == {"$undefined"}:
      return None
    if keys == {"$reference", "$class"}:
      return JavascriptReference(int(value["$reference"]), str(value["$class"]))
    if keys == {"$map"}:
      return {_make_a_hashable_key(_decode_a_value_from_javascript(key)): _decode_a_value_from_javascript(item) for key, item in value["$map"]}
    if keys == {"$set"}:
      return {_make_a_hashable_key(_decode_a_value_from_javascript(item)) for item in value["$set"]}
    return {key: _decode_a_value_from_javascript(item) for key, item in value.items()}
  return value


def _make_a_hashable_key(value: Any) -> Any:
  return tuple(_make_a_hashable_key(item) for item in value) if isinstance(value, list) else value


class NodeSessionDrivingTheJavascriptRecipes:
  def __init__(self, module_paths_by_alias: Dict[str, str], timeout_seconds_for_one_request: float = 1200.0, node_executable: str = "node", maximum_worker_threads_for_proving: int = 6) -> None:
    self._timeout_seconds_for_one_request = timeout_seconds_for_one_request
    self._standard_error_file = tempfile.TemporaryFile(mode="w+b")
    # The same guardrails as every other Node process of this project's tools (tools/dev_toolchain.py): the thread cap preload (snarkjs would otherwise start 64 worker threads on this shared machine)
    # and a heap limit. The proofs of R3 are made and checked inside this process.
    environment = dict(os.environ)
    environment["AZPR_MAX_WORKER_THREADS"] = str(maximum_worker_threads_for_proving)
    self._process = subprocess.Popen(
      [node_executable, "--import", str(THREAD_CAP_PRELOAD_SCRIPT), "--max-old-space-size=8192", str(SERVER_PATH)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._standard_error_file,
      cwd=PROJECT_ROOT, env=environment)
    self._selector = selectors.DefaultSelector()
    self._selector.register(self._process.stdout, selectors.EVENT_READ)
    self._pending_output = b""
    self.number_of_requests_made = 0
    for alias, path in module_paths_by_alias.items():
      self._ask({"op": "import", "alias": alias, "path": path})

  def __enter__(self) -> "NodeSessionDrivingTheJavascriptRecipes":
    return self

  def __exit__(self, *exception_information: Any) -> None:
    self.close()

  def close(self) -> None:
    if self._process.poll() is None:
      try:
        self._process.stdin.close()
      except OSError:
        pass
      try:
        self._process.wait(timeout=20)
      except subprocess.TimeoutExpired:
        self._process.kill()
        self._process.wait()
    self._selector.close()
    self._standard_error_file.close()

  def _read_one_line_of_the_reply(self) -> bytes:
    deadline = time.monotonic() + self._timeout_seconds_for_one_request
    while b"\n" not in self._pending_output:
      remaining_seconds = deadline - time.monotonic()
      if remaining_seconds <= 0:
        self._process.kill()
        raise AssertionError(f"the Node session did not answer within {self._timeout_seconds_for_one_request} s; standard error tail: {self._read_the_standard_error_tail()!r}")
      if not self._selector.select(timeout=min(remaining_seconds, 5.0)):
        if self._process.poll() is not None:
          raise AssertionError(f"the Node session ended with exit code {self._process.returncode}; standard error tail: {self._read_the_standard_error_tail()!r}")
        continue
      chunk = os.read(self._process.stdout.fileno(), 1 << 20)
      if chunk == b"":
        raise AssertionError(f"the Node session closed its output; standard error tail: {self._read_the_standard_error_tail()!r}")
      self._pending_output += chunk
    line, _separator, remainder = self._pending_output.partition(b"\n")
    self._pending_output = remainder
    return line

  def _read_the_standard_error_tail(self) -> str:
    self._standard_error_file.flush()
    self._standard_error_file.seek(0)
    return self._standard_error_file.read()[-800:].decode("utf-8", errors="replace")

  def _ask(self, request: Dict[str, Any]) -> Any:
    self._process.stdin.write((json.dumps(request) + "\n").encode("utf-8"))
    self._process.stdin.flush()
    self.number_of_requests_made += 1
    reply = json.loads(self._read_one_line_of_the_reply())
    if not reply["ok"]:
      raise JavascriptCallRefused(reply["error_name"], reply.get("reason_code"), reply["message"])
    return _decode_a_value_from_javascript(reply["value"])

  @staticmethod
  def _add_the_inputs(request: Dict[str, Any], options: Any, arguments: Optional[List[Any]]) -> Dict[str, Any]:
    if options is not None and arguments is not None:
      raise ValueError("give options or arguments, not both")
    if options is not None:
      request["options"] = _encode_a_value_for_javascript(options)
    elif arguments is not None:
      request["arguments"] = _encode_a_value_for_javascript(list(arguments))
    return request

  # `keep_the_object_result_in_node_and_return_its_reference=True`: an array or a plain object that the call returns stays in the Node process and arrives as a JavascriptReference
  # (for values that are passed back to JavaScript unchanged: the group information of FROST, a list of commitments, a share that holds a function).
  def call(self, module_alias: str, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None, keep_the_object_result_in_node_and_return_its_reference: bool = False) -> Any:
    request = self._add_the_inputs({"op": "call", "module": module_alias, "function": function_name}, options, arguments)
    request["as_reference"] = keep_the_object_result_in_node_and_return_its_reference
    return self._ask(request)

  def new(self, module_alias: str, class_name: str, options: Any = None, arguments: Optional[List[Any]] = None) -> JavascriptReference:
    return self._ask(self._add_the_inputs({"op": "new", "module": module_alias, "class": class_name}, options, arguments))

  def method(self, reference: JavascriptReference, method_name: str, options: Any = None, arguments: Optional[List[Any]] = None, keep_the_object_result_in_node_and_return_its_reference: bool = False) -> Any:
    request = self._add_the_inputs({"op": "method", "reference": reference.reference_number, "name": method_name}, options, arguments)
    request["as_reference"] = keep_the_object_result_in_node_and_return_its_reference
    return self._ask(request)

  def get(self, reference: JavascriptReference, property_name: str, keep_the_object_result_in_node_and_return_its_reference: bool = False) -> Any:
    return self._ask({"op": "get", "reference": reference.reference_number, "name": property_name, "as_reference": keep_the_object_result_in_node_and_return_its_reference})

  # The three methods below are for the gates that look for the in-process aliasing defects of a recipe (a box that keeps the object it was given instead of its own copy): every other request makes a fresh
  # copy of the values it carries, so the gate could never alter "the same object" afterwards. The gate keeps the object in Node, hands the reference to the recipe, alters the object here, and looks again.
  def keep_a_value_in_node_and_return_its_reference(self, value: Any) -> JavascriptReference:
    """A list or a dict (with the usual tags inside) becomes an object that stays in the Node process; the reference can be passed wherever the value would be."""
    if not isinstance(value, (list, tuple, dict)):
      raise ValueError("only a list or a dict can be kept in Node as an object")
    return self._ask({"op": "make", "value": _encode_a_value_for_javascript(value), "as_reference": True})

  def assign_a_property_of_an_object_kept_in_node(self, reference: JavascriptReference, property_name: str, value: Any) -> None:
    """`property_name` of an array is an index written as text, such as "0"."""
    self._ask({"op": "set", "reference": reference.reference_number, "name": property_name, "value": _encode_a_value_for_javascript(value)})

  def append_to_an_array_kept_in_node(self, reference: JavascriptReference, value: Any) -> None:
    self._ask({"op": "push", "reference": reference.reference_number, "value": _encode_a_value_for_javascript(value)})

  def show(self, reference: JavascriptReference) -> Dict[str, str]:
    """What a log line shows of the object: {"json_text", "inspect_text", "string_text"} (JSON.stringify, util.inspect, String). For the gates that scan every representation of an object that holds a secret."""
    return dict(self._ask({"op": "show", "reference": reference.reference_number}))

  def release(self, references: List[JavascriptReference]) -> None:
    self._ask({"op": "release", "references": [reference.reference_number for reference in references]})
