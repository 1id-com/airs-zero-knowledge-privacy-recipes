// Development tool (NOT released): a Node process that the Phase 7 gates (C7.3 to C7.7) drive from Python, one JSON request per line on standard input and one JSON reply per line on standard output.
// It lets a gate call the PUBLIC functions and classes of the JavaScript recipes (R11 to R15) in sequences with state (a ballot box, a mint, a log, a registrar), without a hand-written Node program for
// every scenario. It contains no cryptography and no recipe logic: it imports a module, calls a function, constructs a class, calls a method or reads a property, and nothing else.
//
// Requests (one JSON object per line):
//   {"op": "import", "alias": "r11", "path": "recipes/r11-secret-ballot/javascript/secret_ballot.mjs"}      (a path relative to the project root; the same alias may be imported once)
//   {"op": "call", "module": "r11", "function": "create_a_ballot", "options": {...}}                         (the function receives ONE options object) or "arguments": [...] (positional)
//   {"op": "new", "module": "r11", "class": "BallotBox", "options": {...}}  or "arguments": [...]            (the reply holds a reference to the new object)
//   {"op": "method", "reference": 3, "name": "accept_a_ballot", "options": {...}}  or "arguments": [...]
//   {"op": "get", "reference": 3, "name": "election_parameters"}
//   {"op": "make", "value": {...}, "as_reference": true}                                                     (the value is decoded and STAYS in this process: the reply is its reference, so that a gate can hand the object to a recipe and alter it afterwards)
//   {"op": "set", "reference": 3, "name": "election_identifier", "value": ...}                              (assigns one property of an object that stays in this process; for an array the name is an index such as "0")
//   {"op": "push", "reference": 3, "value": ...}                                                             (appends to an array that stays in this process)
//   {"op": "show", "reference": 3}                                                                           (what a log line shows of the object: JSON.stringify, util.inspect and String, as three texts)
//   {"op": "release", "references": [3, 4]}
// Values travel as JSON with four tags (the same in both directions): {"$bigint": "123"} a BigInt (decimal text), {"$hex": "ab12"} a Buffer, {"$reference": 7} an object that stays in this process
// (a class instance: a box, a key share, a registry), {"$undefined": true}. A Map is {"$map": [[key, value], ...]} and a Set is {"$set": [...]} (in the replies and in the requests). Everything else is plain JSON.
// Any request may carry "as_reference": true: then an object result (an array, a plain object that holds a Map or a function) stays in this process and the reply is its reference.
// Replies: {"ok": true, "value": ...} or {"ok": false, "error_name": "...", "reason_code": "..." (when the error has one), "message": "..."} (a refusal by a recipe is an outcome, not a crash).
import { createInterface } from "node:readline";
import { inspect } from "node:util";
import { dirname, resolve } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

const PROJECT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const modules_by_alias = new Map();
const objects_by_reference = new Map();
let next_reference_number = 1;

function remember_an_object_and_return_its_reference(object) {
  const reference_number = next_reference_number;
  next_reference_number += 1;
  objects_by_reference.set(reference_number, object);
  return reference_number;
}

function is_a_plain_object(value) {
  if (typeof value !== "object" || value === null) { return false; }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function decode_a_value_from_the_request(value) {
  if (Array.isArray(value)) { return value.map((item) => decode_a_value_from_the_request(item)); }
  if (is_a_plain_object(value)) {
    const keys = Object.keys(value);
    if (keys.length === 1 && keys[0] === "$bigint") { return BigInt(value.$bigint); }
    if (keys.length === 1 && keys[0] === "$hex") { return Buffer.from(value.$hex, "hex"); }
    if (keys.length === 1 && keys[0] === "$undefined") { return undefined; }
    // a Map and a Set can be SENT too (the same tags as in the replies), for the library functions that take them (the group information of FROST holds a Map)
    if (keys.length === 1 && keys[0] === "$map") { return new Map(value.$map.map(([key, item]) => [decode_a_value_from_the_request(key), decode_a_value_from_the_request(item)])); }
    if (keys.length === 1 && keys[0] === "$set") { return new Set(value.$set.map((item) => decode_a_value_from_the_request(item))); }
    if (keys.length === 1 && keys[0] === "$reference") {
      if (!objects_by_reference.has(value.$reference)) { throw new Error(`unknown reference ${value.$reference}`); }
      return objects_by_reference.get(value.$reference);
    }
    const decoded = {};
    for (const key of keys) { decoded[key] = decode_a_value_from_the_request(value[key]); }
    return decoded;
  }
  return value;
}

function encode_a_value_for_the_reply(value) {
  if (value === undefined) { return { $undefined: true }; }
  if (value === null || typeof value === "string" || typeof value === "boolean") { return value; }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) { throw new Error("a non-finite number cannot be sent"); }
    return value;
  }
  if (typeof value === "bigint") { return { $bigint: value.toString() }; }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) { return { $hex: Buffer.from(value).toString("hex") }; }
  if (Array.isArray(value)) { return value.map((item) => encode_a_value_for_the_reply(item)); }
  if (value instanceof Map) { return { $map: [...value.entries()].map(([key, item]) => [encode_a_value_for_the_reply(key), encode_a_value_for_the_reply(item)]) }; }
  if (value instanceof Set) { return { $set: [...value].map((item) => encode_a_value_for_the_reply(item)) }; }
  if (typeof value === "function") { throw new Error("a function cannot be sent"); }
  if (is_a_plain_object(value)) {
    const encoded = {};
    for (const key of Object.keys(value)) { encoded[key] = encode_a_value_for_the_reply(value[key]); }
    return encoded;
  }
  return { $reference: remember_an_object_and_return_its_reference(value), $class: value.constructor ? value.constructor.name : "object" };
}

function get_a_module_or_fail(alias) {
  if (!modules_by_alias.has(alias)) { throw new Error(`module alias ${alias} was not imported`); }
  return modules_by_alias.get(alias);
}

function get_an_object_or_fail(reference_number) {
  if (!objects_by_reference.has(reference_number)) { throw new Error(`unknown reference ${reference_number}`); }
  return objects_by_reference.get(reference_number);
}

function make_the_arguments_of_a_request(request) {
  if (request.options !== undefined) { return [decode_a_value_from_the_request(request.options)]; }
  if (request.arguments !== undefined) { return decode_a_value_from_the_request(request.arguments); }
  return [];
}

async function handle_one_request(request) {
  if (request.op === "import") {
    if (modules_by_alias.has(request.alias)) { throw new Error(`module alias ${request.alias} was already imported`); }
    const module_url = pathToFileURL(resolve(PROJECT_ROOT, request.path)).href;
    const imported_module = await import(module_url);
    modules_by_alias.set(request.alias, imported_module);
    return Object.keys(imported_module).sort();
  }
  if (request.op === "call") {
    const function_to_call = get_a_module_or_fail(request.module)[request.function];
    if (typeof function_to_call !== "function") { throw new Error(`${request.module} has no function ${request.function}`); }
    return await function_to_call(...make_the_arguments_of_a_request(request));
  }
  if (request.op === "new") {
    const class_to_construct = get_a_module_or_fail(request.module)[request.class];
    if (typeof class_to_construct !== "function") { throw new Error(`${request.module} has no class ${request.class}`); }
    return new class_to_construct(...make_the_arguments_of_a_request(request));
  }
  if (request.op === "method") {
    const target = get_an_object_or_fail(request.reference);
    if (typeof target[request.name] !== "function") { throw new Error(`reference ${request.reference} has no method ${request.name}`); }
    return await target[request.name](...make_the_arguments_of_a_request(request));
  }
  if (request.op === "get") {
    return get_an_object_or_fail(request.reference)[request.name];
  }
  // `make`, `set` and `push` exist for the gates that look for the in-process aliasing defects of a library: a library that keeps the object it was given (instead of its own copy) cannot be caught through a
  // JSON pipe, because every request makes a fresh copy of what it carries. The gate makes the object here, hands its reference to the library, alters it through `set` or `push`, and looks at the library again.
  if (request.op === "make") {
    return decode_a_value_from_the_request(request.value);
  }
  if (request.op === "set") {
    get_an_object_or_fail(request.reference)[request.name] = decode_a_value_from_the_request(request.value);
    return null;
  }
  if (request.op === "push") {
    const target_array = get_an_object_or_fail(request.reference);
    if (!Array.isArray(target_array)) { throw new Error(`reference ${request.reference} is not an array`); }
    target_array.push(decode_a_value_from_the_request(request.value));
    return null;
  }
  if (request.op === "show") {
    // What a developer or a log line would see of an object that holds a secret (a FROST nonce, a signing share): JSON.stringify (it calls toJSON; a BigInt is written out so that a leaked one shows),
    // util.inspect (what console.log prints; it never shows a #private field) and String(). A gate scans the three texts for the secret.
    const target = get_an_object_or_fail(request.reference);
    return {
      json_text: String(JSON.stringify(target, (_key, item) => (typeof item === "bigint" ? item.toString() : item))),
      inspect_text: inspect(target, { depth: 6, showHidden: false }),
      string_text: String(target) };
  }
  if (request.op === "release") {
    for (const reference_number of request.references) { objects_by_reference.delete(reference_number); }
    return null;
  }
  throw new Error(`unknown operation ${request.op}`);
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  if (line.trim() === "") { continue; }
  let reply;
  try {
    const request = JSON.parse(line);
    const value = await handle_one_request(request);
    // "as_reference": true keeps ANY object result (an array, a plain object that holds a Map or a function) in this process and sends its reference: for values that a later request passes back unchanged
    const keeps_the_result_here = request.as_reference === true && value !== null && typeof value === "object";
    reply = { ok: true, value: keeps_the_result_here ? { $reference: remember_an_object_and_return_its_reference(value), $class: value.constructor ? value.constructor.name : "object" } : encode_a_value_for_the_reply(value) };
  } catch (problem) {
    reply = { ok: false, error_name: problem && problem.name ? String(problem.name) : "Error", message: String(problem && problem.message ? problem.message : problem).slice(0, 600) };
    if (problem && typeof problem.reason_code === "string") { reply.reason_code = problem.reason_code; }
  }
  process.stdout.write(JSON.stringify(reply) + "\n");
}
process.exit(0);
