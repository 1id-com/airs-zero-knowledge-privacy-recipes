// Development tool (not part of the released library). The cases that gate C8.4 check 1 runs against the browser shims, written ONCE and run by the same program in three places:
//   (a) in Node, with the REAL Buffer, path, url, fs and crypto of Node (the reference: what Node answers is, by definition, what the shim must answer),
//   (b) in Node, with the shims,
//   (c) in the browser page (?mode=shims), with the shims.
// The gate compares (b) and (c) with (a) case by case, and compares what is standard (SHA-2, Ed25519) with independent oracles (hashlib of Python, OpenSSL through the `cryptography` package, and the
// vectors of RFC 8032) as well. The cases themselves are made by the gate (tools/phase8_browser_test_shim_cases.py) and arrive as one JSON document: this program holds no expectation.
//
// An outcome is { value } or { throws: true, error_name }. Only `throws` is compared between Node and a shim: the shim must refuse what Node refuses, but its error need not be the same object.
// A value that holds octets is written as { octets_hexadecimal, is_buffer } (is_buffer is what the Buffer of the implementation says about it).

const KEYS_OF_AN_OUTCOME_THAT_ARE_COMPARED = ["value", "throws"];

export function convert_hexadecimal_text_to_octets(text) {
  const octets = new Uint8Array(text.length / 2);
  for (let position = 0; position < octets.length; position += 1) { octets[position] = parseInt(text.slice(2 * position, 2 * position + 2), 16); }
  return octets;
}

export function convert_octets_to_hexadecimal_text(octets) {
  let text = "";
  for (const octet of octets) { text += (octet < 16 ? "0" : "") + octet.toString(16); }
  return text;
}

function describe_a_value_for_comparison(value, implementation) {
  if (value instanceof Uint8Array) { return { octets_hexadecimal: convert_octets_to_hexadecimal_text(value), is_buffer: implementation.Buffer.isBuffer(value) }; }
  if (Array.isArray(value)) { return value.map((member) => describe_a_value_for_comparison(member, implementation)); }
  if (typeof value === "bigint") { return { bigint: String(value) }; }
  if (value !== null && typeof value === "object") {
    const described = {};
    for (const name of Object.keys(value).sort()) { described[name] = describe_a_value_for_comparison(value[name], implementation); }
    return described;
  }
  return value === undefined ? null : value;
}

async function outcome_of(function_that_runs, implementation) {
  try {
    return { value: describe_a_value_for_comparison(await function_that_runs(), implementation) };
  } catch (problem) {
    return { throws: true, error_name: problem && problem.name ? String(problem.name) : "unknown", error_code: problem && problem.code ? String(problem.code) : null };
  }
}

function make_a_value_of_a_kind(kind, Buffer_class) {
  if (kind === "buffer") { return Buffer_class.from([1, 2, 3]); }
  if (kind === "uint8array") { return new Uint8Array([1, 2, 3]); }
  if (kind === "string") { return "abc"; }
  if (kind === "null") { return null; }
  if (kind === "array") { return [1, 2, 3]; }
  throw new Error(`unknown kind ${kind}`);
}

const BUFFER_OPERATIONS = {
  from_text: (B, c) => B.from(c.text, c.encoding),
  from_array: (B, c) => B.from(c.array),
  from_octets_is_a_copy: (B, c) => { const original = convert_hexadecimal_text_to_octets(c.octets_hexadecimal); const made = B.from(original); original.fill(0xff); return made; },
  from_array_buffer_is_a_view: (B, c) => {
    const original = convert_hexadecimal_text_to_octets(c.octets_hexadecimal);
    const made = B.from(original.buffer, c.byte_offset, c.length);
    original[c.index_to_change] = 0xaa;
    return made;
  },
  to_text: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal)).toString(c.encoding, c.start, c.end),
  concat: (B, c) => B.concat(c.parts_hexadecimal.map((part) => B.from(convert_hexadecimal_text_to_octets(part))), c.total_length),
  concat_with_a_text_part: (B, c) => B.concat(c.parts.map((part) => (part === "abc" ? "abc" : B.from(convert_hexadecimal_text_to_octets(part))))),
  concat_that_is_not_a_list: (B, c) => B.concat(c.value),
  alloc: (B, c) => B.alloc(c.size, c.fill),
  compare_static: (B, c) => B.compare(B.from(convert_hexadecimal_text_to_octets(c.first_hexadecimal)), B.from(convert_hexadecimal_text_to_octets(c.second_hexadecimal))),
  compare_instance: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.first_hexadecimal)).compare(B.from(convert_hexadecimal_text_to_octets(c.second_hexadecimal))),
  equals: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.first_hexadecimal)).equals(c.second_is_a_plain_uint8array
    ? convert_hexadecimal_text_to_octets(c.second_hexadecimal) : B.from(convert_hexadecimal_text_to_octets(c.second_hexadecimal))),
  equals_with_a_text: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.first_hexadecimal)).equals(c.text),
  compare_with_a_text: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.first_hexadecimal)).compare(c.text),
  slice: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal)).slice(c.start, c.end),
  slice_is_a_view: (B, c) => {
    const parent = B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal));
    const part = parent.slice(c.start, c.end);
    parent.fill(0xff);
    return part;
  },
  write_u32be: (B, c) => { const target = B.alloc(c.size); const next_offset = c.offset === undefined ? target.writeUInt32BE(c.value) : target.writeUInt32BE(c.value, c.offset); return { next_offset, target }; },
  write_u8: (B, c) => { const target = B.alloc(c.size); const next_offset = c.offset === undefined ? target.writeUInt8(c.value) : target.writeUInt8(c.value, c.offset); return { next_offset, target }; },
  write_u16be: (B, c) => { const target = B.alloc(c.size); const next_offset = c.offset === undefined ? target.writeUInt16BE(c.value) : target.writeUInt16BE(c.value, c.offset); return { next_offset, target }; },
  write_u64be: (B, c) => {
    const target = B.alloc(c.size);
    const next_offset = c.offset === undefined ? target.writeBigUInt64BE(BigInt(c.value_decimal_text)) : target.writeBigUInt64BE(BigInt(c.value_decimal_text), c.offset);
    return { next_offset, target };
  },
  write_u64be_with_a_number: (B, c) => { const target = B.alloc(c.size); return target.writeBigUInt64BE(c.value); },
  read_u32be: (B, c) => { const source = B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal)); return c.offset === undefined ? source.readUInt32BE() : source.readUInt32BE(c.offset); },
  byte_length: (B, c) => B.byteLength(c.text, c.encoding),
  byte_length_of_octets: (B, c) => B.byteLength(B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal))),
  is_buffer: (B, c) => B.isBuffer(make_a_value_of_a_kind(c.kind, B)),
  to_json: (B, c) => B.from(convert_hexadecimal_text_to_octets(c.octets_hexadecimal)).toJSON()
};

async function run_the_buffer_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    const operation = BUFFER_OPERATIONS[one_case.operation];
    outcomes.push(operation === undefined ? { throws: true, error_name: "unknown operation", error_code: null } : await outcome_of(() => operation(implementation.Buffer, one_case), implementation));
  }
  return outcomes;
}

// The octets of a case in the form in which a function of node:crypto is given them. Returns { given, memory }: `given` is what the function receives, `memory` is the Uint8Array whose octets a case may
// change afterwards (to show that the function took a copy). Found necessary by mutation testing on 2026-12-17: only a Buffer made from the octets was ever given, so a shim that ignored the offset of a
// view, or kept the view instead of a copy, or refused a form that Node accepts, was not seen.
function make_octets_in_a_form(octets, form, implementation) {
  if (form === undefined || form === "buffer") { const given = implementation.Buffer.from(octets); return { given, memory: given }; }
  if (form === "plain_uint8array") { const given = Uint8Array.from(octets); return { given, memory: given }; }
  if (form === "buffer_view_with_an_offset") {
    const whole = implementation.Buffer.concat([implementation.Buffer.from([0x11, 0x22]), implementation.Buffer.from(octets), implementation.Buffer.from([0x33])]);
    return { given: whole.subarray(2, 2 + octets.length), memory: whole };
  }
  if (form === "dataview_with_an_offset") {
    const whole = new Uint8Array(octets.length + 5);
    whole.fill(0x44);
    whole.set(octets, 3);
    return { given: new DataView(whole.buffer, 3, octets.length), memory: whole };
  }
  if (form === "uint16array_with_an_offset") {
    if (octets.length % 2 !== 0) { throw new Error("a Uint16Array view needs an even number of octets"); }
    const whole = new Uint8Array(octets.length + 6);
    whole.fill(0x55);
    whole.set(octets, 4);
    return { given: new Uint16Array(whole.buffer, 4, octets.length / 2), memory: whole };
  }
  if (form === "array_buffer") { const whole = Uint8Array.from(octets); return { given: whole.buffer, memory: whole }; }
  throw new Error(`unknown form of octets ${form}`);
}

async function run_the_sha2_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => {
      const hash = implementation.crypto.createHash(one_case.algorithm);
      for (const chunk of one_case.chunks) {
        if (chunk.text !== undefined) { hash.update(chunk.text, chunk.encoding); } else {
          const { given, memory } = make_octets_in_a_form(convert_hexadecimal_text_to_octets(chunk.octets_hexadecimal), chunk.form, implementation);
          hash.update(given);
          if (chunk.changed_after_update === true) { memory.fill(0xff); }
        }
      }
      const digest = one_case.output === undefined ? hash.digest() : hash.digest(one_case.output);
      if (one_case.after_the_digest === "digest_again") { hash.digest(); }
      if (one_case.after_the_digest === "update") { hash.update(implementation.Buffer.from([1])); }
      return digest;
    }, implementation));
  }
  return outcomes;
}

async function run_the_random_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => {
      if (one_case.operation === "random_bytes") {
        const first = implementation.crypto.randomBytes(one_case.size);
        const second = implementation.crypto.randomBytes(one_case.size);
        const octets_of_first = Array.from(first);
        // "not all octets are equal" is asked only of 8 octets or more: for 2 octets it is false with the chance 1 in 256, so a real random generator (in Node or in the shim) made the comparison with Node
        // fail now and then (found by the mutation meta-test of the gate: one run of the gate failed in check 1 for no reason of its own, "random: 1 of 27 cases differ", case 2, size 2); for 8 octets the chance is 2 ** -56
        return { length: first.length, is_buffer: implementation.Buffer.isBuffer(first), not_all_octets_are_equal: octets_of_first.length < 8 ? true : octets_of_first.some((octet) => octet !== octets_of_first[0]),
                 two_calls_differ: first.length < 16 ? true : implementation.Buffer.compare(first, second) !== 0,
                 // a size above 65536 is filled in several pieces: neither end may be left as zeros (the chance that 1000 random octets are all zero is 2 ** -8000)
                 the_first_1000_octets_are_not_all_zero: octets_of_first.length < 1000 ? true : octets_of_first.slice(0, 1000).some((octet) => octet !== 0),
                 the_last_1000_octets_are_not_all_zero: octets_of_first.length < 1000 ? true : octets_of_first.slice(-1000).some((octet) => octet !== 0) };
      }
      if (one_case.operation === "random_int") {
        const values = [];
        for (let count = 0; count < one_case.number_of_draws; count += 1) { values.push(one_case.maximum === undefined ? implementation.crypto.randomInt(one_case.minimum_or_maximum) : implementation.crypto.randomInt(one_case.minimum_or_maximum, one_case.maximum)); }
        const lowest_allowed = one_case.maximum === undefined ? 0 : one_case.minimum_or_maximum;
        const highest_allowed_exclusive = one_case.maximum === undefined ? one_case.minimum_or_maximum : one_case.maximum;
        return { every_value_is_an_integer_in_range: values.every((value) => Number.isInteger(value) && value >= lowest_allowed && value < highest_allowed_exclusive),
                 more_than_one_value_was_seen: one_case.number_of_draws < 20 ? true : new Set(values).size > 1 };
      }
      throw new Error(`unknown random operation ${one_case.operation}`);
    }, implementation));
  }
  return outcomes;
}

async function run_the_timing_safe_equal_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => {
      const make = (hexadecimal) => (one_case.not_octets ? hexadecimal : implementation.Buffer.from(convert_hexadecimal_text_to_octets(hexadecimal)));
      return implementation.crypto.timingSafeEqual(make(one_case.first_hexadecimal), make(one_case.second_hexadecimal));
    }, implementation));
  }
  return outcomes;
}

async function run_the_ed25519_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => {
      const key_info = implementation.Buffer.from(convert_hexadecimal_text_to_octets(one_case.public_key_spki_der_hexadecimal));
      const form_of_the_key = one_case.key_form === undefined ? "key_object" : one_case.key_form;
      const key = form_of_the_key === "key_object" ? implementation.crypto.createPublicKey({ key: key_info, format: "der", type: "spki" }) : (form_of_the_key === "der_buffer" ? key_info : "a text where a key belongs");
      const message_octets = convert_hexadecimal_text_to_octets(one_case.message_hexadecimal);
      const data = one_case.data_form === "text" ? new TextDecoder("utf-8", { fatal: true }).decode(message_octets) : make_octets_in_a_form(message_octets, one_case.data_form, implementation).given;
      const signature = one_case.signature_form === "text" ? "a text where a signature belongs"
        : make_octets_in_a_form(convert_hexadecimal_text_to_octets(one_case.signature_hexadecimal), one_case.signature_form, implementation).given;
      const algorithm = one_case.algorithm === undefined || one_case.algorithm === "null" ? null : (one_case.algorithm === "undefined" ? undefined : (one_case.algorithm === "empty_text" ? "" : one_case.algorithm));
      return implementation.crypto.verify(algorithm, data, key, signature);
    }, implementation));
  }
  return outcomes;
}

async function run_the_path_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => {
      // resolve() of a path that is not absolute depends on the working directory of the machine; the cases give it the same one ("/") on both sides
      const arguments_of_the_call = one_case.function_name === "resolve" ? ["/", ...one_case.arguments] : one_case.arguments;
      return implementation.path[one_case.function_name](...arguments_of_the_call);
    }, implementation));
  }
  return outcomes;
}

async function run_the_url_cases(cases, implementation) {
  const outcomes = [];
  for (const one_case of cases) {
    outcomes.push(await outcome_of(() => implementation.url.fileURLToPath(one_case.as_a_url_object ? new URL(one_case.input) : one_case.input), implementation));
  }
  return outcomes;
}

async function run_the_fs_cases(fs_cases, implementation) {
  const files = {};
  for (const [path_text, hexadecimal] of Object.entries(fs_cases.files)) { files[path_text] = convert_hexadecimal_text_to_octets(hexadecimal); }
  const prepared = await implementation.prepare_the_files_of_the_fs_cases(files);
  try {
    const outcomes = [];
    for (const one_case of fs_cases.operations) {
      outcomes.push(await outcome_of(() => {
        if (one_case.operation === "exists") { return prepared.fs.existsSync(one_case.path); }
        if (one_case.operation === "read") { return prepared.fs.readFileSync(one_case.path); }
        if (one_case.operation === "read_text") { return prepared.fs.readFileSync(one_case.path, one_case.encoding === undefined ? { encoding: "utf8" } : one_case.encoding); }
        if (one_case.operation === "stat") { const found = prepared.fs.statSync(one_case.path); return { is_file: found.isFile(), is_directory: found.isDirectory(), size_of_a_file: found.isFile() ? found.size : null }; }
        if (one_case.operation === "readdir") { return [...prepared.fs.readdirSync(one_case.path)].sort(); }
        if (one_case.operation === "read_by_url") { return prepared.fs.readFileSync(prepared.make_a_url_of_a_virtual_path(one_case.path)); }
        if (one_case.operation === "exists_by_url") { return prepared.fs.existsSync(prepared.make_a_url_of_a_virtual_path(one_case.path)); }
        throw new Error(`unknown fs operation ${one_case.operation}`);
      }, implementation));
    }
    return outcomes;
  } finally {
    await prepared.clean_up();
  }
}

// What only the shims do (so it is not compared with Node): calls that must give the NAMED error, and the paths of http: URLs. The gate types the expectations.
async function run_the_cases_that_only_the_shims_have(typed_cases, implementation) {
  const answers = { named_error_calls: [], http_url_paths: [] };
  for (const one_call of typed_cases.named_error_calls) {
    const namespace = implementation[one_call.namespace];
    try {
      const called_function = namespace[one_call.function_name];
      if (called_function === undefined) { answers.named_error_calls.push({ function_exists: false }); continue; }
      if (one_call.constructs_it) { Reflect.construct(called_function, one_call.arguments || []); } else { Reflect.apply(called_function, namespace, one_call.arguments || []); }
      answers.named_error_calls.push({ function_exists: true, threw: false });
    } catch (problem) {
      answers.named_error_calls.push({ function_exists: true, threw: true, error_name: String(problem.name), error_code: problem.code === undefined ? null : String(problem.code) });
    }
  }
  for (const one_case of typed_cases.http_url_paths) {
    answers.http_url_paths.push(await outcome_of(() => implementation.url.fileURLToPath(one_case.input), implementation));
  }
  return answers;
}

// Facts that tell the REAL modules of Node from the shims, so that a gate cannot compare the shims with themselves by mistake (the name that an implementation gives itself proves nothing): the Buffer of
// Node has a pool size, its crypto has a working createHmac (the shims throw the named error for it), its path has the win32 variant. The gate knows the right answers independently.
function make_the_fingerprint_of_an_implementation(implementation) {
  let hmac_sha256_of_x_with_the_key_k;
  try { hmac_sha256_of_x_with_the_key_k = implementation.crypto.createHmac("sha256", "k").update("x").digest("hex"); } catch (problem) { hmac_sha256_of_x_with_the_key_k = "throws"; }
  return { buffer_pool_size: typeof implementation.Buffer.poolSize === "number" ? implementation.Buffer.poolSize : null, hmac_sha256_of_x_with_the_key_k, path_has_win32: implementation.path.win32 !== undefined };
}

export async function run_every_shim_case(cases_document, implementation) {
  const answers = {
    implementation_name: implementation.name,
    fingerprint_of_the_implementation: make_the_fingerprint_of_an_implementation(implementation),
    buffer: await run_the_buffer_cases(cases_document.buffer_cases, implementation),
    sha2: await run_the_sha2_cases(cases_document.sha2_cases, implementation),
    random: await run_the_random_cases(cases_document.random_cases, implementation),
    timing_safe_equal: await run_the_timing_safe_equal_cases(cases_document.timing_safe_equal_cases, implementation),
    ed25519: await run_the_ed25519_cases(cases_document.ed25519_cases, implementation),
    path: await run_the_path_cases(cases_document.path_cases, implementation),
    url: await run_the_url_cases(cases_document.url_cases, implementation),
    fs: await run_the_fs_cases(cases_document.fs_cases, implementation)
  };
  if (implementation.is_a_browser_shim === true) { answers.only_the_shims_have = await run_the_cases_that_only_the_shims_have(cases_document.typed_cases, implementation); }
  return answers;
}

export const NAMES_OF_THE_KEYS_OF_AN_OUTCOME_THAT_ARE_COMPARED = KEYS_OF_AN_OUTCOME_THAT_ARE_COMPARED;
