// The JavaScript half of the driver of gate C8.8 (the agent's secret sealed to the key that signs the 1id identity). It reads ONE JSON object from standard input, `{"cases": [...]}`, runs each case against the
// library in THIS process (so a gate that wants a "new process" starts this program again) and writes ONE JSON object to standard output, `{"outcomes": [[...], ...]}`. The Python half
// (tools/python_driver_of_the_one_id_identity_sealing_backend_for_gate_c8_8.py) reads and writes the same JSON; its docstring describes the cases and the outcomes. The one thing that only this half knows:
// a signer may return "a_promise" (an async signer), which the synchronous vault cannot use and the backend must refuse.
// This program never prints a secret, a signature or a key. It is a test tool: nothing in the library depends on it.
import { appendFileSync, readFileSync } from "node:fs";
import { constants as crypto_constants, createHash, createPrivateKey, sign } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const PROJECT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const library = await import(pathToFileURL(join(PROJECT_ROOT, "javascript", "src", "index.mjs")).href);
const signers_module = await import(pathToFileURL(join(PROJECT_ROOT, "javascript", "src", "agent", "one_id_identity_message_signers.mjs")).href);
const hardware_module = await import(pathToFileURL(join(PROJECT_ROOT, "javascript", "src", "core", "hardware_key_arithmetic_for_level_b.mjs")).href);
const TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET = Buffer.from("gate-c8-8-secret-digest", "utf8");

function describe_a_problem(problem) {
  const is_an_object = problem !== null && typeof problem === "object";
  return { ok: false, error_class: is_an_object && problem.constructor ? problem.constructor.name : typeof problem,
    reason_code: is_an_object && typeof problem.reason_code === "string" ? problem.reason_code : null, message: String(is_an_object && problem.message !== undefined ? problem.message : problem) };
}

function build_the_identity_key(identity) {
  if (identity.kind === "rsa") { return hardware_module.make_an_rsa_2048_hardware_public_key_or_refuse(BigInt("0x" + identity.modulus_hex)); }
  return hardware_module.make_a_p256_hardware_public_key_or_refuse(BigInt("0x" + identity.x_hex), BigInt("0x" + identity.y_hex));
}

function sign_with_a_stand_in_key(private_key, padding_name, message_octets) {
  if (padding_name === "ecdsa") { return sign("sha256", message_octets, { key: private_key, dsaEncoding: "der" }); }
  if (padding_name === "pss") { return sign("sha256", message_octets, { key: private_key, padding: crypto_constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }); }
  return sign("sha256", message_octets, { key: private_key, padding: crypto_constants.RSA_PKCS1_PADDING });
}

function build_the_signer(signer_specification) {
  if (signer_specification.kind === "helper_route") {
    const options = { helper_binary_path: signer_specification.helper_binary_path, signing_device_type: signer_specification.signing_device_type || "tpm" };
    if (signer_specification.timeout_seconds !== null && signer_specification.timeout_seconds !== undefined) { options.timeout_seconds = signer_specification.timeout_seconds; }
    // a pin that the case leaves null is passed on AS null (the Python driver passes None the same way): the library must take null for "no pin", and gate C8.8 must be able to see a signer that does not
    if (signer_specification.expected_helper_sha256_hexadecimal !== undefined) { options.expected_helper_sha256_hexadecimal = signer_specification.expected_helper_sha256_hexadecimal; }
    return signers_module.make_a_message_signer_that_starts_the_one_id_helper_binary_and_waits_for_the_answer(options);
  }
  const private_key = signer_specification.private_key_pem ? createPrivateKey(signer_specification.private_key_pem) : null;
  const padding_name = signer_specification.padding || "pkcs1_v1_5";
  let number_of_asks = 0;
  return function the_signer_of_this_case(message_octets) {
    number_of_asks += 1;
    if (signer_specification.log_path) { appendFileSync(signer_specification.log_path, Buffer.from(message_octets).toString("hex") + "\n"); }
    if (signer_specification.refuses_with_reason_code) { throw new signers_module.OneIdIdentitySignerRefused(signer_specification.refuses_with_reason_code, "the stand-in signer was told to refuse"); }
    if (signer_specification.raises_with_text) { throw new Error(signer_specification.raises_with_text); }
    if (signer_specification.returns === "a_plain_object") { return { signature_octets: Buffer.alloc(256, 1) }; }
    if (signer_specification.returns === "a_promise") { return Promise.reject(new Error("an async signer was told to fail")); }
    if (signer_specification.replays_this_signature_base64) {
      // A stand-in for a device that is not here: it answers with a RECORDED signature, and only for the one message that the signature was made for.
      if (Buffer.compare(Buffer.from(message_octets), Buffer.from(signer_specification.only_for_this_message_hexadecimal, "hex")) !== 0) { throw new Error("the replaying signer was asked for another message than the recorded one"); }
      return new signers_module.MessageSignatureOfTheOneIdIdentityKey(Buffer.from(signer_specification.replays_this_signature_base64, "base64"), null, null, "replay_of_a_recorded_answer", "tpm", {});
    }
    const message_to_sign = signer_specification.signs_this_message_instead_hexadecimal ? Buffer.from(signer_specification.signs_this_message_instead_hexadecimal, "hex") : Buffer.from(message_octets);
    let signature_octets = sign_with_a_stand_in_key(private_key, padding_name, message_to_sign);
    if (signer_specification.second_answer_is === "a_flipped_bit" && number_of_asks >= 2) {
      signature_octets = Buffer.from(signature_octets);
      signature_octets[signature_octets.length - 1] ^= 1;
    }
    return new signers_module.MessageSignatureOfTheOneIdIdentityKey(signature_octets, signer_specification.reported_scheme === undefined ? null : signer_specification.reported_scheme, null, "stand_in_for_a_device", "tpm", {});
  };
}

function build_the_backend(case_definition) {
  const backend_specification = case_definition.backend || { kind: "direct" };
  if (backend_specification.kind === "factory") {
    const options = {};
    for (const name of ["route_name", "credentials_directory", "helper_binary_path", "signing_device_type", "piv_serial_number", "name_of_the_chain_to_use", "timeout_seconds", "expected_helper_sha256_hexadecimal"]) {
      if (backend_specification[name] !== null && backend_specification[name] !== undefined) { options[name] = backend_specification[name]; }
    }
    return library.make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine(options);
  }
  return new library.OneIdIdentitySignatureSealingBackend(build_the_signer(case_definition.signer || {}), build_the_identity_key(case_definition.identity));
}

function digest_of_a_secret(secret_octets) {
  return createHash("sha256").update(Buffer.concat([TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET, Buffer.from(secret_octets)])).digest("hex");
}

function run_the_operations(case_definition, backend) {
  const vault = new library.PerListSecretVault(case_definition.vault_directory, backend);
  const outcomes = [];
  for (const operation of case_definition.operations) {
    try {
      if (operation.op === "secret_digest") {
        outcomes.push({ ok: true, value: digest_of_a_secret(Buffer.from(vault.get_or_create_secret_scalar_for_list(operation.list).toString(16).padStart(64, "0"), "hex")) });
      } else if (operation.op === "list_names") {
        outcomes.push({ ok: true, value: [...vault.list_names_with_a_secret()].sort() });
      } else if (operation.op === "seal") {
        outcomes.push({ ok: true, value: backend.seal_secret_octets_for_list(operation.list, Buffer.from(operation.secret_hexadecimal, "hex")) });
      } else if (operation.op === "unseal") {
        outcomes.push({ ok: true, value: digest_of_a_secret(backend.unseal_secret_octets_for_list(operation.list, operation.members)) });
      } else {
        throw new Error("unknown operation");
      }
    } catch (problem) {
      outcomes.push(describe_a_problem(problem));
    }
  }
  return outcomes;
}

function run_one_case(case_definition) {
  const previous_values = {};
  for (const [name, value] of Object.entries(case_definition.environment || {})) {
    previous_values[name] = process.env[name];
    process.env[name] = value;
  }
  try {
    let backend;
    try {
      backend = build_the_backend(case_definition);
    } catch (problem) {
      return [describe_a_problem(problem)];
    }
    return [{ ok: true, value: "the backend was made" }, ...run_the_operations(case_definition, backend)];
  } finally {
    for (const [name, previous_value] of Object.entries(previous_values)) {
      if (previous_value === undefined) { delete process.env[name]; } else { process.env[name] = previous_value; }
    }
  }
}

const request = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify({ outcomes: request.cases.map(run_one_case) }));
