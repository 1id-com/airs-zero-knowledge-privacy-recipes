// The DEVICE-FACING half of the 1id identity signer adapter for Level B (DECISIONS F58; gate C6.9). Mirror of python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_message_signers.py: see it for
// the full explanation. In short: it asks the helper program of the 1id software (`oneid-enroll sign --json --type tpm|yubikey --nonce <base64 of the message>`) to sign one MESSAGE with the key of the
// agent's 1id identity (the TPM attestation key or the YubiKey PIV key), touchlessly, and it reads the identity's PUBLIC certificate chains from the credentials file of the 1id SDK. It knows nothing about
// Level B, lists or proofs. There is ONE route here, the helper program (the Python SDK route exists in the Python package only; the `oneid` npm package is not a dependency of this library).
// NEVER: it never returns, copies or prints the private key or any other secret of the credentials file, never runs the helper's `extract` command (which can GENERATE a key in a YubiKey slot), and never puts
// the message, a signature or a key into an error text.
// ONE SINGLE FILE: it imports only Node's own modules and nothing of this library, so that the one file can be copied to a machine that has the helper and Node (gate C6.9 checks this).
// THE SIGNING PURPOSE: nothing is passed, so the helper uses the default "generic" purpose, which refuses data that begins with the reserved Mode 1 label (and data shaped like an actor authorization).
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";

export const NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY = "helper";
export const NAMES_OF_THE_LOCAL_SIGNING_DEVICE_TYPES_OF_THE_ONE_ID_SDK = Object.freeze(["tpm", "piv", "enclave", "software"]);
// The value of `--type` that the helper's `sign` command takes for the two device types that it can sign with.
export const NAMES_OF_THE_HELPER_TYPE_ARGUMENT_BY_LOCAL_SIGNING_DEVICE_TYPE = Object.freeze({ tpm: "tpm", piv: "yubikey" });
export const NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK = "credentials.json";
export const SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE = 120;
export const SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION = 30;
// A cap on the message: this adapter signs messages (Level B: 63 octets), not documents.
export const MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN = 1024;
export const MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER = 1024;
const NAMES_OF_THE_PUBLIC_MEMBERS_OF_A_SIGNER_ANSWER_THAT_ARE_KEPT = Object.freeze(["ak_handle", "serial_number"]);
const PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER = /^[A-Za-z0-9_]{1,64}$/;
const PATTERN_OF_STANDARD_BASE64_TEXT = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
// What the helper's own `algorithm` text means, as the short names of JSON Web Algorithms that the SDKs use.
const SHORT_NAMES_OF_THE_SIGNATURE_SCHEMES_BY_THE_TEXT_OF_THE_HELPER = Object.freeze({
  "RSASSA-SHA256": "RS256", "RS256": "RS256", "ECDSA-SHA256": "ES256", "ES256": "ES256", "PS256": "PS256", "RSASSA-PSS-SHA256": "PS256" });
const REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER = Object.freeze({
  SIGNING_PURPOSE_SEPARATION: "signer_refused_the_message_because_of_the_signing_purpose",
  NO_HSM_FOUND: "no_hardware_security_module_was_found_by_the_signer",
  TBS_ACCESS_DENIED: "the_tpm_is_not_accessible_to_the_signer",
  TBS_ACCESS_NOT_CONFIGURED: "the_tpm_is_not_accessible_to_the_signer",
  UAC_DENIED: "the_signer_needed_a_permission_that_was_denied",
  HSM_ACCESS_ERROR: "the_hardware_security_module_could_not_be_used_by_the_signer" });

export class OneIdIdentitySignerRefused extends Error {
  // The 1id identity signer cannot be used for this request. `reason_code` is a short stable word; `safe_message` never contains the message, a signature, a key or any secret.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "OneIdIdentitySignerRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

export class MessageSignatureOfTheOneIdIdentityKey {
  // What the 1id signer answered for one message. `signature_scheme_short_name_or_none_when_not_reported` is "RS256" (RSASSA-PKCS1-v1_5 with SHA-256), "ES256" (ECDSA P-256 with SHA-256), "PS256", or null
  // when the signer does not say. `public_facts_reported_by_the_signer` holds only public members of the answer (the TPM handle, the serial number of a YubiKey).
  constructor(signature_octets, signature_scheme_short_name_or_none_when_not_reported, algorithm_text_as_reported_by_the_signer_or_none, route_name, local_signing_device_type, public_facts_reported_by_the_signer) {
    this.signature_octets = signature_octets;
    this.signature_scheme_short_name_or_none_when_not_reported = signature_scheme_short_name_or_none_when_not_reported;
    this.algorithm_text_as_reported_by_the_signer_or_none = algorithm_text_as_reported_by_the_signer_or_none;
    this.route_name = route_name;
    this.local_signing_device_type = local_signing_device_type;
    this.public_facts_reported_by_the_signer = public_facts_reported_by_the_signer;
    Object.freeze(this);
  }
}

// ------------------------------------------------------------------------------------------------------------------------------- the credentials directory and the public facts

export function find_the_one_id_credentials_directory_of_this_machine({ operating_system_name, environment_variables, home_directory } = {}) {
  // The same rule as `oneid.credentials.get_credentials_directory` (and as the Python function of this name): Windows `%APPDATA%\oneid`, else `$XDG_CONFIG_HOME/oneid`, else `~/.config/oneid`.
  const system_name = operating_system_name === undefined ? (platform() === "win32" ? "Windows" : platform()) : operating_system_name;
  const environment = environment_variables === undefined ? process.env : environment_variables;
  const home = home_directory === undefined ? homedir() : home_directory;
  if (system_name === "Windows") {
    const application_data_directory = environment.APPDATA;
    if (application_data_directory) { return join(application_data_directory, "oneid"); }
    return join(home, "AppData", "Roaming", "oneid");
  }
  const configuration_home_directory = environment.XDG_CONFIG_HOME;
  if (configuration_home_directory) { return join(configuration_home_directory, "oneid"); }
  return join(home, ".config", "oneid");
}

export function decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(hsm_key_reference, trust_tier, key_algorithm, has_a_software_private_key) {
  // The same rule as `oneid.credentials.local_signing_device_type_for_credentials`: the ENROLLED LOCAL BINDING decides; the trust tier is only the fallback when no reference is stored.
  const key_reference = (hsm_key_reference || "").trim();
  if (key_reference.startsWith("piv-")) { return "piv"; }
  if (key_reference === "secure-enclave") { return "enclave"; }
  if (key_reference) { return "tpm"; }
  const tier = trust_tier || "declared";
  if (tier === "portable") { return "piv"; }
  if (tier === "enclave") { return "enclave"; }
  if (tier === "sovereign" || tier === "virtual" || key_algorithm === "tpm-ak") { return "tpm"; }
  if (has_a_software_private_key) { return "software"; }
  return null;
}

export function read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory) {
  // Reads `credentials.json` of the 1id SDK and returns ONLY public facts (see the Python function of this name); no secret of the file is copied into the result.
  const directory = credentials_directory === undefined ? find_the_one_id_credentials_directory_of_this_machine() : credentials_directory;
  let document;
  try {
    document = JSON.parse(readFileSync(join(directory, NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK), "utf8"));
  } catch (problem) {
    if (problem && problem.code === "ENOENT") {
      throw new OneIdIdentitySignerRefused("identity_is_not_enrolled_on_this_machine", "there is no 1id credentials file in the credentials directory");
    }
    throw new OneIdIdentitySignerRefused("credentials_file_cannot_be_read", "the 1id credentials file cannot be read or is not JSON");
  }
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new OneIdIdentitySignerRefused("credentials_file_cannot_be_read", "the 1id credentials file is not a JSON object");
  }
  const certificate_chain_pem_texts_by_name = {};
  const identity_chain_text = document.identity_certificate_chain_pem;
  if (typeof identity_chain_text === "string" && identity_chain_text.trim() !== "") { certificate_chain_pem_texts_by_name.identity_certificate_chain = identity_chain_text; }
  const device_chains = document.device_certificate_chains;
  if (device_chains !== null && typeof device_chains === "object" && !Array.isArray(device_chains)) {
    for (const device_name of Object.keys(device_chains).sort()) {
      const chain_data = device_chains[device_name];
      const chain_text = chain_data !== null && typeof chain_data === "object" ? chain_data.certificate_chain_pem : chain_data;
      if (typeof chain_text === "string" && chain_text.trim() !== "") { certificate_chain_pem_texts_by_name[`device_certificate_chain:${device_name}`] = chain_text; }
    }
  }
  const read_a_text_member_or_null = (member_name) => (typeof document[member_name] === "string" ? document[member_name] : null);
  const has_a_software_private_key = typeof document.private_key_pem === "string" && document.private_key_pem.trim() !== "";
  return {
    agent_identity_urn: read_a_text_member_or_null("agent_identity_urn"), trust_tier: read_a_text_member_or_null("trust_tier"), key_algorithm: read_a_text_member_or_null("key_algorithm"),
    hsm_key_reference: read_a_text_member_or_null("hsm_key_reference"), enrolled_at: read_a_text_member_or_null("enrolled_at"),
    local_signing_device_type: decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(
      read_a_text_member_or_null("hsm_key_reference"), read_a_text_member_or_null("trust_tier"), read_a_text_member_or_null("key_algorithm"), has_a_software_private_key),
    identity_has_a_software_private_key_in_its_credentials_file: has_a_software_private_key, certificate_chain_pem_texts_by_name };
}

// ------------------------------------------------------------------------------------------------------------------------------------------------ small readers

function refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets) {
  if (!(message_octets instanceof Uint8Array)) { throw new OneIdIdentitySignerRefused("message_is_not_a_bytes_value", "the message to sign must be a Buffer or a Uint8Array"); }
  if (message_octets.length < 1 || message_octets.length > MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN) {
    throw new OneIdIdentitySignerRefused("message_size_is_not_accepted", `the message must have 1 to ${MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN} octets`);
  }
  return Buffer.from(message_octets);
}

function make_the_message_signature_from_the_answer_of_the_one_id_signer(answer, route_name, local_signing_device_type) {
  if (answer === null || typeof answer !== "object" || Array.isArray(answer)) {
    throw new OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the 1id signer is not a JSON object");
  }
  const signature_text = answer.signature_b64;
  if (typeof signature_text !== "string" || signature_text === "") { throw new OneIdIdentitySignerRefused("signer_answer_has_no_signature", "the answer of the 1id signer has no signature_b64 text"); }
  if (!PATTERN_OF_STANDARD_BASE64_TEXT.test(signature_text)) { throw new OneIdIdentitySignerRefused("signer_signature_is_not_base64", "the signature_b64 text of the 1id signer is not base64"); }
  const signature_octets = Buffer.from(signature_text, "base64");
  if (signature_octets.length < 1 || signature_octets.length > MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER) {
    throw new OneIdIdentitySignerRefused("signer_signature_size_is_not_accepted", "the signature of the 1id signer is empty or far too long");
  }
  const algorithm_text = typeof answer.algorithm === "string" && answer.algorithm.length <= 64 ? answer.algorithm : null;
  const public_facts = {};
  for (const member_name of NAMES_OF_THE_PUBLIC_MEMBERS_OF_A_SIGNER_ANSWER_THAT_ARE_KEPT) {
    const member_value = answer[member_name];
    if ((typeof member_value === "string" || Number.isInteger(member_value)) && String(member_value).length <= 64) { public_facts[member_name] = member_value; }
  }
  const short_name = algorithm_text === null ? null : (Object.hasOwn(SHORT_NAMES_OF_THE_SIGNATURE_SCHEMES_BY_THE_TEXT_OF_THE_HELPER, algorithm_text)
    ? SHORT_NAMES_OF_THE_SIGNATURE_SCHEMES_BY_THE_TEXT_OF_THE_HELPER[algorithm_text] : algorithm_text);
  return new MessageSignatureOfTheOneIdIdentityKey(signature_octets, short_name, algorithm_text, route_name, local_signing_device_type, public_facts);
}

// --------------------------------------------------------------------------------------------------------------------------------------- the route: the helper program

export function compute_the_sha256_hexadecimal_of_a_file(file_path) {
  return createHash("sha256").update(readFileSync(file_path)).digest("hex");
}

export function find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory) {
  // The helper that the 1id SDK installed (`<credentials directory>/bin/oneid-enroll-<system>-<architecture>[.exe]`). Exactly one such file must exist.
  const directory = credentials_directory === undefined ? find_the_one_id_credentials_directory_of_this_machine() : credentials_directory;
  const binary_directory = join(directory, "bin");
  let candidates = [];
  try {
    candidates = readdirSync(binary_directory).filter((file_name) => file_name.startsWith("oneid-enroll-") && (/^[^.]*$/.test(file_name) || file_name.toLowerCase().endsWith(".exe"))
      && statSync(join(binary_directory, file_name)).isFile()).sort();
  } catch (problem) {
    candidates = [];
  }
  if (candidates.length !== 1) {
    throw new OneIdIdentitySignerRefused("helper_binary_cannot_be_chosen", `${candidates.length} helper programs named oneid-enroll-* were found in the bin directory of the credentials directory; name the helper`);
  }
  return join(binary_directory, candidates[0]);
}

export function build_the_command_line_of_the_one_id_helper_sign_command(helper_binary_path, message_octets, signing_device_type, piv_serial_number) {
  // `<helper> sign --json --type tpm|yubikey --nonce <base64 of the message> [--serial N]`, as an array whose first element is the helper path.
  const helper_type_name = Object.hasOwn(NAMES_OF_THE_HELPER_TYPE_ARGUMENT_BY_LOCAL_SIGNING_DEVICE_TYPE, signing_device_type) ? NAMES_OF_THE_HELPER_TYPE_ARGUMENT_BY_LOCAL_SIGNING_DEVICE_TYPE[signing_device_type] : undefined;
  if (helper_type_name === undefined) {
    throw new OneIdIdentitySignerRefused("signing_device_type_is_not_available_through_the_helper_route", "the helper route signs with the TPM key (tpm) or the YubiKey PIV key (piv) only");
  }
  const command_line = [String(helper_binary_path), "sign", "--json", "--type", helper_type_name, "--nonce", refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets).toString("base64")];
  if (piv_serial_number !== undefined && piv_serial_number !== null) {
    if (!Number.isInteger(piv_serial_number) || piv_serial_number <= 0 || signing_device_type !== "piv") {
      throw new OneIdIdentitySignerRefused("piv_serial_number_is_not_accepted", "a serial number is a positive integer and belongs to a YubiKey (piv) request");
    }
    command_line.push("--serial", String(piv_serial_number));
  }
  return command_line;
}

function run_the_one_id_helper_binary_and_read_its_json_answer(command_line, timeout_seconds) {
  // Starts the helper (no console window on Windows), waits at most `timeout_seconds`, and resolves with the parsed JSON object of a SUCCESSFUL run. Every failure is a refusal that names the helper's
  // error code but never the arguments.
  return new Promise((resolve, reject) => {
    let the_promise_has_been_settled = false;
    const settle_with_a_refusal = (refusal) => { if (!the_promise_has_been_settled) { the_promise_has_been_settled = true; reject(refusal); } };
    let child_process;
    try {
      child_process = spawn(command_line[0], command_line.slice(1), { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    } catch (problem) {
      settle_with_a_refusal(new OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program could not be started"));
      return;
    }
    const standard_output_chunks = [];
    const timer = setTimeout(() => {
      child_process.kill();
      settle_with_a_refusal(new OneIdIdentitySignerRefused("helper_did_not_answer_in_time", `the helper program did not finish within ${timeout_seconds} seconds`));
    }, timeout_seconds * 1000);
    child_process.stdout.on("data", (chunk) => { standard_output_chunks.push(chunk); });
    child_process.stderr.on("data", () => { /* drained, never kept: it can name paths */ });
    child_process.on("error", (problem) => {
      clearTimeout(timer);
      const is_missing_or_not_executable = problem && (problem.code === "ENOENT" || problem.code === "EACCES");
      settle_with_a_refusal(new OneIdIdentitySignerRefused("helper_binary_is_not_available",
        is_missing_or_not_executable ? "the helper program does not exist at the given path or cannot be executed" : "the helper program could not be started"));
    });
    child_process.on("close", (exit_code) => {
      clearTimeout(timer);
      if (the_promise_has_been_settled) { return; }
      let answer = null;
      const standard_output_text = Buffer.concat(standard_output_chunks).toString("utf8").trim();
      if (standard_output_text !== "") {
        try { answer = JSON.parse(standard_output_text); } catch (problem) { answer = null; }
      }
      if (exit_code !== 0) {
        const error_code = answer !== null && typeof answer === "object" ? answer.error_code : undefined;
        if (typeof error_code === "string" && PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER.test(error_code)) {
          const reason_code = Object.hasOwn(REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER, error_code) ? REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER[error_code] : "helper_reported_an_error";
          const refusal = new OneIdIdentitySignerRefused(reason_code, `the helper program ended with status ${exit_code} and the error code ${error_code}`);
          refusal.helper_error_code = error_code;
          settle_with_a_refusal(refusal);
          return;
        }
        settle_with_a_refusal(new OneIdIdentitySignerRefused("helper_failed", `the helper program ended with status ${exit_code} and no readable error code`));
        return;
      }
      if (answer === null || typeof answer !== "object" || Array.isArray(answer)) {
        settle_with_a_refusal(new OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the helper program is not a JSON object"));
        return;
      }
      the_promise_has_been_settled = true;
      resolve(answer);
    });
  });
}

export async function sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(
  message_octets, { helper_binary_path, signing_device_type = "tpm", piv_serial_number, timeout_seconds = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE, expected_helper_sha256_hexadecimal } = {}) {
  // Starts `oneid-enroll sign --json --type tpm|yubikey --nonce <base64 of the message>` and returns what the helper signed with the key of the identity's local device (a MessageSignatureOfTheOneIdIdentityKey).
  // When `expected_helper_sha256_hexadecimal` is given, a helper file with another hash is not started.
  const message = refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets);
  if (expected_helper_sha256_hexadecimal !== undefined && expected_helper_sha256_hexadecimal !== null) {
    let hash_of_the_helper_file;
    try { hash_of_the_helper_file = compute_the_sha256_hexadecimal_of_a_file(helper_binary_path); } catch (problem) {
      throw new OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program cannot be read to check its hash");
    }
    if (hash_of_the_helper_file !== String(expected_helper_sha256_hexadecimal).toLowerCase()) {
      throw new OneIdIdentitySignerRefused("helper_binary_hash_is_not_the_expected_one", "the helper program file does not have the expected SHA-256; it was not started");
    }
  }
  const command_line = build_the_command_line_of_the_one_id_helper_sign_command(helper_binary_path, message, signing_device_type, piv_serial_number);
  const answer = await run_the_one_id_helper_binary_and_read_its_json_answer(command_line, timeout_seconds);
  return make_the_message_signature_from_the_answer_of_the_one_id_signer(answer, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, signing_device_type);
}

export async function read_the_version_report_of_the_one_id_helper_binary(helper_binary_path, timeout_seconds = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION) {
  // `<helper> version --json` (it changes nothing) as a JSON object, plus the SHA-256 of the helper file, for a record.
  const report = await run_the_one_id_helper_binary_and_read_its_json_answer([String(helper_binary_path), "version", "--json"], timeout_seconds);
  try {
    return { ...report, sha256_hexadecimal_of_the_helper_file: compute_the_sha256_hexadecimal_of_a_file(helper_binary_path) };
  } catch (problem) {
    throw new OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program cannot be read to compute its hash");
  }
}

export function make_a_message_signer_that_starts_the_one_id_helper_binary(options) {
  // An async function from the message octets to a MessageSignatureOfTheOneIdIdentityKey, route `helper`. `options` are those of the function above (`helper_binary_path` is required).
  return async function sign_the_message_by_starting_the_one_id_helper_binary(message_octets) {
    return sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(message_octets, options);
  };
}

// ------------------------------------------------------------------------------------------------------------ the same route, but WAITING for the helper (for the sealing backend; DECISIONS F63)
// The vault of this library is synchronous (`get_or_create_secret_scalar_for_list` returns the secret, not a promise), so the sealing backend that asks the helper for a signature needs a signer that waits
// for the helper. The functions below are the synchronous twins of `sign_a_message_with_the_one_id_identity_key_through_the_helper_binary` and `make_a_message_signer_that_starts_the_one_id_helper_binary`:
// the same command line, the same reasons for refusal, the same answer reader; only the way the helper is started differs (`spawnSync`, which blocks this process for at most the time limit). Gate C8.8
// runs both twins against the same test double of the helper, case by case, and requires the same outcome.

const THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS = true; // the console-less host of `rog` needs it, exactly as in the asynchronous route above (no run on Linux can show the effect, so check 1 of gate C8.8 reads this line and the `windowsHide` use below as text)

function wait_for_the_one_id_helper_binary_and_read_its_json_answer(command_line, timeout_seconds) {
  const finished_process = spawnSync(command_line[0], command_line.slice(1), {
    stdio: ["ignore", "pipe", "pipe"], windowsHide: THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS, timeout: timeout_seconds * 1000, maxBuffer: 1 << 20 });
  if (finished_process.error !== undefined && finished_process.error !== null) {
    const code_of_the_problem = finished_process.error.code;
    if (code_of_the_problem === "ETIMEDOUT") { throw new OneIdIdentitySignerRefused("helper_did_not_answer_in_time", `the helper program did not finish within ${timeout_seconds} seconds`); }
    throw new OneIdIdentitySignerRefused("helper_binary_is_not_available",
      (code_of_the_problem === "ENOENT" || code_of_the_problem === "EACCES") ? "the helper program does not exist at the given path or cannot be executed" : "the helper program could not be started");
  }
  let answer_of_the_helper = null;
  const text_that_the_helper_printed = Buffer.from(finished_process.stdout).toString("utf8").trim();
  if (text_that_the_helper_printed !== "") {
    try { answer_of_the_helper = JSON.parse(text_that_the_helper_printed); } catch (_problem) { answer_of_the_helper = null; }
  }
  if (finished_process.status !== 0) {
    const error_code_of_the_helper = answer_of_the_helper !== null && typeof answer_of_the_helper === "object" ? answer_of_the_helper.error_code : undefined;
    if (typeof error_code_of_the_helper === "string" && PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER.test(error_code_of_the_helper)) {
      const reason_code_of_the_refusal = Object.hasOwn(REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER, error_code_of_the_helper)
        ? REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER[error_code_of_the_helper] : "helper_reported_an_error";
      const refusal_with_the_error_code = new OneIdIdentitySignerRefused(reason_code_of_the_refusal, `the helper program ended with status ${finished_process.status} and the error code ${error_code_of_the_helper}`);
      refusal_with_the_error_code.helper_error_code = error_code_of_the_helper;
      throw refusal_with_the_error_code;
    }
    throw new OneIdIdentitySignerRefused("helper_failed", `the helper program ended with status ${finished_process.status} and no readable error code`);
  }
  if (answer_of_the_helper === null || typeof answer_of_the_helper !== "object" || Array.isArray(answer_of_the_helper)) {
    throw new OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the helper program is not a JSON object");
  }
  return answer_of_the_helper;
}

function refuse_unless_the_helper_file_has_the_pinned_hash_when_a_hash_is_pinned(helper_binary_path, pinned_helper_sha256_hexadecimal) {
  // The same rule as in the asynchronous route: no pin (undefined or null) means no check; a pin that is an empty text is a pin (and fails); upper case digits are accepted.
  if (pinned_helper_sha256_hexadecimal === undefined || pinned_helper_sha256_hexadecimal === null) { return; }
  let sha256_hexadecimal_of_the_helper_file_before_it_is_started;
  try { sha256_hexadecimal_of_the_helper_file_before_it_is_started = compute_the_sha256_hexadecimal_of_a_file(helper_binary_path); } catch (_problem) {
    throw new OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program file cannot be read, so its hash cannot be checked before it is started");
  }
  if (sha256_hexadecimal_of_the_helper_file_before_it_is_started !== String(pinned_helper_sha256_hexadecimal).toLowerCase()) {
    throw new OneIdIdentitySignerRefused("helper_binary_hash_is_not_the_expected_one", "the helper program file has another SHA-256 than the expected one, so it was not started");
  }
}

export function sign_a_message_with_the_one_id_identity_key_through_the_helper_binary_and_wait_for_the_answer(
  message_octets, { helper_binary_path, signing_device_type = "tpm", piv_serial_number, timeout_seconds = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE, expected_helper_sha256_hexadecimal: pinned_helper_sha256_hexadecimal } = {}) {
  // Synchronous twin of `sign_a_message_with_the_one_id_identity_key_through_the_helper_binary` (see the comment above): returns a MessageSignatureOfTheOneIdIdentityKey or throws OneIdIdentitySignerRefused.
  const message = refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets);
  refuse_unless_the_helper_file_has_the_pinned_hash_when_a_hash_is_pinned(helper_binary_path, pinned_helper_sha256_hexadecimal);
  const command_line = build_the_command_line_of_the_one_id_helper_sign_command(helper_binary_path, message, signing_device_type, piv_serial_number);
  return make_the_message_signature_from_the_answer_of_the_one_id_signer(
    wait_for_the_one_id_helper_binary_and_read_its_json_answer(command_line, timeout_seconds), NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, signing_device_type);
}

export function make_a_message_signer_that_starts_the_one_id_helper_binary_and_waits_for_the_answer(options) {
  // A SYNCHRONOUS function from the message octets to a MessageSignatureOfTheOneIdIdentityKey, route `helper`: what the sealing backend takes in JavaScript. `options` are those of the function above.
  return function sign_the_message_by_starting_the_one_id_helper_binary_and_waiting_for_it(message_octets) {
    return sign_a_message_with_the_one_id_identity_key_through_the_helper_binary_and_wait_for_the_answer(message_octets, options);
  };
}
