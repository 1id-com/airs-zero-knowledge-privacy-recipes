// The reference agent's secret store: ONE independent random secret PER LIST (draft rule 5), each kept sealed at rest (rule 7; contract RC-19 and RC-16). Mirror of the Python module.
//
//   const vault = new PerListSecretVault("~/.airs/secrets", new SoftwareKeyFileSealingBackend("~/.airs/keys/vault.key"));
//   const secret = vault.get_or_create_secret_scalar_for_list("shop-members");      // a bigint: created on first use, opened on later uses
//   const commitment = vault.get_commitment_wire_text_for_list("shop-members");     // what the agent sends to the List Publisher
//
// Lists are public, so one secret on two lists would put the same commitment on both and show that one agent is on both: every list therefore gets its own secret, drawn
// independently, and no secret is derived from another. The file format is spec/protocol_conventions.json "agent_secret_vault" (the Python vault reads and writes the same files).
// The vault never prints, logs or throws a secret.
import { createHash, randomBytes, randomInt } from "node:crypto";
import { closeSync, existsSync, linkSync, mkdirSync, openSync, readFileSync, readdirSync, statSync, unlinkSync, writeSync, fsyncSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import { BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L } from "../core/bn254_field_and_baby_jubjub_constants.mjs";
import { compute_list_entry_from_public_key_point } from "../core/hash_uses_with_domain_separation_labels.mjs";
import { PROTOCOL_CONVENTIONS, encode_field_element_as_wire_text } from "../core/protocol_conventions_and_encodings.mjs";
import { SEALED_SECRET_FORMAT_TEXT, SECRET_PLAINTEXT_OCTETS, SealedSecretCannotBeOpened } from "./secret_sealing_backends.mjs";

const LIST_NAME_PATTERN = new RegExp(PROTOCOL_CONVENTIONS.signed_root_record.list_name_pattern);
export const SEALED_FILE_NAME_SUFFIX = ".sealed.json";
const ENVELOPE_MEMBER_NAMES = ["format", "sealing_backend", "list_name"];

export function generate_fresh_canonical_secret_scalar() {
  // Uniform in [1, l - 1] by rejection sampling of 251-bit values from the operating system's cryptographically secure generator.
  const mask_of_251_bits = (1n << 251n) - 1n;
  for (;;) {
    const candidate = BigInt("0x" + randomBytes(32).toString("hex")) & mask_of_251_bits;
    if (candidate >= 1n && candidate < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L) { return candidate; }
  }
}

export function require_valid_list_name(list_name) {
  if (!(typeof list_name === "string" && LIST_NAME_PATTERN.test(list_name))) { throw new RangeError("the list name does not match the list name pattern of the specification"); }
  return list_name;
}

export function compute_sealed_file_name_for_list(list_name) {
  return createHash("sha256").update(Buffer.from(require_valid_list_name(list_name), "utf8")).digest("hex") + SEALED_FILE_NAME_SUFFIX;
}

function expand_leading_tilde(path_text) {
  return path_text === "~" || path_text.startsWith("~/") ? join(homedir(), path_text.slice(1)) : path_text;
}

export class PerListSecretVault {
  // A directory with one sealed file per list. Two processes that create the secret of one list at the same moment end with ONE file (exclusive link).
  #vault_directory;
  #sealing_backend;

  constructor(vault_directory, sealing_backend) {
    this.#vault_directory = resolve(expand_leading_tilde(String(vault_directory)));
    this.#sealing_backend = sealing_backend;
    mkdirSync(this.#vault_directory, { recursive: true, mode: 0o700 });
  }

  toString() { return `PerListSecretVault(vault_directory=${JSON.stringify(this.#vault_directory)}, sealing_backend=${String(this.#sealing_backend)})`; }

  #path_of_sealed_file_for_list(list_name) { return join(this.#vault_directory, compute_sealed_file_name_for_list(list_name)); }

  has_secret_for_list(list_name) { return existsSync(this.#path_of_sealed_file_for_list(list_name)); }

  #open_sealed_file(list_name, sealed_file_path) {
    let record;
    try { record = JSON.parse(readFileSync(sealed_file_path, "utf8")); } catch (_problem) { throw new SealedSecretCannotBeOpened("the sealed file cannot be read as JSON"); }
    if (record === null || typeof record !== "object" || Array.isArray(record) || !ENVELOPE_MEMBER_NAMES.every((member_name) => Object.prototype.hasOwnProperty.call(record, member_name))) {
      throw new SealedSecretCannotBeOpened("the sealed file lacks format, sealing_backend or list_name");
    }
    if (record.format !== SEALED_SECRET_FORMAT_TEXT) { throw new SealedSecretCannotBeOpened("the sealed file has another format"); }
    if (record.sealing_backend !== this.#sealing_backend.sealing_backend_identifier_text) { throw new SealedSecretCannotBeOpened("the sealed file was made by another sealing backend"); }
    if (record.list_name !== list_name) { throw new SealedSecretCannotBeOpened("the sealed file is for another list"); }
    const backend_members = {};
    for (const [member_name, member_value] of Object.entries(record)) {
      if (!ENVELOPE_MEMBER_NAMES.includes(member_name)) { backend_members[member_name] = member_value; }
    }
    const secret_octets = this.#sealing_backend.unseal_secret_octets_for_list(list_name, backend_members);
    if (secret_octets.length !== SECRET_PLAINTEXT_OCTETS) { throw new SealedSecretCannotBeOpened("the sealed value has the wrong length"); }
    const secret_scalar = BigInt("0x" + Buffer.from(secret_octets).toString("hex"));
    if (!(secret_scalar >= 1n && secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)) { throw new SealedSecretCannotBeOpened("the sealed value is not a canonical secret"); }
    return secret_scalar;
  }

  get_or_create_secret_scalar_for_list(list_name) {
    // The secret of this list: opened from its sealed file, or drawn fresh, sealed, written (owner-only) and returned when the list has none yet.
    const sealed_file_path = this.#path_of_sealed_file_for_list(list_name);
    if (existsSync(sealed_file_path)) { return this.#open_sealed_file(list_name, sealed_file_path); }
    const secret_scalar = generate_fresh_canonical_secret_scalar();
    const backend_members = this.#sealing_backend.seal_secret_octets_for_list(list_name, Buffer.from(secret_scalar.toString(16).padStart(2 * SECRET_PLAINTEXT_OCTETS, "0"), "hex"));
    const record = { format: SEALED_SECRET_FORMAT_TEXT, sealing_backend: this.#sealing_backend.sealing_backend_identifier_text, list_name, ...backend_members };
    const temporary_file_path = `${sealed_file_path}.${process.pid}.${randomInt(0, 2 ** 31).toString(16)}.tmp`;
    const file_descriptor = openSync(temporary_file_path, "wx", 0o600);
    try {
      try { writeSync(file_descriptor, JSON.stringify(record, null, 1) + "\n"); } finally { closeSync(file_descriptor); }
      try {
        linkSync(temporary_file_path, sealed_file_path); // fails when another process won the race: then ITS secret is the secret of this list
      } catch (problem) {
        if (problem && problem.code === "EEXIST") { return this.#open_sealed_file(list_name, sealed_file_path); }
        throw problem;
      }
    } finally {
      try { unlinkSync(temporary_file_path); } catch (problem) { if (!(problem && problem.code === "ENOENT")) { throw problem; } }
    }
    return secret_scalar;
  }

  get_commitment_for_list(list_name) {
    // The entry that goes on the list: H(list-entry label, P(secret)) as a bigint.
    return compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(this.get_or_create_secret_scalar_for_list(list_name)));
  }

  get_commitment_wire_text_for_list(list_name) { return encode_field_element_as_wire_text(this.get_commitment_for_list(list_name)); }

  list_names_with_a_secret() {
    const names = [];
    for (const file_name of readdirSync(this.#vault_directory).sort()) {
      if (!file_name.endsWith(SEALED_FILE_NAME_SUFFIX)) { continue; }
      try {
        const list_name = JSON.parse(readFileSync(join(this.#vault_directory, file_name), "utf8")).list_name;
        if (file_name === compute_sealed_file_name_for_list(list_name)) { names.push(list_name); }
      } catch (_problem) {
        continue;
      }
    }
    return names;
  }

  forget_secret_for_list(list_name) {
    // Deletes the sealed file of the list (after overwriting its content). True when there was one. The secret cannot be recovered afterwards: the agent must join the list again.
    const sealed_file_path = this.#path_of_sealed_file_for_list(list_name);
    if (!existsSync(sealed_file_path)) { return false; }
    const size_in_octets = statSync(sealed_file_path).size;
    const file_descriptor = openSync(sealed_file_path, "r+");
    try { writeSync(file_descriptor, randomBytes(size_in_octets)); fsyncSync(file_descriptor); } finally { closeSync(file_descriptor); }
    unlinkSync(sealed_file_path);
    return true;
  }
}
