// Sealing of an agent's secrets at rest: the backends that PerListSecretVault uses (draft rule 7 "Protect the secret"; contract RC-16). Mirror of the Python module of the same name.
//
// A backend turns 32 octets of secret into a few text members (which the vault writes into the sealed file) and back. Every backend binds what it seals to the LIST NAME and to its own
// identifier through authenticated associated data (spec/protocol_conventions.json "agent_secret_vault"), so a sealed secret cannot be moved to another list.
//
// Only the SOFTWARE KEY FILE backend lives here: it is the documented fallback for machines without a hardware key. It protects against disclosure through logs, copies and backups of the
// sealed files, NOT against an attacker who can also read the key file. Hardware backends (TPM, PIV) implement the same two methods and replace it where hardware exists.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, statSync, writeSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { PROTOCOL_CONVENTIONS } from "../core/protocol_conventions_and_encodings.mjs";

const VAULT_SPECIFICATION = PROTOCOL_CONVENTIONS.agent_secret_vault;
export const SEALED_SECRET_FORMAT_TEXT = VAULT_SPECIFICATION.sealed_secret_format_text;
export const SECRET_PLAINTEXT_OCTETS = 32;
const SOFTWARE_SPECIFICATION = VAULT_SPECIFICATION.software_backend;
export const SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER = SOFTWARE_SPECIFICATION.identifier;
const KEY_OCTETS = Number(SOFTWARE_SPECIFICATION.key_octets);
const NONCE_OCTETS = Number(SOFTWARE_SPECIFICATION.nonce_octets);
const TAG_OCTETS = Number(SOFTWARE_SPECIFICATION.tag_octets);
const KEY_FILE_TEXT_PATTERN = new RegExp(`^[0-9a-f]{${2 * KEY_OCTETS}}\\n$`);
const STANDARD_BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;

export class SealedSecretCannotBeOpened extends Error {
  // A sealed secret is malformed, belongs to another list or backend, was changed, or its key is wrong. The message never contains secret material.
  constructor(message) {
    super(message);
    this.name = "SealedSecretCannotBeOpened";
  }
}

export function build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(sealing_backend_identifier, list_name) {
  return Buffer.from(`${SEALED_SECRET_FORMAT_TEXT}|${sealing_backend_identifier}|${list_name}`, "utf8");
}

export function decode_standard_base64_text_strictly(text, description_of_the_value) {
  // Standard alphabet, padded, no whitespace, and the text must be the canonical encoding of the octets it decodes to.
  if (typeof text !== "string" || !STANDARD_BASE64_PATTERN.test(text)) { throw new SealedSecretCannotBeOpened(`${description_of_the_value} is not standard base64 text`); }
  const octets = Buffer.from(text, "base64");
  if (octets.toString("base64") !== text) { throw new SealedSecretCannotBeOpened(`${description_of_the_value} is not the canonical base64 encoding of its octets`); }
  return octets;
}

export class SecretSealingBackend {
  // What the vault needs from a place that can seal 32 octets of secret to this machine. Subclasses implement the three members below.
  get sealing_backend_identifier_text() { throw new Error("not implemented by this backend"); }
  seal_secret_octets_for_list(_list_name, _secret_octets) { throw new Error("not implemented by this backend"); }
  unseal_secret_octets_for_list(_list_name, _backend_members) { throw new Error("not implemented by this backend"); }
}

export class SoftwareKeyFileSealingBackend extends SecretSealingBackend {
  // AES-256-GCM with a 32 octet key kept in a separate key file (created once, owner-only). The fallback for machines without a hardware key.
  #key_octets;
  #key_file_path;

  constructor(key_file_path) {
    super();
    this.#key_file_path = resolve(String(key_file_path));
    this.#key_octets = SoftwareKeyFileSealingBackend.#load_the_key_file_or_create_it_once(this.#key_file_path);
  }

  toString() { return `SoftwareKeyFileSealingBackend(key_file_path=${JSON.stringify(this.#key_file_path)})`; }

  get sealing_backend_identifier_text() { return SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER; }

  static #read_and_check_key_file(key_file_path) {
    if (process.platform !== "win32" && (statSync(key_file_path).mode & 0o077) !== 0) {
      throw new SealedSecretCannotBeOpened("the key file can be read by other users: restrict it to its owner (chmod 600) and try again");
    }
    const key_file_text = readFileSync(key_file_path, "ascii");
    if (!KEY_FILE_TEXT_PATTERN.test(key_file_text)) { throw new SealedSecretCannotBeOpened(`the key file is not ${2 * KEY_OCTETS} lowercase hexadecimal digits and one line feed`); }
    return Buffer.from(key_file_text.trim(), "hex");
  }

  static #load_the_key_file_or_create_it_once(key_file_path) {
    if (existsSync(key_file_path)) { return SoftwareKeyFileSealingBackend.#read_and_check_key_file(key_file_path); }
    mkdirSync(dirname(key_file_path), { recursive: true, mode: 0o700 });
    const new_key_octets = randomBytes(KEY_OCTETS);
    let file_descriptor;
    try {
      file_descriptor = openSync(key_file_path, "wx", 0o600);
    } catch (problem) {
      if (problem && problem.code === "EEXIST") { return SoftwareKeyFileSealingBackend.#read_and_check_key_file(key_file_path); } // another process created it a moment ago: use its key
      throw problem;
    }
    try { writeSync(file_descriptor, new_key_octets.toString("hex") + "\n"); } finally { closeSync(file_descriptor); }
    return new_key_octets;
  }

  seal_secret_octets_for_list(list_name, secret_octets) {
    if (!(secret_octets instanceof Uint8Array && secret_octets.length === SECRET_PLAINTEXT_OCTETS)) { throw new RangeError(`the secret must be exactly ${SECRET_PLAINTEXT_OCTETS} octets`); }
    const nonce_octets = randomBytes(NONCE_OCTETS);
    const cipher = createCipheriv("aes-256-gcm", this.#key_octets, nonce_octets, { authTagLength: TAG_OCTETS });
    cipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER, list_name));
    const ciphertext_and_tag_octets = Buffer.concat([cipher.update(Buffer.from(secret_octets)), cipher.final(), cipher.getAuthTag()]);
    return { nonce_base64: nonce_octets.toString("base64"), ciphertext_and_tag_base64: ciphertext_and_tag_octets.toString("base64") };
  }

  unseal_secret_octets_for_list(list_name, backend_members) {
    const member_names = Object.keys(backend_members).sort();
    if (member_names.length !== 2 || member_names[0] !== "ciphertext_and_tag_base64" || member_names[1] !== "nonce_base64") {
      throw new SealedSecretCannotBeOpened("the sealed file has other members than this backend writes");
    }
    const nonce_octets = decode_standard_base64_text_strictly(backend_members.nonce_base64, "nonce_base64");
    const ciphertext_and_tag_octets = decode_standard_base64_text_strictly(backend_members.ciphertext_and_tag_base64, "ciphertext_and_tag_base64");
    if (nonce_octets.length !== NONCE_OCTETS || ciphertext_and_tag_octets.length !== SECRET_PLAINTEXT_OCTETS + TAG_OCTETS) {
      throw new SealedSecretCannotBeOpened("the nonce or the ciphertext has the wrong length");
    }
    const decipher = createDecipheriv("aes-256-gcm", this.#key_octets, nonce_octets, { authTagLength: TAG_OCTETS });
    decipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER, list_name));
    decipher.setAuthTag(ciphertext_and_tag_octets.subarray(SECRET_PLAINTEXT_OCTETS));
    try {
      return Buffer.concat([decipher.update(ciphertext_and_tag_octets.subarray(0, SECRET_PLAINTEXT_OCTETS)), decipher.final()]);
    } catch (_problem) {
      throw new SealedSecretCannotBeOpened("the sealed secret does not open: wrong key, changed file, or a file made for another list");
    }
  }
}
