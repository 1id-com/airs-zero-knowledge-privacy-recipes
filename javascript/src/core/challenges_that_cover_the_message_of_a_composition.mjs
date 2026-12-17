// The challenge that ties a presentation of recipe R1, R2 or R3 to the message of a composition (recipes R9 to R15). Mirror of the Python module of the same name; see it for the
// explanation. challenge = the first 31 octets of SHA-256("airs-zkpr-v1/composition-challenge/" || composition name || 0x00 || the fresh challenge (32 octets, big-endian) || SHA-256(message)).
import { createHash } from "node:crypto";
import { CHALLENGE_RANDOM_OCTETS, decode_challenge_from_wire_text, encode_field_element_as_wire_text } from "./protocol_conventions_and_encodings.mjs";

export const COMPOSITION_CHALLENGE_PREFIX_TEXT = "airs-zkpr-v1/composition-challenge/";
const COMPOSITION_NAME_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
export const MAXIMUM_OCTETS_OF_A_COMPOSITION_NAME = 40;

export function derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(composition_name, fresh_challenge_wire_text_of_the_relying_party, message_octets) {
  // Throws RangeError for a composition name that is not lowercase words joined by hyphens or a fresh challenge that is not a canonical non-zero wire text; TypeError for a message that is not bytes.
  if (typeof composition_name !== "string" || composition_name.length > MAXIMUM_OCTETS_OF_A_COMPOSITION_NAME || !COMPOSITION_NAME_PATTERN.test(composition_name)) {
    throw new RangeError("the composition name must be lowercase letters and digits in words joined by single hyphens, at most 40 characters");
  }
  if (!(message_octets instanceof Uint8Array)) { throw new TypeError("the message must be bytes"); }
  const fresh_challenge_integer = decode_challenge_from_wire_text(fresh_challenge_wire_text_of_the_relying_party);
  const fresh_challenge_octets = Buffer.from(fresh_challenge_integer.toString(16).padStart(64, "0"), "hex");
  const digest = createHash("sha256")
    .update(Buffer.from(COMPOSITION_CHALLENGE_PREFIX_TEXT + composition_name, "ascii")).update(Buffer.from([0])).update(fresh_challenge_octets)
    .update(createHash("sha256").update(message_octets).digest()).digest();
  const challenge_integer = BigInt("0x" + digest.subarray(0, CHALLENGE_RANDOM_OCTETS).toString("hex"));
  if (challenge_integer === 0n) { throw new RangeError("the derived challenge is zero (a probability of 2^-248 event): ask the relying party for another fresh challenge"); }
  return encode_field_element_as_wire_text(challenge_integer);
}
