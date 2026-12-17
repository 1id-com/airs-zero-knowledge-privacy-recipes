// R7 Bound Fact (draft Section 5.7, Appendix B "Bound Fact (R7)"): binding = SHA-256(challenge || nickname), each value encoded as 32 octets
// (big-endian). Mirror of the Python module.
import { createHash, timingSafeEqual } from "node:crypto";
import { BN254_SCALAR_FIELD_PRIME } from "../../../javascript/src/core/bn254_field_and_baby_jubjub_constants.mjs";

function require_canonical_field_element(value, description_of_the_value) {
  if (typeof value !== "bigint") { throw new TypeError(`${description_of_the_value} must be a bigint`); }
  if (value < 0n || value >= BN254_SCALAR_FIELD_PRIME) { throw new RangeError(`${description_of_the_value} is not a canonical field element`); }
}

function field_element_as_thirty_two_octets_big_endian(value) {
  return Buffer.from(value.toString(16).padStart(64, "0"), "hex");
}

export function compute_bound_fact_binding_octets(challenge, nickname) {
  require_canonical_field_element(challenge, "challenge");
  require_canonical_field_element(nickname, "nickname");
  return new Uint8Array(createHash("sha256")
    .update(field_element_as_thirty_two_octets_big_endian(challenge)).update(field_element_as_thirty_two_octets_big_endian(nickname)).digest());
}

export function compute_bound_fact_binding_hexadecimal(challenge, nickname) {
  return Buffer.from(compute_bound_fact_binding_octets(challenge, nickname)).toString("hex");
}

export function is_bound_fact_binding_correct_for_challenge_and_nickname(binding_hexadecimal, challenge, nickname) {
  // Recompute and compare in constant time. Any non-canonical spelling of the binding (uppercase, wrong length) is simply not equal.
  const expected = Buffer.from(compute_bound_fact_binding_hexadecimal(challenge, nickname), "ascii");
  if (typeof binding_hexadecimal !== "string" || binding_hexadecimal.length !== expected.length) { return false; }
  const offered = Buffer.from(binding_hexadecimal, "utf8");
  return offered.length === expected.length && timingSafeEqual(offered, expected);
}
