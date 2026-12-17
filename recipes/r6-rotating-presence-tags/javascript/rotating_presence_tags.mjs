// R6 Rotating Tags (draft Section 5.6, Appendix B "Rotating Tags (R6)"): no proof, only HMAC-SHA-256. Mirror of the Python module.
// tag(t) is the first 16 octets of HMAC-SHA-256(tag_key, t), where t is the period number as an 8-octet big-endian integer.
// Period numbers are BigInt (they reach 2^64 - 1); a safe-integer Number is accepted and converted.
import { createHmac, timingSafeEqual } from "node:crypto";
import { PROTOCOL_CONVENTIONS } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";

const SPECIFICATION = PROTOCOL_CONVENTIONS.rotating_tag;
export const ROTATING_TAG_OCTET_COUNT = Number(SPECIFICATION.tag_octets);
export const MINIMUM_TAG_KEY_OCTET_COUNT = Number(SPECIFICATION.minimum_tag_key_octets);
export const MAXIMUM_PERIOD_NUMBER = (1n << 64n) - 1n;

export function compute_hmac_sha256_octets(key_octets, message_octets) {
  // The HMAC primitive used here, exposed so that its known answers (RFC 4231) can be checked directly.
  return new Uint8Array(createHmac("sha256", Buffer.from(key_octets)).update(Buffer.from(message_octets)).digest());
}

function require_valid_tag_key(tag_key_octets) {
  if (!(tag_key_octets instanceof Uint8Array)) { throw new TypeError("tag key must be a Uint8Array"); }
  if (tag_key_octets.length < MINIMUM_TAG_KEY_OCTET_COUNT) { throw new RangeError(`tag key must be at least ${MINIMUM_TAG_KEY_OCTET_COUNT} octets`); }
}

function convert_to_valid_period_number(period_number) {
  let value = period_number;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) { throw new TypeError("a Number period must be a safe integer (use BigInt above 2^53 - 1)"); }
    value = BigInt(value);
  }
  if (typeof value !== "bigint") { throw new TypeError("period number must be a BigInt or a safe-integer Number"); }
  if (value < 0n || value > MAXIMUM_PERIOD_NUMBER) { throw new RangeError("period number must be from 0 to 2^64 - 1"); }
  return value;
}

function period_number_as_eight_octets_big_endian(period_number) {
  return Buffer.from(period_number.toString(16).padStart(16, "0"), "hex");
}

export function derive_rotating_presence_tag_octets(tag_key_octets, period_number) {
  require_valid_tag_key(tag_key_octets);
  const period = convert_to_valid_period_number(period_number);
  return compute_hmac_sha256_octets(tag_key_octets, period_number_as_eight_octets_big_endian(period)).slice(0, ROTATING_TAG_OCTET_COUNT);
}

export function derive_rotating_presence_tag_hexadecimal(tag_key_octets, period_number) {
  return Buffer.from(derive_rotating_presence_tag_octets(tag_key_octets, period_number)).toString("hex");
}

export function recognize_rotating_presence_tag_and_return_matching_period(
  observed_tag_hexadecimal, tag_key_octets, current_period_number, accepted_periods_before_current = 1, accepted_periods_after_current = 1) {
  // Returns the period (current, or a neighbour within the accepted window) whose tag equals the observed one, else null.
  // The window is clipped at period 0 and at 2^64 - 1 (no wrap-around). Every candidate is compared in constant time, and all candidates are always compared.
  require_valid_tag_key(tag_key_octets);
  const current_period = convert_to_valid_period_number(current_period_number);
  if (!(Number.isInteger(accepted_periods_before_current) && Number.isInteger(accepted_periods_after_current)
        && accepted_periods_before_current >= 0 && accepted_periods_before_current <= 16 && accepted_periods_after_current >= 0 && accepted_periods_after_current <= 16)) {
    throw new RangeError("the accepted window must be 0..16 periods on each side");
  }
  if (typeof observed_tag_hexadecimal !== "string" || !new RegExp(`^[0-9a-f]{${2 * ROTATING_TAG_OCTET_COUNT}}$`).test(observed_tag_hexadecimal)) { return null; }
  const observed_tag_octets = Buffer.from(observed_tag_hexadecimal, "hex");
  const first_period = current_period - BigInt(accepted_periods_before_current) < 0n ? 0n : current_period - BigInt(accepted_periods_before_current);
  const last_period = current_period + BigInt(accepted_periods_after_current) > MAXIMUM_PERIOD_NUMBER ? MAXIMUM_PERIOD_NUMBER : current_period + BigInt(accepted_periods_after_current);
  let matching_period = null;
  for (let candidate_period = first_period; candidate_period <= last_period; candidate_period++) {
    const candidate_tag = Buffer.from(derive_rotating_presence_tag_octets(tag_key_octets, candidate_period));
    if (timingSafeEqual(candidate_tag, observed_tag_octets) && matching_period === null) { matching_period = candidate_period; }
  }
  return matching_period;
}
