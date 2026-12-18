// R13 Private Allowance (draft Section 5.13). Mirror of the Python module of the same name; see it for the design (Chaum-style denominations over the blind RSA signatures of RFC 9474), what
// the composition does NOT do, and the order of the checks. Differences of form only: octet strings are Buffers (hexadecimal texts in the requests, as in Python), keys and blinding inverses
// are BigInt values, and the grant verification is async because the zero-knowledge presentation is verified by the (async) R3 recipe.
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { derive_a_challenge_wire_text_that_covers_the_message_of_a_composition } from "../../../javascript/src/core/challenges_that_cover_the_message_of_a_composition.mjs";
import {
  decode_lowercase_hexadecimal_text_of_exact_octet_count, encode_field_element_as_wire_text, generate_fresh_random_challenge_field_element } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import {
  BlindSignatureRefused, blind_a_prepared_message_for_the_mint, finalize_a_blind_signature_or_refuse, look_up_a_rsabssa_variant_or_refuse, prepare_a_message_for_blind_signing,
  sign_a_blinded_message_with_the_mint_key, verify_a_finished_rsabssa_signature } from "../../../javascript/src/core/rsa_blind_signatures_of_rfc_9474.mjs";
import {
  create_one_participation_presentation, verify_one_participation_presentation } from "../../r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";

export const COMPOSITION_NAME_FOR_CHALLENGES = "private-allowance";
export const RSABSSA_VARIANT_NAME = "RSABSSA-SHA384-PSS-Randomized";
export const TOKEN_LABEL_TEXT = "airs-zkpr-v1/allowance-token";
export const NULLIFIER_LABEL_TEXT = "airs-zkpr-v1/allowance-nullifier";
export const GRANT_REQUEST_LABEL_TEXT = "airs-zkpr-v1/allowance-grant-request";
export const SPEND_REQUEST_LABEL_TEXT = "airs-zkpr-v1/allowance-spend-request";
export const DEFAULT_DENOMINATIONS = Object.freeze([1, 2, 4, 8, 16]);
export const SERIAL_OCTET_COUNT = 32;
export const MESSAGE_PREFIX_OCTET_COUNT = 32;
export const MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST = 64;
export const MAXIMUM_OCTETS_OF_A_MEMO = 200;
export const MAXIMUM_DENOMINATION = 65535;
export const MAXIMUM_AMOUNT = 2 ** 31 - 1;
export const DEFAULT_PERIOD_TEXT_MAXIMUM_OCTETS = 40;

// What `util.inspect` (and so what Node prints to its console) shows of an object is decided by this symbol (no import is needed: it is a registered symbol). An object that holds a secret in a PUBLIC property would
// have all of it printed: the pending request and the pending piece did (serials, prefixes and signatures of the tokens that a spend hands over, serials and prefixes of the tokens that a grant
// blinds), while the Python classes showed only `PendingRequest(piece_count=N)`. Found by the rows of gate C7.5 that show the pending objects to the scan for secrets.
const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

export class AllowanceRefused extends Error {
  // An input is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in Python); messages never contain a key, a serial or a blinding factor.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "AllowanceRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function is_a_whole_number_in_range(value, lowest, highest) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= lowest && value <= highest;
}

function has_exactly_these_property_names(value, expected_names) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) { return false; }
  const actual = Object.keys(value).sort();
  const wanted = [...expected_names].sort();
  return actual.length === wanted.length && actual.every((name, index) => name === wanted[index]);
}

function bit_length_of(value) { return value === 0n ? 0 : value.toString(2).length; }

function octet_count_of_a_modulus(modulus_n) { return Math.ceil(bit_length_of(modulus_n) / 8); }

function decode_hexadecimal_of_exact_length_or_refuse(text, octet_count, reason_code) {
  try {
    return Buffer.from(decode_lowercase_hexadecimal_text_of_exact_octet_count(text, octet_count, "a request field"));
  } catch (problem) {
    throw new AllowanceRefused(reason_code, "a field is not lowercase hexadecimal of the right length");
  }
}

function pack_length_prefixed(octets, length_octet_count = 2) {
  const prefix = Buffer.alloc(length_octet_count);
  if (length_octet_count === 1) { prefix.writeUInt8(octets.length); } else { prefix.writeUInt16BE(octets.length); }
  return Buffer.concat([prefix, octets]);
}

function pack_unsigned(value, octet_count) {
  const octets = Buffer.alloc(octet_count);
  if (octet_count === 4) { octets.writeUInt32BE(value); } else if (octet_count === 2) { octets.writeUInt16BE(value); } else { octets.writeUInt8(value); }
  return octets;
}

export class DenominationKeyOfTheMint {
  // The mint's RSA key for one denomination. The private exponent is the mint's secret: it lives in a #private field and toJSON never shows it.
  #private_exponent_d;

  constructor(denomination, modulus_n, public_exponent_e, private_exponent_d) {
    this.denomination = denomination;
    this.modulus_n = modulus_n;
    this.public_exponent_e = public_exponent_e;
    this.#private_exponent_d = private_exponent_d;
  }

  toJSON() { return { denomination: this.denomination, modulus_bits: bit_length_of(this.modulus_n) }; }

  sign_a_blinded_message(blinded_message_octets) {
    return sign_a_blinded_message_with_the_mint_key({ modulus_n: this.modulus_n, public_exponent_e: this.public_exponent_e, private_exponent_d: this.#private_exponent_d, blinded_message_octets });
  }
}

export function generate_a_denomination_key_of_2048_bits_for_the_mint(denomination) {
  // A fresh RSA-2048 key (public exponent 65537) for one denomination.
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
  const jwk = privateKey.export({ format: "jwk" });
  const to_bigint = (base64url_text) => BigInt("0x" + Buffer.from(base64url_text, "base64url").toString("hex"));
  return new DenominationKeyOfTheMint(denomination, to_bigint(jwk.n), to_bigint(jwk.e), to_bigint(jwk.d));
}

export function compute_the_signed_message_octets_of_a_token(mint_identifier, denomination, serial_octets) {
  // What the mint's blind signature is about: label || 0x00 || identifier length (1) || mint identifier (ASCII) || denomination (2, big-endian) || serial (32).
  const identifier_octets = Buffer.from(mint_identifier, "ascii");
  return Buffer.concat([Buffer.from(TOKEN_LABEL_TEXT, "ascii"), Buffer.from([0]), pack_unsigned(identifier_octets.length, 1), identifier_octets, pack_unsigned(denomination, 2), Buffer.from(serial_octets)]);
}

export function compute_the_nullifier_hexadecimal_of_a_token(denomination, prepared_message_octets) {
  // The record that a token was spent: SHA-256 of label || 0x00 || denomination (2) || the prepared (randomized) message.
  return createHash("sha256").update(Buffer.from(NULLIFIER_LABEL_TEXT, "ascii")).update(Buffer.from([0])).update(pack_unsigned(denomination, 2)).update(prepared_message_octets).digest("hex");
}

export function decompose_an_amount_into_denominations(amount, denominations = DEFAULT_DENOMINATIONS) {
  // Greedy, largest first: 21 gives [16, 4, 1]; 40 gives [16, 16, 8]. Refuses an amount that the denominations cannot make.
  if (!is_a_whole_number_in_range(amount, 0, MAXIMUM_AMOUNT)) { throw new AllowanceRefused("amount_invalid", "an amount is a whole number"); }
  let remaining = amount;
  const pieces = [];
  for (const denomination of [...denominations].sort((first, second) => second - first)) {
    while (remaining >= denomination) {
      pieces.push(denomination);
      remaining -= denomination;
      // Stop at the limit while the list is still short. The largest amount that passes the range test (2 ** 31 - 1) needs 134 million pieces of 16: building that list first took seconds and gigabytes
      // (in JavaScript it ends the process). The reason code is the same as that of an amount that the denominations cannot make, so what a caller sees does not change (found by reading while the
      // mutation checks of gate C7.5 were written; check 1 of that gate refuses 2 ** 31 - 1 within two seconds).
      if (pieces.length > MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST) { throw new AllowanceRefused("amount_invalid", "this amount needs more pieces than one request may hold"); }
    }
  }
  if (remaining !== 0) { throw new AllowanceRefused("amount_invalid", "the denominations cannot make this amount"); }
  return pieces;
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the requests

function require_a_well_formed_period_text(period_text) {
  const refused = new AllowanceRefused("grant_request_malformed", "a period is a short text without | and control characters");
  if (typeof period_text !== "string" || period_text.length === 0 || !period_text.isWellFormed()) { throw refused; }
  if (Buffer.byteLength(period_text, "utf8") > DEFAULT_PERIOD_TEXT_MAXIMUM_OCTETS || period_text.includes("|") || [...period_text].some((character) => character.codePointAt(0) < 0x20 || character.codePointAt(0) === 0x7F)) { throw refused; }
  return period_text;
}

function require_a_well_formed_blinded_piece(piece, reason_code) {
  if (!has_exactly_these_property_names(piece, ["denomination", "blinded_message_hexadecimal"])) { throw new AllowanceRefused(reason_code, "a blinded piece has exactly the fields denomination and blinded_message_hexadecimal"); }
  if (!is_a_whole_number_in_range(piece.denomination, 1, MAXIMUM_DENOMINATION)) { throw new AllowanceRefused(reason_code, "a denomination is a whole number from 1 to 65535"); }
  if (typeof piece.blinded_message_hexadecimal !== "string" || piece.blinded_message_hexadecimal.length > 2 * 1024) { throw new AllowanceRefused(reason_code, "a blinded message is hexadecimal text of limited length"); }
}

function require_a_well_formed_grant_request(grant_request) {
  if (!has_exactly_these_property_names(grant_request, ["period", "blinded_messages"])) { throw new AllowanceRefused("grant_request_malformed", "a grant request has exactly the fields period and blinded_messages"); }
  require_a_well_formed_period_text(grant_request.period);
  const pieces = grant_request.blinded_messages;
  if (!(Array.isArray(pieces) && pieces.length >= 1 && pieces.length <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST)) { throw new AllowanceRefused("grant_request_malformed", "blinded_messages is a list of 1 to the maximum number of pieces"); }
  for (const piece of pieces) { require_a_well_formed_blinded_piece(piece, "grant_request_malformed"); }
}

function require_a_well_formed_spend_request(spend_request) {
  if (!has_exactly_these_property_names(spend_request, ["amount", "memo", "tokens", "change"])) { throw new AllowanceRefused("spend_request_malformed", "a spend request has exactly the fields amount, memo, tokens and change"); }
  if (!is_a_whole_number_in_range(spend_request.amount, 1, MAXIMUM_AMOUNT)) { throw new AllowanceRefused("spend_request_malformed", "the amount is a whole number of at least 1"); }
  const { memo, tokens, change } = spend_request;
  if (typeof memo !== "string" || !memo.isWellFormed() || Buffer.byteLength(memo, "utf8") > MAXIMUM_OCTETS_OF_A_MEMO) { throw new AllowanceRefused("spend_request_malformed", "the memo is a well-formed text of limited length"); }
  if (!(Array.isArray(tokens) && tokens.length >= 1 && tokens.length <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST)) { throw new AllowanceRefused("spend_request_malformed", "tokens is a list of 1 to the maximum number of tokens"); }
  if (!(Array.isArray(change) && change.length <= MAXIMUM_TOKENS_OR_CHANGE_PIECES_IN_ONE_REQUEST)) { throw new AllowanceRefused("spend_request_malformed", "change is a list of at most the maximum number of pieces"); }
  for (const token of tokens) {
    if (!has_exactly_these_property_names(token, ["denomination", "message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal"])) {
      throw new AllowanceRefused("spend_request_malformed", "a token has exactly the fields denomination, message_prefix_hexadecimal, serial_hexadecimal and signature_hexadecimal");
    }
    if (!is_a_whole_number_in_range(token.denomination, 1, MAXIMUM_DENOMINATION)) { throw new AllowanceRefused("spend_request_malformed", "a denomination is a whole number from 1 to 65535"); }
    for (const field_name of ["message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal"]) {
      if (typeof token[field_name] !== "string" || token[field_name].length > 2 * 1024) { throw new AllowanceRefused("spend_request_malformed", "a token field is hexadecimal text of limited length"); }
    }
  }
  for (const piece of change) { require_a_well_formed_blinded_piece(piece, "spend_request_malformed"); }
}

export function compute_the_digest_octets_of_a_grant_request(grant_request) {
  // What the grant presentation's challenge covers: SHA-256 over the label, the period and every blinded piece in the order given.
  require_a_well_formed_grant_request(grant_request);
  const pieces = [Buffer.from(GRANT_REQUEST_LABEL_TEXT, "ascii"), Buffer.from([0]), pack_length_prefixed(Buffer.from(grant_request.period, "utf8"), 1), pack_unsigned(grant_request.blinded_messages.length, 2)];
  for (const piece of grant_request.blinded_messages) { pieces.push(pack_unsigned(piece.denomination, 2), pack_length_prefixed(Buffer.from(piece.blinded_message_hexadecimal, "ascii"))); }
  return createHash("sha256").update(Buffer.concat(pieces)).digest();
}

export function compute_the_digest_octets_of_a_spend_request(spend_request) {
  // The identity of a spend request (the mint answers an identical repeat with the same answer).
  require_a_well_formed_spend_request(spend_request);
  const pieces = [Buffer.from(SPEND_REQUEST_LABEL_TEXT, "ascii"), Buffer.from([0]), pack_unsigned(spend_request.amount, 4), pack_length_prefixed(Buffer.from(spend_request.memo, "utf8")), pack_unsigned(spend_request.tokens.length, 2)];
  for (const token of spend_request.tokens) {
    pieces.push(pack_unsigned(token.denomination, 2), pack_length_prefixed(Buffer.from(token.message_prefix_hexadecimal, "ascii")), pack_length_prefixed(Buffer.from(token.serial_hexadecimal, "ascii")),
                pack_length_prefixed(Buffer.from(token.signature_hexadecimal, "ascii")));
  }
  pieces.push(pack_unsigned(spend_request.change.length, 2));
  for (const piece of spend_request.change) { pieces.push(pack_unsigned(piece.denomination, 2), pack_length_prefixed(Buffer.from(piece.blinded_message_hexadecimal, "ascii"))); }
  return createHash("sha256").update(Buffer.concat(pieces)).digest();
}

export function make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint, grant_request) {
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_mint, Buffer.concat([Buffer.from("grant\u0000", "ascii"), compute_the_digest_octets_of_a_grant_request(grant_request)]));
}

export function make_the_campaign_identifier_of_a_grant(period_text) {
  // The R3 campaign: one grant for each hardware unit and period.
  return "allowance-" + require_a_well_formed_period_text(period_text);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the mint

export class AllowanceMint {
  // The grantor. The nullifier check, its recording and the signing of the change happen without an await in between, so two simultaneous spends of one token cannot both win.
  #keys_by_denomination;
  #outstanding_fresh_challenges;
  #spent_nullifiers_hexadecimal;
  #answers_by_spend_request_digest;

  constructor({ mint_identifier, mint_origin, denomination_keys, grant_amount_for_each_unit_and_period }) {
    if (typeof mint_identifier !== "string" || !/^[a-z0-9-]{1,60}$/.test(mint_identifier)) { throw new AllowanceRefused("mint_malformed", "the mint identifier is 1 to 60 lowercase ASCII letters, digits and hyphens"); }
    const keys = denomination_keys instanceof Map ? [...denomination_keys.entries()] : Object.entries(denomination_keys).map(([denomination, key]) => [Number(denomination), key]);
    if (keys.length === 0 || keys.some(([denomination, key]) => key.denomination !== denomination)) { throw new AllowanceRefused("mint_malformed", "the mint needs a key for each denomination, filed under that denomination"); }
    // A grant amount that no wallet could ever receive (zero, not a whole number, or not made of the mint's denominations) is a mistake of the operator, found here and not at every grant (gate C7.5 check 8).
    if (!is_a_whole_number_in_range(grant_amount_for_each_unit_and_period, 1, MAXIMUM_AMOUNT)) { throw new AllowanceRefused("mint_malformed", "the grant amount is a whole number of at least 1"); }
    try {
      decompose_an_amount_into_denominations(grant_amount_for_each_unit_and_period, keys.map(([denomination]) => denomination));
    } catch (problem) {
      if (problem instanceof AllowanceRefused) { throw new AllowanceRefused("mint_malformed", "the grant amount cannot be made from the denominations of the mint"); }
      throw problem;
    }
    this.mint_identifier = mint_identifier;
    this.mint_origin = mint_origin;
    this._variant = look_up_a_rsabssa_variant_or_refuse(RSABSSA_VARIANT_NAME);
    this.#keys_by_denomination = new Map(keys);
    this.grant_amount_for_each_unit_and_period = grant_amount_for_each_unit_and_period;
    this.#outstanding_fresh_challenges = new Set();
    this.#spent_nullifiers_hexadecimal = new Set();
    this.#answers_by_spend_request_digest = new Map();
    this.spend_log = [];
    this.grant_log = [];
  }

  toJSON() { return { mint_identifier: this.mint_identifier, denominations: [...this.#keys_by_denomination.keys()].sort((first, second) => first - second) }; }

  get_the_public_keys_by_denomination() {
    // Map of denomination -> { modulus_n, public_exponent_e }: what wallets and verifiers need.
    return new Map([...this.#keys_by_denomination.entries()].map(([denomination, key]) => [denomination, { modulus_n: key.modulus_n, public_exponent_e: key.public_exponent_e }]));
  }

  issue_a_fresh_challenge_for_one_grant() {
    // One fresh challenge for each grant attempt (it is remembered and works once). The agent's presentation answers a challenge that covers this value and its own request.
    const fresh_challenge = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element());
    this.#outstanding_fresh_challenges.add(fresh_challenge);
    return fresh_challenge;
  }

  #decode_a_blinded_piece_or_refuse(piece, reason_code_when_unknown, reason_code_when_malformed) {
    const key = this.#keys_by_denomination.get(piece.denomination);
    if (key === undefined) { throw new AllowanceRefused(reason_code_when_unknown, "the mint has no key for this denomination"); }
    const blinded = decode_hexadecimal_of_exact_length_or_refuse(piece.blinded_message_hexadecimal, octet_count_of_a_modulus(key.modulus_n), reason_code_when_malformed);
    if (BigInt("0x" + blinded.toString("hex")) >= key.modulus_n) { throw new AllowanceRefused(reason_code_when_malformed, "a blinded message is not below the modulus"); }
    return { key, blinded };
  }

  async grant_an_allowance({
    grant_request, presentation, fresh_challenge_wire_text_of_the_mint, trusted_signed_list_roots, participation_registry, challenge_registry = undefined, now_unix_seconds = undefined,
    groth16_verification_engine = undefined }) {
    // Order of the checks: the request is well formed, the denominations are known and add up to the grant amount, the fresh challenge was issued by this mint and is unspent (it is spent now),
    // then the R3 presentation (its challenge covers the fresh challenge and THIS request; one grant for each unit and period), and only then are the blinded messages signed.
    // Returns { is_granted, reason_code, blind_signatures_hexadecimal }.
    let decoded_pieces;
    let expected_challenge;
    let campaign_identifier;
    try {
      require_a_well_formed_grant_request(grant_request);
      decoded_pieces = grant_request.blinded_messages.map((piece) => this.#decode_a_blinded_piece_or_refuse(piece, "denomination_unknown", "grant_request_malformed"));
      if (grant_request.blinded_messages.reduce((sum, piece) => sum + piece.denomination, 0) !== this.grant_amount_for_each_unit_and_period) { return { is_granted: false, reason_code: "grant_amount_wrong", blind_signatures_hexadecimal: null }; }
      // The fresh challenge must be one that THIS mint issued and has not yet taken back (it is taken back now, whatever the outcome of the presentation): a mint that took the "fresh" challenge from
      // the client's message would let the client prepare presentations long before it asks (gate C7.5 check 4; the same rule as the collectors of R9, R11 and R12). No await between the
      // check and the removal: two grants with one challenge cannot both pass.
      const challenge_was_issued = typeof fresh_challenge_wire_text_of_the_mint === "string" && this.#outstanding_fresh_challenges.has(fresh_challenge_wire_text_of_the_mint);
      if (challenge_was_issued) { this.#outstanding_fresh_challenges.delete(fresh_challenge_wire_text_of_the_mint); }
      if (!challenge_was_issued) { return { is_granted: false, reason_code: "fresh_challenge_unknown", blind_signatures_hexadecimal: null }; }
      expected_challenge = make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint, grant_request);
      campaign_identifier = make_the_campaign_identifier_of_a_grant(grant_request.period);
    } catch (problem) {
      if (problem instanceof AllowanceRefused) { return { is_granted: false, reason_code: problem.reason_code, blind_signatures_hexadecimal: null }; }
      throw problem;
    }
    const result = await verify_one_participation_presentation({
      presentation, relying_party_origin: this.mint_origin, campaign_identifier, expected_challenge, trusted_signed_list_roots, challenge_registry, participation_registry, now_unix_seconds,
      groth16_verification_engine });
    if (!result.is_valid) { return { is_granted: false, reason_code: result.reason_for_rejection, blind_signatures_hexadecimal: null }; }
    const signatures = decoded_pieces.map(({ key, blinded }) => key.sign_a_blinded_message(blinded).toString("hex"));
    this.grant_log.push({ period: grant_request.period, granted_amount: this.grant_amount_for_each_unit_and_period, granted_at_unix_seconds: Math.floor(Date.now() / 1000), piece_count: signatures.length });
    return { is_granted: true, reason_code: null, blind_signatures_hexadecimal: signatures };
  }

  spend_tokens(spend_request) {
    // Order of the checks: the request is well formed; an identical repeat of an accepted request gets its answer again; the denominations are known; no token twice in one request; every
    // signature verifies under the key of the token's denomination; no token is spent already; the amount is covered; the change adds up. Then the nullifiers are recorded and the change is
    // signed (this method has no await: it cannot be interleaved with another spend). Returns { is_accepted, reason_code, change_blind_signatures_hexadecimal }.
    try {
      require_a_well_formed_spend_request(spend_request);
      const request_digest_hexadecimal = compute_the_digest_octets_of_a_spend_request(spend_request).toString("hex");
      const remembered_answer = this.#answers_by_spend_request_digest.get(request_digest_hexadecimal);
      if (remembered_answer !== undefined) { return { is_accepted: true, reason_code: null, change_blind_signatures_hexadecimal: [...remembered_answer] }; }
      const nullifiers_in_this_request = [];
      let total_value_of_the_tokens = 0;
      for (const token of spend_request.tokens) {
        const key = this.#keys_by_denomination.get(token.denomination);
        if (key === undefined) { throw new AllowanceRefused("token_denomination_unknown", "the mint has no key for the denomination of a token"); }
        const modulus_octet_count = octet_count_of_a_modulus(key.modulus_n);
        const message_prefix = decode_hexadecimal_of_exact_length_or_refuse(token.message_prefix_hexadecimal, MESSAGE_PREFIX_OCTET_COUNT, "spend_request_malformed");
        const serial = decode_hexadecimal_of_exact_length_or_refuse(token.serial_hexadecimal, SERIAL_OCTET_COUNT, "spend_request_malformed");
        const signature = decode_hexadecimal_of_exact_length_or_refuse(token.signature_hexadecimal, modulus_octet_count, "spend_request_malformed");
        const prepared_message = Buffer.concat([message_prefix, compute_the_signed_message_octets_of_a_token(this.mint_identifier, token.denomination, serial)]);
        const nullifier = compute_the_nullifier_hexadecimal_of_a_token(token.denomination, prepared_message);
        if (nullifiers_in_this_request.includes(nullifier)) { throw new AllowanceRefused("token_repeated_in_one_request", "the same token is listed twice"); }
        if (!verify_a_finished_rsabssa_signature({ modulus_n: key.modulus_n, public_exponent_e: key.public_exponent_e, variant: this._variant, prepared_message_octets: prepared_message, signature_octets: signature })) {
          throw new AllowanceRefused("token_signature_invalid", "the signature of a token does not verify under the mint's key of its denomination");
        }
        nullifiers_in_this_request.push(nullifier);
        total_value_of_the_tokens += token.denomination;
      }
      if (nullifiers_in_this_request.some((nullifier) => this.#spent_nullifiers_hexadecimal.has(nullifier))) { throw new AllowanceRefused("token_already_spent", "a token of this request was spent before"); }
      if (total_value_of_the_tokens < spend_request.amount) { throw new AllowanceRefused("amount_exceeds_tokens", "the tokens are worth less than the amount"); }
      const change_pieces = spend_request.change.map((piece) => this.#decode_a_blinded_piece_or_refuse(piece, "change_denomination_unknown", "spend_request_malformed"));
      if (spend_request.change.reduce((sum, piece) => sum + piece.denomination, 0) !== total_value_of_the_tokens - spend_request.amount) { throw new AllowanceRefused("change_does_not_add_up", "the change is not the value of the tokens minus the amount"); }
      const change_signatures = change_pieces.map(({ key, blinded }) => key.sign_a_blinded_message(blinded).toString("hex"));
      for (const nullifier of nullifiers_in_this_request) { this.#spent_nullifiers_hexadecimal.add(nullifier); }
      this.#answers_by_spend_request_digest.set(request_digest_hexadecimal, [...change_signatures]);
      this.spend_log.push({
        request_digest_hexadecimal, amount: spend_request.amount, memo: spend_request.memo, denominations_of_the_tokens: spend_request.tokens.map((token) => token.denomination),
        denominations_of_the_change: spend_request.change.map((piece) => piece.denomination), nullifiers_hexadecimal: [...nullifiers_in_this_request],
        serials_hexadecimal: spend_request.tokens.map((token) => token.serial_hexadecimal), accepted_at_unix_seconds: Math.floor(Date.now() / 1000) });
      return { is_accepted: true, reason_code: null, change_blind_signatures_hexadecimal: change_signatures };
    } catch (problem) {
      if (problem instanceof AllowanceRefused) { return { is_accepted: false, reason_code: problem.reason_code, change_blind_signatures_hexadecimal: null }; }
      if (problem instanceof BlindSignatureRefused) { return { is_accepted: false, reason_code: problem.reason_code === "signing_failure" ? "signing_failure" : "spend_request_malformed", change_blind_signatures_hexadecimal: null }; }
      throw problem;
    }
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the wallet (the agent's side)

class PendingPiece {
  // One blinded message that waits for the mint's answer: the denomination, the prepared message and the blinding inverse (a SECRET, kept in a #private field).
  #inverse_of_the_blinding_factor;

  constructor(denomination, serial_octets, prepared_message_octets, message_prefix_octets, inverse_of_the_blinding_factor) {
    this.denomination = denomination;
    this.serial_octets = serial_octets;
    this.prepared_message_octets = prepared_message_octets;
    this.message_prefix_octets = message_prefix_octets;
    this.#inverse_of_the_blinding_factor = inverse_of_the_blinding_factor;
  }

  toJSON() { return { denomination: this.denomination }; }

  [INSPECT_CUSTOM]() { return `PendingPiece(denomination=${this.denomination})`; }

  take_the_inverse_of_the_blinding_factor() { return this.#inverse_of_the_blinding_factor; }
}

export class PendingRequest {
  // The wallet's memory of a request that waits for an answer (for a spend also the tokens that leave the wallet when the answer comes).
  constructor(request, pieces, tokens_given_away) {
    this.request = request;
    this.pieces = pieces;
    this.tokens_given_away = tokens_given_away;
    // True once the wallet has accepted an answer to this request: an answer that arrives twice (the mint repeats its answer to an identical request) must not be counted twice.
    this.is_finished = false;
  }

  toJSON() { return { piece_count: this.pieces.length }; }

  [INSPECT_CUSTOM]() { return `PendingRequest(piece_count=${this.pieces.length})`; }
}

export class AllowanceWallet {
  // The agent's tokens. The tokens are bearer instruments (whoever holds one can spend it): keep the wallet where you keep a key. toJSON shows the balance only.
  #tokens;

  constructor({ mint_identifier, public_keys_by_denomination }) {
    this.mint_identifier = mint_identifier;
    this._variant = look_up_a_rsabssa_variant_or_refuse(RSABSSA_VARIANT_NAME);
    this._public_keys_by_denomination = public_keys_by_denomination instanceof Map ? new Map(public_keys_by_denomination) : new Map(Object.entries(public_keys_by_denomination).map(([denomination, key]) => [Number(denomination), key]));
    this.#tokens = [];
  }

  toJSON() { return { balance: this.balance }; }

  get balance() { return this.#tokens.reduce((sum, token) => sum + token.denomination, 0); }

  get number_of_tokens() { return this.#tokens.length; }

  #sorted_denominations() { return [...this._public_keys_by_denomination.keys()].sort((first, second) => first - second); }

  #blind_pieces(denominations) {
    const pending = [];
    const blinded_pieces = [];
    for (const denomination of denominations) {
      if (!this._public_keys_by_denomination.has(denomination)) { throw new AllowanceRefused("denomination_unknown", "the mint has no key for this denomination"); }
      const { modulus_n, public_exponent_e } = this._public_keys_by_denomination.get(denomination);
      const serial = randomBytes(SERIAL_OCTET_COUNT);
      const prepared = prepare_a_message_for_blind_signing(this._variant, compute_the_signed_message_octets_of_a_token(this.mint_identifier, denomination, serial));
      const blinded = blind_a_prepared_message_for_the_mint({ modulus_n, public_exponent_e, variant: this._variant, prepared_message_octets: prepared });
      pending.push(new PendingPiece(denomination, serial, prepared, prepared.subarray(0, MESSAGE_PREFIX_OCTET_COUNT), blinded.inverse_of_the_blinding_factor));
      blinded_pieces.push({ denomination, blinded_message_hexadecimal: blinded.blinded_message_octets.toString("hex") });
    }
    return { pending, blinded_pieces };
  }

  make_a_grant_request({ amount, period_text }) {
    // Blinds one message for each denomination of the amount (largest first). An amount of zero is refused here: a grant request without a piece is malformed (gate C7.5 check 8).
    if (!is_a_whole_number_in_range(amount, 1, MAXIMUM_AMOUNT)) { throw new AllowanceRefused("amount_invalid", "an amount is a whole number of at least 1"); }
    const { pending, blinded_pieces } = this.#blind_pieces(decompose_an_amount_into_denominations(amount, this.#sorted_denominations()));
    return new PendingRequest({ period: require_a_well_formed_period_text(period_text), blinded_messages: blinded_pieces }, pending, []);
  }

  #finish_the_pieces(pending_pieces, blind_signatures_hexadecimal) {
    if (!(Array.isArray(blind_signatures_hexadecimal) && blind_signatures_hexadecimal.length === pending_pieces.length)) { throw new AllowanceRefused("answer_malformed", "the mint's answer has one blind signature for each piece"); }
    const finished = [];
    pending_pieces.forEach((piece, position) => {
      const { modulus_n, public_exponent_e } = this._public_keys_by_denomination.get(piece.denomination);
      const blind_signature = decode_hexadecimal_of_exact_length_or_refuse(blind_signatures_hexadecimal[position], octet_count_of_a_modulus(modulus_n), "answer_malformed");
      let signature;
      try {
        signature = finalize_a_blind_signature_or_refuse({ modulus_n, public_exponent_e, variant: this._variant, prepared_message_octets: piece.prepared_message_octets, blind_signature_octets: blind_signature,
                                                           inverse_of_the_blinding_factor: piece.take_the_inverse_of_the_blinding_factor() });
      } catch (problem) {
        if (problem instanceof BlindSignatureRefused) { throw new AllowanceRefused("answer_invalid", "a blind signature of the mint does not unblind to a valid signature"); }
        throw problem;
      }
      finished.push({ denomination: piece.denomination, message_prefix_hexadecimal: piece.message_prefix_octets.toString("hex"), serial_hexadecimal: piece.serial_octets.toString("hex"), signature_hexadecimal: signature.toString("hex") });
    });
    return finished;
  }

  accept_the_answer_to_a_grant(pending_request, blind_signatures_hexadecimal) {
    // Unblinds every signature (each must verify) and keeps the tokens. Nothing is kept when one fails. Returns the new balance. An answer is accepted once for each request.
    if (pending_request.is_finished) { throw new AllowanceRefused("request_already_finished", "the answer to this request was accepted before"); }
    const finished = this.#finish_the_pieces(pending_request.pieces, blind_signatures_hexadecimal);
    this.#tokens.push(...finished);
    pending_request.is_finished = true;
    return this.balance;
  }

  make_a_spend_request({ amount, memo }) {
    // Takes tokens (smallest denominations first) until they are worth at least the amount and blinds fresh tokens for the change.
    if (!is_a_whole_number_in_range(amount, 1, MAXIMUM_AMOUNT)) { throw new AllowanceRefused("amount_invalid", "an amount is a whole number of at least 1"); }
    if (amount > this.balance) { throw new AllowanceRefused("balance_too_low", "the wallet holds less than this amount"); }
    const chosen = [];
    let chosen_value = 0;
    for (const token of [...this.#tokens].sort((first, second) => first.denomination - second.denomination)) { // a stable sort, as Python's
      if (chosen_value >= amount) { break; }
      chosen.push(token);
      chosen_value += token.denomination;
    }
    const { pending, blinded_pieces } = this.#blind_pieces(decompose_an_amount_into_denominations(chosen_value - amount, this.#sorted_denominations()));
    return new PendingRequest({ amount, memo, tokens: chosen.map((token) => ({ ...token })), change: blinded_pieces }, pending, chosen);
  }

  accept_the_answer_to_a_spend(pending_request, change_blind_signatures_hexadecimal) {
    // The tokens that were handed over leave the wallet and the change tokens arrive. Returns the new balance. An answer is accepted once for each request.
    if (pending_request.is_finished) { throw new AllowanceRefused("request_already_finished", "the answer to this request was accepted before"); }
    const finished = this.#finish_the_pieces(pending_request.pieces, change_blind_signatures_hexadecimal);
    const given_away = new Set(pending_request.tokens_given_away.map((token) => `${token.serial_hexadecimal}:${token.denomination}`));
    this.#tokens = this.#tokens.filter((token) => !given_away.has(`${token.serial_hexadecimal}:${token.denomination}`));
    this.#tokens.push(...finished);
    pending_request.is_finished = true;
    return this.balance;
  }

  list_the_tokens_for_a_copy_test() {
    // Copies of the held tokens (a test of the double-spend rule makes a copy before the first spend). A token is a bearer instrument: never log or print the result.
    return this.#tokens.map((token) => ({ ...token }));
  }
}

export async function make_a_grant_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, mint_origin, grant_request, fresh_challenge_wire_text_of_the_mint, now_unix_seconds = undefined,
  groth16_proof_generation_engine = undefined }) {
  // Agent side: the real R3 presentation (one participation for each hardware unit and period) whose challenge covers the grant request.
  return create_one_participation_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: mint_origin,
    campaign_identifier: make_the_campaign_identifier_of_a_grant(grant_request.period), challenge: make_the_challenge_that_covers_a_grant_request(fresh_challenge_wire_text_of_the_mint, grant_request),
    now_unix_seconds, groth16_proof_generation_engine });
}
