// Signatures of marks and of withdrawals (ECDSA P-256 with SHA-256, DER, standard base64) and the directories that tell the Mark Publisher which public keys an issuer has (decisions F41, F42).
// Mirror of the Python module of the same name; see it for the full explanation. ECDSA comes from node:crypto (`dsaEncoding: "der"`), behind the small functions of this file (swap them for
// WebCrypto, which signs in the IEEE P1363 form and needs a conversion to and from DER, without touching the rest).
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as node_sign, verify as node_verify } from "node:crypto";
import { PROTOCOL_CONVENTIONS, canonicalize_origin_text } from "./protocol_conventions_and_encodings.mjs";
import {
  MarkError, compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text, parse_one_reputation_mark_from_a_json_value_strictly,
  render_one_reputation_mark_as_a_json_object, signed_text_of_a_mark } from "./reputation_marks_and_published_marks_lists.mjs";

const WITHDRAWAL_SPECIFICATION = PROTOCOL_CONVENTIONS.mark.withdrawal;
export const WITHDRAWAL_SIGNED_TEXT_FORMAT_TEXT = WITHDRAWAL_SPECIFICATION.signed_text_format_text;
export const WITHDRAWAL_MEMBER_NAMES_IN_ORDER = Object.freeze([...WITHDRAWAL_SPECIFICATION.member_names]);
const MARK_DIGEST_PATTERN = /^[0-9a-f]{64}$/;
const BASE64_URL_COORDINATE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const MAXIMUM_SAFE_INTEGER = 9007199254740991;
// A syntactically valid DER signature that is not a real signature, used only to run a mark through the strict parser before it is signed (the same bytes as in the Python module).
const PLACEHOLDER_SIGNATURE_BASE64_TEXT = Buffer.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]).toString("base64");

export class IssuerSignatureError extends Error {
  // A signature, a key or a withdrawal is not acceptable (the message says which; it never contains a private key).
  constructor(message) {
    super(message);
    this.name = "IssuerSignatureError";
  }
}

export class SignedWithdrawalOfAMark {
  constructor(mark_digest_hexadecimal, issuer_text, withdrawn_at_unix_seconds, signature_base64_text) {
    this.mark_digest_hexadecimal = mark_digest_hexadecimal;
    this.issuer_text = issuer_text;
    this.withdrawn_at_unix_seconds = withdrawn_at_unix_seconds;
    this.signature_base64_text = signature_base64_text;
    Object.freeze(this);
  }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- keys

function encode_octets_as_unpadded_base64url_text(octets) {
  return Buffer.from(octets).toString("base64url");
}

function decode_unpadded_base64url_text_of_32_octets(text, description_of_the_value) {
  if (typeof text !== "string" || !BASE64_URL_COORDINATE_PATTERN.test(text)) {
    throw new IssuerSignatureError(`${description_of_the_value} must be 43 characters of base64url text (32 octets)`);
  }
  const octets = Buffer.from(text, "base64url");
  if (octets.length !== 32 || octets.toString("base64url") !== text) { throw new IssuerSignatureError(`${description_of_the_value} is not valid base64url text`); }
  return octets;
}

function normalize_exported_jwk_of_a_p256_public_key(exported_jwk) {
  // Node's export may leave a leading zero octet out of a coordinate; the JWK that this library uses always has the full 32 octets of each coordinate.
  const coordinate_octets = (text) => {
    const octets = Buffer.from(text, "base64url");
    return Buffer.concat([Buffer.alloc(32 - octets.length), octets]);
  };
  return { kty: "EC", crv: "P-256", x: encode_octets_as_unpadded_base64url_text(coordinate_octets(exported_jwk.x)), y: encode_octets_as_unpadded_base64url_text(coordinate_octets(exported_jwk.y)) };
}

export function generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk() {
  // Development and demonstration helper: a fresh P-256 key. Returns [private key as PKCS#8 PEM text, public key as the JWK that a key directory holds]. Keep the PEM secret.
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const private_key_pem_text = privateKey.export({ type: "pkcs8", format: "pem" });
  return [private_key_pem_text, derive_public_jwk_from_private_key_pkcs8_pem_text(private_key_pem_text)];
}

function load_private_key_from_pkcs8_pem_text(private_key_pem_text) {
  let private_key;
  try {
    private_key = createPrivateKey({ key: private_key_pem_text, format: "pem" });
  } catch (problem) {
    throw new IssuerSignatureError("the issuer's private key is not a PEM text of an unencrypted private key");
  }
  if (private_key.asymmetricKeyType !== "ec" || private_key.asymmetricKeyDetails.namedCurve !== "prime256v1") { throw new IssuerSignatureError("the issuer's private key must be an ECDSA P-256 key"); }
  return private_key;
}

export function derive_public_jwk_from_private_key_pkcs8_pem_text(private_key_pem_text) {
  return normalize_exported_jwk_of_a_p256_public_key(createPublicKey(load_private_key_from_pkcs8_pem_text(private_key_pem_text)).export({ format: "jwk" }));
}

export function load_public_key_from_jwk(public_jwk) {
  // Strict: an EC P-256 public key with exactly the members kty, crv, x, y (and optionally kid); the point must be on the curve.
  if (public_jwk === null || typeof public_jwk !== "object" || Array.isArray(public_jwk)) { throw new IssuerSignatureError("a public key must be a JWK object with the members kty, crv, x and y"); }
  const names = Object.keys(public_jwk);
  if (!["kty", "crv", "x", "y"].every((name) => names.includes(name)) || !names.every((name) => ["kty", "crv", "x", "y", "kid"].includes(name))) {
    throw new IssuerSignatureError("a public key must be a JWK object with the members kty, crv, x and y");
  }
  if (public_jwk.kty !== "EC" || public_jwk.crv !== "P-256") { throw new IssuerSignatureError("a public key must be an EC key on the curve P-256"); }
  decode_unpadded_base64url_text_of_32_octets(public_jwk.x, "x");
  decode_unpadded_base64url_text_of_32_octets(public_jwk.y, "y");
  try {
    return createPublicKey({ key: { kty: "EC", crv: "P-256", x: public_jwk.x, y: public_jwk.y }, format: "jwk" });
  } catch (problem) {
    throw new IssuerSignatureError("the public key is not a point on the curve P-256");
  }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the directory interface

export class IssuerKeyDirectory {
  // What the Mark Publisher asks to learn whom to believe: the public keys (JWK objects) that an issuer, named by its canonical origin, currently has. An empty answer means that the
  // publisher does not know the issuer, and marks from it are refused.
  public_keys_of_this_issuer(_issuer_origin_text) {
    throw new Error("an issuer key directory must implement public_keys_of_this_issuer");
  }
}

export class StaticIssuerKeyDirectory extends IssuerKeyDirectory {
  // A fixed table: canonical origin -> list of public JWKs. The table is copied and every key is checked when the directory is made.
  constructor(public_jwks_by_issuer_origin_text) {
    super();
    this._public_jwks_by_issuer_origin_text = new Map();
    for (const [origin_text, public_jwks] of Object.entries(public_jwks_by_issuer_origin_text)) {
      if (canonicalize_origin_text(origin_text) !== origin_text) { throw new RangeError(`issuer ${JSON.stringify(origin_text)} is not a canonical origin`); }
      for (const public_jwk of public_jwks) { load_public_key_from_jwk(public_jwk); }
      this._public_jwks_by_issuer_origin_text.set(origin_text, public_jwks.map((public_jwk) => ({ ...public_jwk })));
    }
  }

  public_keys_of_this_issuer(issuer_origin_text) {
    return (this._public_jwks_by_issuer_origin_text.get(issuer_origin_text) ?? []).map((public_jwk) => ({ ...public_jwk }));
  }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- signing and checking

function sign_octets_and_return_der_signature_as_base64_text(private_key_pem_text, octets_to_sign) {
  return node_sign("sha256", Buffer.from(octets_to_sign), { key: load_private_key_from_pkcs8_pem_text(private_key_pem_text), dsaEncoding: "der" }).toString("base64");
}

function signature_verifies_under_one_of_the_public_keys(signature_base64_text, signed_octets, public_jwks) {
  const signature_octets = Buffer.from(String(signature_base64_text), "base64");
  if (signature_octets.length === 0) { return false; }
  for (const public_jwk of public_jwks) {
    let public_key;
    try {
      public_key = load_public_key_from_jwk(public_jwk);
    } catch (problem) {
      if (problem instanceof IssuerSignatureError) { continue; }
      throw problem;
    }
    let verified;
    try {
      verified = node_verify("sha256", Buffer.from(signed_octets), { key: public_key, dsaEncoding: "der" }, signature_octets);
    } catch (problem) {
      verified = false; // a signature that OpenSSL cannot even read as DER does not verify
    }
    if (verified) { return true; }
  }
  return false;
}

export function sign_reputation_mark_of_one_visit_as_a_json_object(
  issuer_private_key_pem_text, { ticket_wire_text, scope_text, challenge_wire_text, weight, reason, issuer_origin_text, expires_date_text }) {
  // What a relying party sends to a Mark Publisher: the mark with its signature. The result is read back through the strict parser, so a mark that the publisher would not read is never made.
  // The name starts with `sign_`, not `create_`, on purpose (see the Python module: the create_* and verify_* names are the presentation functions that gate C2.5 scans).
  const unsigned_mark_as_json = {
    ticket: ticket_wire_text, scope: scope_text, challenge: challenge_wire_text, weight, reason, issuer: issuer_origin_text, expires: expires_date_text, signature: PLACEHOLDER_SIGNATURE_BASE64_TEXT };
  let mark_without_real_signature;
  try {
    mark_without_real_signature = parse_one_reputation_mark_from_a_json_value_strictly(unsigned_mark_as_json);
  } catch (problem) {
    if (problem instanceof MarkError) { throw new RangeError(`the mark cannot be made: ${problem.message}`); }
    throw problem;
  }
  const signed_mark = mark_without_real_signature.with_another_signature(sign_octets_and_return_der_signature_as_base64_text(issuer_private_key_pem_text, signed_text_of_a_mark(mark_without_real_signature)));
  return render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(render_one_reputation_mark_as_a_json_object(signed_mark)));
}

export function mark_is_signed_by_one_of_the_issuers_public_keys(mark, issuer_public_jwks) {
  // True only when the signature covers exactly this mark's signed text and verifies under one of the keys.
  return signature_verifies_under_one_of_the_public_keys(mark.signature_base64_text, signed_text_of_a_mark(mark), issuer_public_jwks);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- withdrawals

export function signed_text_of_a_withdrawal(mark_digest_hexadecimal, issuer_text, withdrawn_at_unix_seconds) {
  const member_values = { mark_digest: mark_digest_hexadecimal, issuer: issuer_text, withdrawn_at: String(withdrawn_at_unix_seconds) };
  const signed_member_names = WITHDRAWAL_MEMBER_NAMES_IN_ORDER.filter((name) => name !== "signature");
  return new Uint8Array(Buffer.from([WITHDRAWAL_SIGNED_TEXT_FORMAT_TEXT, ...signed_member_names.map((name) => `${name}=${member_values[name]}`)].join("\n") + "\n", "utf8"));
}

export function sign_withdrawal_of_one_mark_as_a_json_object(issuer_private_key_pem_text, mark_that_is_taken_back, withdrawn_at_unix_seconds) {
  // The issuer takes back one of its own marks (a correction): it signs the identity of that exact mark.
  const mark_digest_hexadecimal = compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark_that_is_taken_back);
  if (!(Number.isSafeInteger(withdrawn_at_unix_seconds) && withdrawn_at_unix_seconds >= 0 && withdrawn_at_unix_seconds <= MAXIMUM_SAFE_INTEGER)) {
    throw new RangeError("withdrawn_at must be a whole number of seconds from 0 to 9007199254740991");
  }
  const signed_octets = signed_text_of_a_withdrawal(mark_digest_hexadecimal, mark_that_is_taken_back.issuer_text, withdrawn_at_unix_seconds);
  return {
    mark_digest: mark_digest_hexadecimal, issuer: mark_that_is_taken_back.issuer_text, withdrawn_at: withdrawn_at_unix_seconds,
    signature: sign_octets_and_return_der_signature_as_base64_text(issuer_private_key_pem_text, signed_octets) };
}

export function parse_one_withdrawal_from_a_json_value_strictly(json_value) {
  if (json_value === null || typeof json_value !== "object" || Array.isArray(json_value)) {
    throw new IssuerSignatureError("a withdrawal must be an object with exactly the members " + WITHDRAWAL_MEMBER_NAMES_IN_ORDER.join(", "));
  }
  const present_names = Object.keys(json_value);
  if (present_names.length !== WITHDRAWAL_MEMBER_NAMES_IN_ORDER.length || !WITHDRAWAL_MEMBER_NAMES_IN_ORDER.every((name) => present_names.includes(name))) {
    throw new IssuerSignatureError("a withdrawal must be an object with exactly the members " + WITHDRAWAL_MEMBER_NAMES_IN_ORDER.join(", "));
  }
  const mark_digest = json_value.mark_digest;
  if (typeof mark_digest !== "string" || !MARK_DIGEST_PATTERN.test(mark_digest)) { throw new IssuerSignatureError("mark_digest must be 64 lowercase hexadecimal digits"); }
  const issuer_text = json_value.issuer;
  try {
    if (typeof issuer_text !== "string" || canonicalize_origin_text(issuer_text) !== issuer_text) { throw new RangeError("not canonical"); }
  } catch (problem) {
    throw new IssuerSignatureError("issuer must be a canonical origin");
  }
  const withdrawn_at = json_value.withdrawn_at;
  if (!(Number.isSafeInteger(withdrawn_at) && withdrawn_at >= 0 && withdrawn_at <= MAXIMUM_SAFE_INTEGER)) {
    throw new IssuerSignatureError("withdrawn_at must be a whole number of seconds from 0 to 9007199254740991");
  }
  const signature_base64_text = json_value.signature;
  if (typeof signature_base64_text !== "string" || !(signature_base64_text.length >= 8 && signature_base64_text.length <= 100)) { throw new IssuerSignatureError("signature must be base64 text"); }
  return new SignedWithdrawalOfAMark(mark_digest, issuer_text, withdrawn_at, signature_base64_text);
}

export function withdrawal_is_signed_by_one_of_the_issuers_public_keys(withdrawal, issuer_public_jwks) {
  return signature_verifies_under_one_of_the_public_keys(
    withdrawal.signature_base64_text, signed_text_of_a_withdrawal(withdrawal.mark_digest_hexadecimal, withdrawal.issuer_text, withdrawal.withdrawn_at_unix_seconds), issuer_public_jwks);
}