// Development tool (NOT released): the second standard Ed25519 verifier of gate C7.4 (the first is the `cryptography` package of Python). It reads one JSON document on standard input,
//   {"cases": [{"public_key_hex": "...", "message_hex": "...", "signature_hex": "..."}, ...]}
// and writes {"results": [true, false, ...]}: for each case, whether the standard `crypto.verify` of Node (OpenSSL, RFC 8032 Ed25519) accepts the signature. It uses nothing of this repository's
// code, so a threshold signature that this repository's own verifier accepts is also checked by software that this repository did not write. It holds and prints no secret: it only sees public keys,
// messages and signatures.
import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY = Buffer.from("302a300506032b6570032100", "hex");

function verify_one_case(one_case) {
  try {
    const public_key_octets = Buffer.from(one_case.public_key_hex, "hex");
    if (public_key_octets.length !== 32) { return false; }
    const public_key = createPublicKey({ key: Buffer.concat([DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY, public_key_octets]), format: "der", type: "spki" });
    return verify(null, Buffer.from(one_case.message_hex, "hex"), public_key, Buffer.from(one_case.signature_hex, "hex"));
  } catch (problem) {
    return false;
  }
}

const request = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify({ results: request.cases.map((one_case) => verify_one_case(one_case)) }) + "\n");
process.exit(0);
