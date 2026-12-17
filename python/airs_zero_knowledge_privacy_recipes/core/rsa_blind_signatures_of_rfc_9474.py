"""RSA Blind Signatures, the four RSABSSA-SHA384-... variants of RFC 9474 (Section 4 and 5), over the RSASSA-PSS encoding of RFC 8017 (Section 9.1: EMSA-PSS with SHA-384 and MGF1(SHA-384)).

WHAT THIS IS FOR (recipe R13, "private allowance"): a mint signs a message that it never sees (the serial number of a token), so that the token it later receives cannot be linked to the
moment it signed. The finished token is an ordinary RSASSA-PSS signature that any standard verifier accepts under the mint's public key (the `cryptography` package and Node's `crypto`
are the independent checks in gate C7.5).

The four protocol steps are Prepare/Blind (the client), BlindSign (the mint) and Finalize (the client). There are no private keys of the CLIENT here; the mint's private exponent is an argument of
`sign_a_blinded_message_with_the_mint_key` (it is never stored or printed here).

ORACLES: the four test vectors of RFC 9474 Appendix A (vectors/rfc_9474_appendix_a_rsabssa_sha384_variants.json, extracted from the RFC text by a tool) are reproduced by this module and by its
JavaScript twin; every finished signature is verified by the `cryptography` package's RSASSA-PSS verification (gate C7.5).

NOTE ON emBits: RFC 9474 Section 4.2 prints `EMSA-PSS-ENCODE(msg, bit_len(n))`; RFC 8017's RSASSA-PSS uses modBits - 1 and the finished signature must verify under the standard RSASSA-PSS-VERIFY
(RFC 9474 Section 4.4 step 5 requires that very check), so modBits - 1 is used here. The four vectors cannot tell the two apart (the top bit of each of their encoded messages is 0); the
verification of every token by `cryptography` can (it would refuse half of all tokens if the top bit were left free). NOT constant-time (a proof of concept: DECISIONS F57).
"""
from __future__ import annotations

import hashlib
import math
import secrets
from typing import NamedTuple, Optional

HASH_OCTET_COUNT = 48  # SHA-384
PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE = 32


class BlindSignatureRefused(Exception):
  """A blind signature input was refused. `reason_code` is a short stable word (never contains a secret); the same words are used by the JavaScript twin."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class RsaBlindSignatureVariant(NamedTuple):
  variant_name: str
  salt_length_in_octets: int
  message_is_randomized_with_a_32_octet_prefix: bool


RSABSSA_VARIANTS_BY_NAME = {
  "RSABSSA-SHA384-PSS-Randomized": RsaBlindSignatureVariant("RSABSSA-SHA384-PSS-Randomized", 48, True),
  "RSABSSA-SHA384-PSSZERO-Randomized": RsaBlindSignatureVariant("RSABSSA-SHA384-PSSZERO-Randomized", 0, True),
  "RSABSSA-SHA384-PSS-Deterministic": RsaBlindSignatureVariant("RSABSSA-SHA384-PSS-Deterministic", 48, False),
  "RSABSSA-SHA384-PSSZERO-Deterministic": RsaBlindSignatureVariant("RSABSSA-SHA384-PSSZERO-Deterministic", 0, False)}


def look_up_a_rsabssa_variant_or_refuse(variant_name: str) -> RsaBlindSignatureVariant:
  if variant_name not in RSABSSA_VARIANTS_BY_NAME:
    raise BlindSignatureRefused("variant_unknown", "the variant is not one of the four RSABSSA-SHA384 variants of RFC 9474")
  return RSABSSA_VARIANTS_BY_NAME[variant_name]


# ------------------------------------------------------------------------------------------------------------------------------------------ RFC 8017 pieces

def convert_octets_to_a_big_endian_integer(octets: bytes) -> int:
  return int.from_bytes(octets, "big")  # OS2IP


def convert_an_integer_to_big_endian_octets_of_a_given_length(value: int, octet_count: int) -> bytes:
  if value < 0 or value >= 1 << (8 * octet_count):
    raise BlindSignatureRefused("integer_too_large", "the integer does not fit in the given number of octets")
  return value.to_bytes(octet_count, "big")  # I2OSP


def generate_a_mask_with_mgf1_of_sha384(seed_octets: bytes, mask_octet_count: int) -> bytes:
  pieces = []
  for counter in range((mask_octet_count + HASH_OCTET_COUNT - 1) // HASH_OCTET_COUNT):
    pieces.append(hashlib.sha384(seed_octets + counter.to_bytes(4, "big")).digest())
  return b"".join(pieces)[:mask_octet_count]


def encode_a_message_with_emsa_pss_of_sha384(message_octets: bytes, encoded_message_bit_length: int, salt_octets: bytes) -> bytes:
  """EMSA-PSS-ENCODE of RFC 8017 Section 9.1.1 with Hash = SHA-384, MGF = MGF1(SHA-384); the salt is given (random for the variants with a 48-octet salt)."""
  encoded_message_octet_count = (encoded_message_bit_length + 7) // 8
  if encoded_message_octet_count < HASH_OCTET_COUNT + len(salt_octets) + 2:
    raise BlindSignatureRefused("encoding_error", "the modulus is too short for this hash and salt length")
  message_hash = hashlib.sha384(message_octets).digest()
  hash_of_the_padded_message = hashlib.sha384(b"\x00" * 8 + message_hash + salt_octets).digest()
  data_block = b"\x00" * (encoded_message_octet_count - len(salt_octets) - HASH_OCTET_COUNT - 2) + b"\x01" + salt_octets
  masked_data_block = bytearray(a ^ b for a, b in zip(data_block, generate_a_mask_with_mgf1_of_sha384(hash_of_the_padded_message, encoded_message_octet_count - HASH_OCTET_COUNT - 1)))
  masked_data_block[0] &= 0xFF >> (8 * encoded_message_octet_count - encoded_message_bit_length)
  return bytes(masked_data_block) + hash_of_the_padded_message + b"\xbc"


def verify_an_emsa_pss_encoded_message_of_sha384(message_octets: bytes, encoded_message_octets: bytes, encoded_message_bit_length: int, salt_length_in_octets: int) -> bool:
  """EMSA-PSS-VERIFY of RFC 8017 Section 9.1.2. Returns False (never raises) for an inconsistent encoding."""
  encoded_message_octet_count = (encoded_message_bit_length + 7) // 8
  if len(encoded_message_octets) != encoded_message_octet_count or encoded_message_octet_count < HASH_OCTET_COUNT + salt_length_in_octets + 2:
    return False
  if encoded_message_octets[-1] != 0xBC:
    return False
  masked_data_block = encoded_message_octets[:encoded_message_octet_count - HASH_OCTET_COUNT - 1]
  hash_of_the_padded_message = encoded_message_octets[encoded_message_octet_count - HASH_OCTET_COUNT - 1:-1]
  cleared_bit_count = 8 * encoded_message_octet_count - encoded_message_bit_length
  if cleared_bit_count > 0 and (masked_data_block[0] >> (8 - cleared_bit_count)) != 0:
    return False
  data_block = bytearray(a ^ b for a, b in zip(masked_data_block, generate_a_mask_with_mgf1_of_sha384(hash_of_the_padded_message, len(masked_data_block))))
  data_block[0] &= 0xFF >> cleared_bit_count
  padding_length = encoded_message_octet_count - HASH_OCTET_COUNT - salt_length_in_octets - 2
  if bytes(data_block[:padding_length]) != b"\x00" * padding_length or data_block[padding_length] != 0x01:
    return False
  salt_octets = bytes(data_block[len(data_block) - salt_length_in_octets:]) if salt_length_in_octets > 0 else b""
  expected_hash = hashlib.sha384(b"\x00" * 8 + hashlib.sha384(message_octets).digest() + salt_octets).digest()
  return secrets.compare_digest(expected_hash, hash_of_the_padded_message)


# ------------------------------------------------------------------------------------------------------------------------------------------ the protocol (RFC 9474 Section 4)

def prepare_a_message_for_blind_signing(variant: RsaBlindSignatureVariant, message_octets: bytes, message_prefix_octets: Optional[bytes] = None) -> bytes:
  """Prepare of Section 4.1: the identity for the Deterministic variants; for the Randomized variants a random 32-octet prefix is put in front (the optional argument is for test vectors)."""
  if not variant.message_is_randomized_with_a_32_octet_prefix:
    return bytes(message_octets)
  prefix = secrets.token_bytes(PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE) if message_prefix_octets is None else message_prefix_octets
  if len(prefix) != PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE:
    raise BlindSignatureRefused("message_prefix_invalid", "the message prefix is exactly 32 octets")
  return bytes(prefix) + bytes(message_octets)


class BlindedMessageAndItsInverse(NamedTuple):
  """blinded_message_octets: sent to the mint. inverse_of_the_blinding_factor: the client's SECRET (used by Finalize); never printed or logged."""
  blinded_message_octets: bytes
  inverse_of_the_blinding_factor: int

  def __repr__(self) -> str:
    return f"BlindedMessageAndItsInverse(blinded_message_octets=<{len(self.blinded_message_octets)} octets>, inverse_of_the_blinding_factor=<secret>)"


def check_the_public_key_of_a_blind_signature_or_refuse(modulus_n: int, public_exponent_e: int) -> None:
  if type(modulus_n) is not int or type(public_exponent_e) is not int:
    raise TypeError("the modulus and the public exponent must be integers")
  if modulus_n < (1 << 1023) or modulus_n % 2 == 0:
    raise BlindSignatureRefused("public_key_invalid", "the modulus must be odd and at least 1024 bits long")
  if public_exponent_e < 3 or public_exponent_e % 2 == 0 or public_exponent_e >= modulus_n:
    raise BlindSignatureRefused("public_key_invalid", "the public exponent must be odd, at least 3 and below the modulus")


def blind_a_prepared_message_for_the_mint(*, modulus_n: int, public_exponent_e: int, variant: RsaBlindSignatureVariant, prepared_message_octets: bytes,
                                           salt_octets: Optional[bytes] = None, inverse_of_the_blinding_factor_for_test_vectors_only: Optional[int] = None) -> BlindedMessageAndItsInverse:
  """Blind of Section 4.2. The two optional arguments exist so that a test can reproduce the vectors of RFC 9474 Appendix A; production use leaves both out (fresh random salt and blinding factor)."""
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e)
  modulus_octet_count = (modulus_n.bit_length() + 7) // 8
  salt = secrets.token_bytes(variant.salt_length_in_octets) if salt_octets is None else salt_octets
  if len(salt) != variant.salt_length_in_octets:
    raise BlindSignatureRefused("salt_length_wrong", "the salt does not have the length of the variant")
  encoded_message = encode_a_message_with_emsa_pss_of_sha384(prepared_message_octets, modulus_n.bit_length() - 1, salt)
  encoded_message_integer = convert_octets_to_a_big_endian_integer(encoded_message)
  if math.gcd(encoded_message_integer, modulus_n) != 1:
    raise BlindSignatureRefused("invalid_input", "the encoded message is not coprime with the modulus")
  if inverse_of_the_blinding_factor_for_test_vectors_only is None:
    while True:
      blinding_factor = 1 + secrets.randbelow(modulus_n - 1)
      if math.gcd(blinding_factor, modulus_n) == 1:
        break
    inverse = pow(blinding_factor, -1, modulus_n)
  else:
    inverse = inverse_of_the_blinding_factor_for_test_vectors_only
    blinding_factor = pow(inverse, -1, modulus_n)
  blinded_integer = encoded_message_integer * pow(blinding_factor, public_exponent_e, modulus_n) % modulus_n
  return BlindedMessageAndItsInverse(convert_an_integer_to_big_endian_octets_of_a_given_length(blinded_integer, modulus_octet_count), inverse)


def sign_a_blinded_message_with_the_mint_key(*, modulus_n: int, public_exponent_e: int, private_exponent_d: int, blinded_message_octets: bytes) -> bytes:
  """BlindSign of Section 4.3, with the check that the signature raises back to the blinded message (a faulty computation is never released: RFC 9474 Section 7.1)."""
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e)
  modulus_octet_count = (modulus_n.bit_length() + 7) // 8
  if len(blinded_message_octets) != modulus_octet_count:
    raise BlindSignatureRefused("unexpected_input_size", "the blinded message has the length of the modulus")
  blinded_integer = convert_octets_to_a_big_endian_integer(blinded_message_octets)
  if blinded_integer >= modulus_n:
    raise BlindSignatureRefused("message_representative_out_of_range", "the blinded message is not below the modulus")
  signature_integer = pow(blinded_integer, private_exponent_d, modulus_n)
  if pow(signature_integer, public_exponent_e, modulus_n) != blinded_integer:
    raise BlindSignatureRefused("signing_failure", "the signature does not raise back to the blinded message")
  return convert_an_integer_to_big_endian_octets_of_a_given_length(signature_integer, modulus_octet_count)


def verify_a_finished_rsabssa_signature(*, modulus_n: int, public_exponent_e: int, variant: RsaBlindSignatureVariant, prepared_message_octets: bytes, signature_octets: bytes) -> bool:
  """RSASSA-PSS-VERIFY of RFC 8017 Section 8.1.2 with SHA-384, MGF1(SHA-384) and the variant's salt length. False (never raises) for anything wrong."""
  try:
    check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e)
  except BlindSignatureRefused:
    return False
  modulus_octet_count = (modulus_n.bit_length() + 7) // 8
  if len(signature_octets) != modulus_octet_count:
    return False
  signature_integer = convert_octets_to_a_big_endian_integer(signature_octets)
  if signature_integer >= modulus_n:
    return False
  encoded_bit_length = modulus_n.bit_length() - 1
  encoded_octet_count = (encoded_bit_length + 7) // 8
  encoded_integer = pow(signature_integer, public_exponent_e, modulus_n)
  if encoded_integer >= 1 << (8 * encoded_octet_count):
    return False
  return verify_an_emsa_pss_encoded_message_of_sha384(prepared_message_octets, encoded_integer.to_bytes(encoded_octet_count, "big"), encoded_bit_length, variant.salt_length_in_octets)


def finalize_a_blind_signature_or_refuse(*, modulus_n: int, public_exponent_e: int, variant: RsaBlindSignatureVariant, prepared_message_octets: bytes, blind_signature_octets: bytes,
                                         inverse_of_the_blinding_factor: int) -> bytes:
  """Finalize of Section 4.4: unblinds, then verifies the result as an RSASSA-PSS signature before returning it (a signature that does not verify is never returned)."""
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e)
  modulus_octet_count = (modulus_n.bit_length() + 7) // 8
  if len(blind_signature_octets) != modulus_octet_count:
    raise BlindSignatureRefused("unexpected_input_size", "the blind signature has the length of the modulus")
  signature_octets = convert_an_integer_to_big_endian_octets_of_a_given_length(convert_octets_to_a_big_endian_integer(blind_signature_octets) * inverse_of_the_blinding_factor % modulus_n, modulus_octet_count)
  if not verify_a_finished_rsabssa_signature(modulus_n=modulus_n, public_exponent_e=public_exponent_e, variant=variant, prepared_message_octets=prepared_message_octets, signature_octets=signature_octets):
    raise BlindSignatureRefused("invalid_signature", "the unblinded signature does not verify: the mint's answer is wrong or belongs to another key or message")
  return signature_octets
