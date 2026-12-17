"""Level B (the hardware key; EXPERIMENTAL): the arithmetic that the library needs AROUND the zero-knowledge proof (spec/protocol_conventions.json `level_b`; draft Section 3.1 and Appendix B).

What is here: the limb functions of the circuits (six limbs of 43 bits for a P-256 number and for the challenge digest, 17 limbs of 121 bits for an RSA-2048 number); the signed message of a challenge, its SHA-256
digest and the six public inputs that the VERIFIER works out from its own challenge; the keys: reading a JSON Web Key strictly, deciding whether it is a valid P-256 point or a valid RSA-2048 key (the circuits
do NOT decide this: DECISIONS F50 hazard (a) and F55 (6)), and the pure-Python verification of an ECDSA P-256 signature and of an RSASSA-PKCS1-v1_5 signature (used by the prover to refuse a bad signature BEFORE it
starts a proof that costs minutes, and by the tests as the code under test, checked against the `cryptography` package); the key hashes and the leaf that the publisher puts on a Level B list.

What is NOT here: any private key. A signature is made by a SIGNER (a function from the 32-octet digest to the octets that a device returns) that lives outside the library: a software key in the tests, a TPM or a
YubiKey in a deployment. The JavaScript module of the same name implements the same rules; gate C6.1 compares the two and checks both against the `cryptography` package and Node's crypto.

Every reader is STRICT: one textual form per value (unpadded base64url with no stray bits, minimal DER integers, exactly the stated lengths).
"""
from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from .hash_uses_with_domain_separation_labels import LABEL_FIELD_ELEMENTS_BY_NAME
from .poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements, raise_unless_canonical_field_element
from .protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS

_LEVEL_B_SPECIFICATION = PROTOCOL_CONVENTIONS["level_b"]

NAME_OF_THE_P256_HARDWARE_KEY_TYPE = "p256"
NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE = "rsa_2048"
NAMES_OF_THE_HARDWARE_KEY_TYPES = (NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE)

SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = _LEVEL_B_SPECIFICATION["signed_message_prefix_text"].encode("ascii") + b"\x00"
BITS_PER_CHALLENGE_DIGEST_LIMB = int(_LEVEL_B_SPECIFICATION["digest_limbs"]["bits_per_limb"])
NUMBER_OF_CHALLENGE_DIGEST_LIMBS = int(_LEVEL_B_SPECIFICATION["digest_limbs"]["number_of_limbs"])
CHALLENGE_DIGEST_OCTET_COUNT = 32

_P256_SPECIFICATION = _LEVEL_B_SPECIFICATION["p256"]
P256_FIELD_PRIME_P = int(_P256_SPECIFICATION["field_prime_p_hexadecimal"], 16)
P256_GROUP_ORDER_N = int(_P256_SPECIFICATION["group_order_n_hexadecimal"], 16)
P256_CURVE_A = int(_P256_SPECIFICATION["curve_a_hexadecimal"], 16)
P256_CURVE_B = int(_P256_SPECIFICATION["curve_b_hexadecimal"], 16)
P256_GENERATOR_POINT = (int(_P256_SPECIFICATION["generator_x_hexadecimal"], 16), int(_P256_SPECIFICATION["generator_y_hexadecimal"], 16))
BITS_PER_P256_COORDINATE_LIMB = int(_P256_SPECIFICATION["coordinate_limbs"]["bits_per_limb"])
NUMBER_OF_P256_COORDINATE_LIMBS = int(_P256_SPECIFICATION["coordinate_limbs"]["number_of_limbs"])

_RSA_SPECIFICATION = _LEVEL_B_SPECIFICATION["rsa_2048"]
RSA_MODULUS_BIT_LENGTH = int(_RSA_SPECIFICATION["modulus_bit_length"])
RSA_PUBLIC_EXPONENT = int(_RSA_SPECIFICATION["public_exponent"])
BITS_PER_RSA_LIMB = int(_RSA_SPECIFICATION["limbs"]["bits_per_limb"])
NUMBER_OF_RSA_LIMBS = int(_RSA_SPECIFICATION["limbs"]["number_of_limbs"])
RSA_SIGNATURE_OCTET_COUNT = RSA_MODULUS_BIT_LENGTH // 8
# The DigestInfo of EMSA-PKCS1-v1_5 for SHA-256 (RFC 8017 section 9.2, note 1).
_SHA256_DIGEST_INFO_PREFIX_OCTETS = bytes.fromhex(_RSA_SPECIFICATION["digest_info_prefix_hexadecimal"])
assert len(_SHA256_DIGEST_INFO_PREFIX_OCTETS) == 19

LABEL_FOR_HARDWARE_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME["hardware_entry"]
LABEL_FOR_HARDWARE_KEY = LABEL_FIELD_ELEMENTS_BY_NAME["hardware_key"]
LABEL_FOR_HARDWARE_KEY_RSA = LABEL_FIELD_ELEMENTS_BY_NAME["hardware_key_rsa"]

_BASE64_URL_TEXT_OF_32_OCTETS_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_BASE64_URL_TEXT_OF_256_OCTETS_PATTERN = re.compile(r"[A-Za-z0-9_-]{342}\Z")
PRIVATE_KEY_MEMBER_NAMES_OF_A_JSON_WEB_KEY = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


class HardwareKeyRefused(Exception):
  """A key or a signature is not acceptable for Level B. `reason_code` is a short stable word; the message never contains key material."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class HardwarePublicKeyForLevelB(NamedTuple):
  """The public key of a hardware key. key_type_name is "p256" (then the point is p256_public_point_x and p256_public_point_y and rsa_modulus is 0) or "rsa_2048" (then rsa_modulus is the
  modulus and the point is (0, 0)). A key is only ever made by the readers below, which refuse every invalid key."""
  key_type_name: str
  p256_public_point_x: int
  p256_public_point_y: int
  rsa_modulus: int


# ------------------------------------------------------------------------------------------------------------------------------------------------ limbs

def split_integer_into_little_endian_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  """The limbs of the circuits: lowest limb first. Refuses a value that is not an int, is negative or does not fit."""
  if type(value) is not int:
    raise TypeError("the value to split into limbs must be an int")
  if not (0 <= value < (1 << (bits_per_limb * number_of_limbs))):
    raise ValueError(f"the value does not fit in {number_of_limbs} limbs of {bits_per_limb} bits")
  mask = (1 << bits_per_limb) - 1
  return [(value >> (bits_per_limb * position)) & mask for position in range(number_of_limbs)]


def join_little_endian_limbs_into_integer(limbs: Sequence[int], bits_per_limb: int) -> int:
  total = 0
  for position, limb in enumerate(limbs):
    if type(limb) is not int or not (0 <= limb < (1 << bits_per_limb)):
      raise ValueError("a limb is not an int below 2^bits_per_limb")
    total |= limb << (bits_per_limb * position)
  return total


# ----------------------------------------------------------------------------------------------------------------------------------- the signed message

def compute_the_level_b_signed_message_octets(challenge_field_element: int) -> bytes:
  """prefix text, one 0x00 octet, then the challenge as 32 octets big-endian (protocol_conventions.json level_b.signed_message)."""
  raise_unless_canonical_field_element(challenge_field_element, "challenge")
  return SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + challenge_field_element.to_bytes(32, "big")


def compute_the_level_b_challenge_digest_octets(challenge_field_element: int) -> bytes:
  """The SHA-256 digest of the signed message: what the signer is given and what the signature is over."""
  return hashlib.sha256(compute_the_level_b_signed_message_octets(challenge_field_element)).digest()


def compute_the_six_challenge_digest_limbs(challenge_field_element: int) -> List[int]:
  """The six public inputs `challenge_digest_limb_0 .. 5` of a Level B circuit: the digest as a 256-bit big-endian number, in limbs of 43 bits, lowest first."""
  digest_as_number = int.from_bytes(compute_the_level_b_challenge_digest_octets(challenge_field_element), "big")
  return split_integer_into_little_endian_limbs(digest_as_number, BITS_PER_CHALLENGE_DIGEST_LIMB, NUMBER_OF_CHALLENGE_DIGEST_LIMBS)


# ------------------------------------------------------------------------------------------------------------------------------------- JSON Web Keys

def _decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(text: Any, pattern: "re.Pattern[str]", octet_count: int, member_name: str) -> bytes:
  if not isinstance(text, str) or pattern.match(text) is None:
    raise HardwareKeyRefused("hardware_key_malformed", f"the JSON Web Key member {member_name} is not the unpadded base64url text of exactly {octet_count} octets")
  octets = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
  if len(octets) != octet_count or base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii") != text:
    raise HardwareKeyRefused("hardware_key_malformed", f"the JSON Web Key member {member_name} is not the canonical base64url text of {octet_count} octets")
  return octets


def _refuse_a_json_web_key_that_carries_private_members(json_web_key: Mapping[str, Any]) -> None:
  if any(member_name in json_web_key for member_name in PRIVATE_KEY_MEMBER_NAMES_OF_A_JSON_WEB_KEY):
    raise HardwareKeyRefused("hardware_key_malformed", "the JSON Web Key carries a private member")


def is_a_valid_p256_public_key_point(public_point_x: int, public_point_y: int) -> bool:
  """Two integers below p, not (0, 0), on the curve y^2 = x^3 + a x + b. The group of P-256 has cofactor 1, so every such point is in the group."""
  if type(public_point_x) is not int or type(public_point_y) is not int:
    return False
  if not (0 <= public_point_x < P256_FIELD_PRIME_P and 0 <= public_point_y < P256_FIELD_PRIME_P):
    return False
  if public_point_x == 0 and public_point_y == 0:
    return False
  return (public_point_y * public_point_y - (public_point_x * public_point_x * public_point_x + P256_CURVE_A * public_point_x + P256_CURVE_B)) % P256_FIELD_PRIME_P == 0


def is_a_valid_rsa_2048_public_key(modulus: int, public_exponent: int) -> bool:
  """A modulus of exactly 2048 bits (top bit set) that is odd, and the exponent 65537. (The circuit accepts any modulus that fits its limbs: DECISIONS F55 (6).)"""
  if type(modulus) is not int or type(public_exponent) is not int:
    return False
  # `modulus > 0` first: Python's bit_length() ignores the sign and -3 % 2 is 1, so a NEGATIVE number of 2048 bits would otherwise pass (the JavaScript twin has the same guard)
  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT


def make_a_p256_hardware_public_key_or_refuse(public_point_x: int, public_point_y: int) -> HardwarePublicKeyForLevelB:
  if not is_a_valid_p256_public_key_point(public_point_x, public_point_y):
    raise HardwareKeyRefused("hardware_key_not_a_valid_p256_point", "the two numbers are not the coordinates of a point of the curve P-256")
  return HardwarePublicKeyForLevelB(NAME_OF_THE_P256_HARDWARE_KEY_TYPE, public_point_x, public_point_y, 0)


def make_an_rsa_2048_hardware_public_key_or_refuse(modulus: int, public_exponent: int = RSA_PUBLIC_EXPONENT) -> HardwarePublicKeyForLevelB:
  if not is_a_valid_rsa_2048_public_key(modulus, public_exponent):
    raise HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the key is not an RSA modulus of exactly 2048 bits (odd) with the public exponent 65537")
  return HardwarePublicKeyForLevelB(NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, 0, 0, modulus)


def read_a_hardware_public_key_from_a_json_web_key_or_refuse(json_web_key: Any, key_type_name: str) -> HardwarePublicKeyForLevelB:
  """Reads the key of a `cnf.jwk` for the list kind `key_type_name`. Reasons: hardware_key_wrong_type (another kind of key), hardware_key_malformed (the text is not the one canonical form),
  hardware_key_not_a_valid_p256_point and hardware_key_not_a_valid_rsa_2048_key (the key is well formed but not acceptable)."""
  if key_type_name not in NAMES_OF_THE_HARDWARE_KEY_TYPES:
    raise ValueError("unknown hardware key type name")
  if not isinstance(json_web_key, Mapping):
    raise HardwareKeyRefused("hardware_key_malformed", "the JSON Web Key is not an object")
  _refuse_a_json_web_key_that_carries_private_members(json_web_key)
  if key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
    if json_web_key.get("kty") != "EC" or json_web_key.get("crv") != "P-256":
      raise HardwareKeyRefused("hardware_key_wrong_type", "the key is not an EC key of the curve P-256")
    coordinate_x = int.from_bytes(_decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(json_web_key.get("x"), _BASE64_URL_TEXT_OF_32_OCTETS_PATTERN, 32, "x"), "big")
    coordinate_y = int.from_bytes(_decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(json_web_key.get("y"), _BASE64_URL_TEXT_OF_32_OCTETS_PATTERN, 32, "y"), "big")
    return make_a_p256_hardware_public_key_or_refuse(coordinate_x, coordinate_y)
  if json_web_key.get("kty") != "RSA":
    raise HardwareKeyRefused("hardware_key_wrong_type", "the key is not an RSA key")
  if json_web_key.get("e") != "AQAB":
    raise HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the public exponent is not 65537")
  modulus_octets = _decode_unpadded_base64url_text_of_a_fixed_length_or_refuse_for_an_rsa_modulus(json_web_key.get("n"))
  return make_an_rsa_2048_hardware_public_key_or_refuse(int.from_bytes(modulus_octets, "big"))


def _decode_unpadded_base64url_text_of_a_fixed_length_or_refuse_for_an_rsa_modulus(text: Any) -> bytes:
  """An RSA modulus of another size has another length of text: that is a key that is not acceptable, not a malformed text, so the length is not part of this reader's pattern for the reason."""
  if isinstance(text, str) and re.match(r"[A-Za-z0-9_-]+\Z", text) is not None and len(text) != 342:
    raise HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the modulus does not have the 256 octets of an RSA-2048 key")
  return _decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(text, _BASE64_URL_TEXT_OF_256_OCTETS_PATTERN, RSA_SIGNATURE_OCTET_COUNT, "n")


def encode_a_hardware_public_key_as_a_json_web_key(key: HardwarePublicKeyForLevelB) -> dict:
  """The public JSON Web Key of a key (for tests, demonstrations and the publisher's own records)."""
  if key.key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
    return {"kty": "EC", "crv": "P-256", "x": base64.urlsafe_b64encode(key.p256_public_point_x.to_bytes(32, "big")).rstrip(b"=").decode("ascii"),
            "y": base64.urlsafe_b64encode(key.p256_public_point_y.to_bytes(32, "big")).rstrip(b"=").decode("ascii")}
  return {"kty": "RSA", "n": base64.urlsafe_b64encode(key.rsa_modulus.to_bytes(RSA_SIGNATURE_OCTET_COUNT, "big")).rstrip(b"=").decode("ascii"), "e": "AQAB"}


# ---------------------------------------------------------------------------------------------------------------------------------- key hashes, leaf

def compute_the_p256_hardware_key_hash(public_point_x: int, public_point_y: int) -> int:
  """key_hash = H(label hardware_key, the 6 limbs of x, the 6 limbs of y), limbs of 43 bits, lowest first."""
  if not is_a_valid_p256_public_key_point(public_point_x, public_point_y):
    raise HardwareKeyRefused("hardware_key_not_a_valid_p256_point", "the two numbers are not the coordinates of a point of the curve P-256")
  return poseidon_hash_of_field_elements(
    [LABEL_FOR_HARDWARE_KEY] + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)
    + split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))


def compute_the_rsa_2048_hardware_key_hash(modulus: int) -> int:
  """key_hash = H(label hardware_key_rsa, H(label hardware_key_rsa, limbs 0 to 14), limb 15, limb 16), limbs of 121 bits, lowest first (Poseidon takes at most 16 inputs)."""
  if not is_a_valid_rsa_2048_public_key(modulus, RSA_PUBLIC_EXPONENT):
    raise HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the key is not an RSA modulus of exactly 2048 bits (odd) with the public exponent 65537")
  limbs = split_integer_into_little_endian_limbs(modulus, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)
  hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA] + limbs[:15])
  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], limbs[16]])


def compute_the_hardware_key_hash_of_a_key(key: HardwarePublicKeyForLevelB) -> int:
  if key.key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
    return compute_the_p256_hardware_key_hash(key.p256_public_point_x, key.p256_public_point_y)
  if key.key_type_name == NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE:
    return compute_the_rsa_2048_hardware_key_hash(key.rsa_modulus)
  raise ValueError("unknown hardware key type name")


def compute_the_hardware_bound_list_leaf(entry: int, hardware_key_hash: int) -> int:
  """leaf = H(label hardware_entry, entry, key_hash): what the publisher puts on a Level B list (entry is the leaf that R1 would have)."""
  raise_unless_canonical_field_element(entry, "entry")
  raise_unless_canonical_field_element(hardware_key_hash, "key hash")
  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash])


# ------------------------------------------------------------------------------------------------------------------------------------- P-256 and ECDSA

def _p256_inverse_modulo(value: int, modulus: int) -> int:
  return pow(value, -1, modulus)


def _p256_add_points(first_point: Optional[Tuple[int, int]], second_point: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
  """Affine addition on P-256; None is the point at infinity."""
  if first_point is None:
    return second_point
  if second_point is None:
    return first_point
  first_x, first_y = first_point
  second_x, second_y = second_point
  if first_x == second_x:
    if (first_y + second_y) % P256_FIELD_PRIME_P == 0:
      return None
    slope = ((3 * first_x * first_x + P256_CURVE_A) * _p256_inverse_modulo(2 * first_y, P256_FIELD_PRIME_P)) % P256_FIELD_PRIME_P
  else:
    slope = ((second_y - first_y) * _p256_inverse_modulo(second_x - first_x, P256_FIELD_PRIME_P)) % P256_FIELD_PRIME_P
  result_x = (slope * slope - first_x - second_x) % P256_FIELD_PRIME_P
  return (result_x, (slope * (first_x - result_x) - first_y) % P256_FIELD_PRIME_P)


def _p256_multiply_point(scalar: int, point: Tuple[int, int]) -> Optional[Tuple[int, int]]:
  result: Optional[Tuple[int, int]] = None
  addend: Optional[Tuple[int, int]] = point
  while scalar > 0:
    if scalar & 1:
      result = _p256_add_points(result, addend)
    addend = _p256_add_points(addend, addend)
    scalar >>= 1
  return result


def verify_a_p256_ecdsa_signature_over_a_digest(public_point_x: int, public_point_y: int, digest_octets: bytes, signature_r: int, signature_s: int) -> bool:
  """ECDSA verification (FIPS 186-4 6.4) of (r, s) over the 32-octet digest read as a number, under a valid P-256 key. Never raises for a bad input: it returns False.
  A high s is valid (the circuit does not require a low s)."""
  if type(digest_octets) is not bytes or len(digest_octets) != CHALLENGE_DIGEST_OCTET_COUNT:
    return False
  if type(signature_r) is not int or type(signature_s) is not int:
    return False
  if not is_a_valid_p256_public_key_point(public_point_x, public_point_y):
    return False
  if not (1 <= signature_r < P256_GROUP_ORDER_N and 1 <= signature_s < P256_GROUP_ORDER_N):
    return False
  digest_as_number = int.from_bytes(digest_octets, "big")
  inverse_of_s = _p256_inverse_modulo(signature_s, P256_GROUP_ORDER_N)
  first_scalar = (digest_as_number * inverse_of_s) % P256_GROUP_ORDER_N
  second_scalar = (signature_r * inverse_of_s) % P256_GROUP_ORDER_N
  # (a scalar of 0 gives the point at infinity, None, which the addition handles)
  recovered_point = _p256_add_points(_p256_multiply_point(first_scalar, P256_GENERATOR_POINT), _p256_multiply_point(second_scalar, (public_point_x, public_point_y)))
  if recovered_point is None:
    return False
  return recovered_point[0] % P256_GROUP_ORDER_N == signature_r


def read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets: Any) -> Tuple[int, int]:
  """Accepts what devices return: 64 octets (r then s, 32 octets each, IEEE P1363) or the strict DER of a SEQUENCE of two minimal INTEGERs. Anything else is refused
  (hardware_signature_malformed); the VALUES are not checked here (r and s must be in [1, n - 1] for verification). A text of exactly 64 octets is always read as P1363: a DER
  signature of exactly 64 octets (both numbers about 29 octets long, a chance of about 2^-48) would be misread and then fail to verify, a refusal and never an acceptance."""
  if type(signature_octets) is not bytes:
    raise HardwareKeyRefused("hardware_signature_malformed", "the signature is not a bytes value")
  if len(signature_octets) == 64:
    return int.from_bytes(signature_octets[:32], "big"), int.from_bytes(signature_octets[32:], "big")
  if len(signature_octets) < 8 or signature_octets[0] != 0x30 or signature_octets[1] != len(signature_octets) - 2 or signature_octets[1] >= 0x80:
    raise HardwareKeyRefused("hardware_signature_malformed", "the signature is neither 64 octets nor a short-form DER sequence")
  position = 2
  integers = []
  for _ in range(2):
    if position + 2 > len(signature_octets) or signature_octets[position] != 0x02:
      raise HardwareKeyRefused("hardware_signature_malformed", "the DER signature does not hold two INTEGERs")
    length = signature_octets[position + 1]
    content = signature_octets[position + 2: position + 2 + length]
    if length == 0 or length >= 0x80 or len(content) != length or content[0] & 0x80 or (length > 1 and content[0] == 0 and not content[1] & 0x80):
      raise HardwareKeyRefused("hardware_signature_malformed", "an INTEGER of the DER signature is not minimal and non-negative")
    integers.append(int.from_bytes(content, "big"))
    position += 2 + length
  if position != len(signature_octets):
    raise HardwareKeyRefused("hardware_signature_malformed", "the DER signature has trailing octets")
  return integers[0], integers[1]


# ---------------------------------------------------------------------------------------------------------------------------------------------- RSA

def verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(modulus: int, digest_octets: bytes, signature_integer: int) -> bool:
  """RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2) with SHA-256 over the 32-octet digest, public exponent 65537, under a valid RSA-2048 key. Never raises for a bad input: it returns False."""
  if type(digest_octets) is not bytes or len(digest_octets) != CHALLENGE_DIGEST_OCTET_COUNT or type(signature_integer) is not int:
    return False
  if not is_a_valid_rsa_2048_public_key(modulus, RSA_PUBLIC_EXPONENT):
    return False
  if not (0 <= signature_integer < modulus):
    return False
  padding_octet_count = RSA_SIGNATURE_OCTET_COUNT - 3 - len(_SHA256_DIGEST_INFO_PREFIX_OCTETS) - CHALLENGE_DIGEST_OCTET_COUNT
  expected_encoded_message = b"\x00\x01" + b"\xff" * padding_octet_count + b"\x00" + _SHA256_DIGEST_INFO_PREFIX_OCTETS + digest_octets
  return pow(signature_integer, RSA_PUBLIC_EXPONENT, modulus).to_bytes(RSA_SIGNATURE_OCTET_COUNT, "big") == expected_encoded_message


def read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets: Any) -> int:
  """Exactly 256 octets, big-endian (RFC 8017 I2OSP); the value is checked against the modulus by the verification."""
  if type(signature_octets) is not bytes or len(signature_octets) != RSA_SIGNATURE_OCTET_COUNT:
    raise HardwareKeyRefused("hardware_signature_malformed", "an RSA-2048 signature has exactly 256 octets")
  return int.from_bytes(signature_octets, "big")


# --------------------------------------------------------------------------------------------------------------------------------------- both key types

def verify_a_hardware_signature_over_the_challenge_digest(key: HardwarePublicKeyForLevelB, digest_octets: bytes, signature_octets: Any) -> bool:
  """True when `signature_octets` (as a device returns them) is a valid signature over the digest under the key. A signature that cannot even be read is not valid (False)."""
  try:
    if key.key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
      signature_r, signature_s = read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets)
      return verify_a_p256_ecdsa_signature_over_a_digest(key.p256_public_point_x, key.p256_public_point_y, digest_octets, signature_r, signature_s)
    if key.key_type_name == NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE:
      return verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(key.rsa_modulus, digest_octets, read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets))
  except HardwareKeyRefused:
    return False
  raise ValueError("unknown hardware key type name")
