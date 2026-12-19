"""The cases that gate C8.4 check 1 runs against the browser shims (tools/browser/shims_of_the_node_modules_that_the_library_imports/). Development tool, not part of the released library.

`make_the_shim_cases_document()` returns the document that the JavaScript programs read (tools/browser/tests_of_the_shims_that_run_the_same_in_node_and_in_the_browser.mjs) and, apart from
it, the expectations that come from OTHER oracles than Node: the digests of hashlib (Python), the verdicts of OpenSSL through the `cryptography` package, the vectors of RFC 8032, and the typed
expectations of the cases that only the shims have. The document holds no expectation; what Node answers is the reference of the differential comparison (the gate runs the same cases with the real
modules of Node).

The cases are made with a fixed seed, so every run of the gate sees the same ones.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SEED_OF_THE_RANDOM_CASES = 20261217
DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY_INFO = bytes.fromhex("302a300506032b6570032100")
ORDER_OF_THE_ED25519_BASE_POINT_GROUP = 2**252 + 27742317777372353535851937790883648493
VERDICT_TEXT_FOR_A_CASE_THAT_NODE_AND_THE_CRYPTOGRAPHY_PACKAGE_ANSWER_DIFFERENTLY = "node_and_the_cryptography_package_differ_and_node_is_the_reference"
NAME_OF_THE_ERROR_CODE_OF_A_FUNCTION_THAT_THE_SHIMS_DO_NOT_PROVIDE = "AIRS_ZKPR_NOT_AVAILABLE_IN_THE_BROWSER_SHIMS"


def _hexadecimal(octets: bytes) -> str:
  return octets.hex()


def make_the_buffer_cases(random_source: random.Random) -> List[dict]:
  cases: List[dict] = []

  def add(operation: str, **members: object) -> None:
    cases.append({"operation": operation, **members})

  # texts read as hexadecimal: valid, odd, damaged in several places, with spaces and other characters
  hexadecimal_texts = ["", "00", "ff", "FF", "aBcD", "abc", "a", "zz", "0g", "12zz34", "12 34", "0x12", " 12", "12\n34", "\u00e91", "1\u00e9", "00" * 300, "g" * 10, "12345678zz9a", "0123456789abcdefABCDEF"]
  for _ in range(20):
    hexadecimal_texts.append(_hexadecimal(random_source.randbytes(random_source.randint(1, 40))))
  for _ in range(10):
    damaged = list(_hexadecimal(random_source.randbytes(random_source.randint(2, 20))))
    damaged[random_source.randrange(len(damaged))] = random_source.choice("gz!- \u00e9")
    hexadecimal_texts.append("".join(damaged))
  for text in hexadecimal_texts:
    for encoding in ("hex", "HEX"):
      add("from_text", text=text, encoding=encoding)
  # utf8 and the names of the same encoding
  for text in ["", "abc", "h\u00e9llo w\u00f6rld", "\u65e5\u672c\u8a9e", "\U0001f600", "a\u0000b", "\ud800", "\udc00x", "x\ud83d", "\ud83d\ude00", "\u200b", "\ufeffbom"]:
    for encoding in (None, "utf8", "utf-8", "UTF8", "Utf-8", ""):
      add("from_text", text=text, **({} if encoding is None else {"encoding": encoding}))
  add("from_text", text="abc", encoding=5)  # a value that is not text as the encoding: Node reads utf8
  # base64 and base64url: valid, unpadded, with new lines, with the characters of the other alphabet, and damaged
  base64_texts = ["", "AA==", "AAA=", "AAAA", "AA", "AAA", "A", "Zm9v", "Zm9vYg==", "Zm9vYg", "Zm9v\nYg==", "Zm9v Yg==", "-_-_", "+/+/", "!!!!", "Zm9v!Yg==", "====", "=", "Zm9=", "Zm9vY", "Zm9vYmFy", "AA==AA==", "Zm9v====", "_-_-", "\u00e9\u00e9"]
  import base64
  for _ in range(20):
    octets = random_source.randbytes(random_source.randint(1, 40))
    base64_texts.append(base64.b64encode(octets).decode())
    base64_texts.append(base64.urlsafe_b64encode(octets).decode().rstrip("="))
  for text in base64_texts:
    for encoding in ("base64", "base64url", "BASE64"):
      add("from_text", text=text, encoding=encoding)
  for text in ["", "abc", "\u00e9", "\u20ac", "\U0001f600", "\u00ff\u0100", "\u0080\u0081", "\u007f\u0080"]:
    for encoding in ("latin1", "binary", "ascii", "ASCII"):
      add("from_text", text=text, encoding=encoding)
  for encoding in ("foo", "utf32", "base-64", " hex"):
    add("from_text", text="abc", encoding=encoding)
  # from an array, a copy of octets, a view of an array buffer
  for array in ([], [1, 2, 3], [255, 256, -1, 1.5, 300, 0], [0, 0], list(range(256)), [1.9, -1.9, 255.5]):
    add("from_array", array=array)
  for _ in range(3):
    add("from_octets_is_a_copy", octets_hexadecimal=_hexadecimal(random_source.randbytes(16)))
  sixteen = _hexadecimal(random_source.randbytes(16))
  for byte_offset, length, index in ((0, None, 3), (4, 8, 5), (16, None, 0), (0, 16, 15), (17, None, 0), (0, 17, 0), (4, 13, 0), (-1, None, 0)):
    add("from_array_buffer_is_a_view", octets_hexadecimal=sixteen, byte_offset=byte_offset, **({} if length is None else {"length": length}), index_to_change=index)
  # toString: random octets, every encoding, ranges
  ranges = [(None, None), (0, None), (1, None), (None, 3), (2, 5), (5, 2), (-3, 4), (0, 1000), (1000, None), (1.7, 3.9), (None, 0), (0, 0)]
  for _ in range(40):
    octets = random_source.randbytes(random_source.randint(0, 40))
    for encoding in random_source.sample(["hex", "base64", "base64url", "utf8", "latin1", "ascii", "binary", "HEX", None], 4):
      start, end = random_source.choice(ranges)
      add("to_text", octets_hexadecimal=_hexadecimal(octets), **({} if encoding is None else {"encoding": encoding}), **({} if start is None else {"start": start}), **({} if end is None else {"end": end}))
  for utf8_octets in ["c3", "e282", "f09f98", "ff", "80", "c0af", "edb080", "e282ac", "f09f9880", "c3a9c3", "41e28242", "f4908080", "00", "efbbbf41", "e0a080", "f0808080"]:
    add("to_text", octets_hexadecimal=utf8_octets, encoding="utf8")
    add("to_text", octets_hexadecimal=utf8_octets)
  for encoding in ("foo", "", "utf32"):
    add("to_text", octets_hexadecimal="0102", encoding=encoding)
  # concat
  part_lists = [[], [""], ["00"], ["0102", "", "03"], ["", ""]]
  for _ in range(8):
    part_lists.append([_hexadecimal(random_source.randbytes(random_source.randint(0, 12))) for _ in range(random_source.randint(1, 6))])
  for parts in part_lists:
    for total_length in (None, 0, 2, 100):
      add("concat", parts_hexadecimal=parts, **({} if total_length is None else {"total_length": total_length}))
  add("concat_with_a_text_part", parts=["abc"])
  add("concat_with_a_text_part", parts=["00", "abc"])
  add("concat_that_is_not_a_list", value="abc")
  # alloc
  for size in (0, 1, 7, 64):
    for fill in (None, 0, 1, 255, 256, 257, -1):
      add("alloc", size=size, **({} if fill is None else {"fill": fill}))
  for size in (-1, 1.5, "3", None):
    add("alloc", size=size)
  # compare, equals
  pairs = [("", ""), ("00", ""), ("", "00"), ("0102", "0102"), ("0102", "0103"), ("0103", "0102"), ("01", "0102"), ("0102", "01"), ("ff", "00"), ("00", "ff")]
  for _ in range(20):
    prefix = random_source.randbytes(random_source.randint(0, 6))
    pairs.append((_hexadecimal(prefix + random_source.randbytes(random_source.randint(0, 3))), _hexadecimal(prefix + random_source.randbytes(random_source.randint(0, 3)))))
  for first, second in pairs:
    add("compare_static", first_hexadecimal=first, second_hexadecimal=second)
    add("compare_instance", first_hexadecimal=first, second_hexadecimal=second)
    add("equals", first_hexadecimal=first, second_hexadecimal=second, second_is_a_plain_uint8array=False)
    add("equals", first_hexadecimal=first, second_hexadecimal=second, second_is_a_plain_uint8array=True)
  add("equals_with_a_text", first_hexadecimal="6162", text="ab")
  add("compare_with_a_text", first_hexadecimal="6162", text="ab")
  # slice
  ten = _hexadecimal(bytes(range(10)))
  for start, end in ((None, None), (0, 0), (2, 5), (5, 2), (-3, None), (-5, -2), (0, 100), (100, 200), (3, None), (None, 4), (-100, 3), (1.5, 4.5)):
    add("slice", octets_hexadecimal=ten, **({} if start is None else {"start": start}), **({} if end is None else {"end": end}))
    add("slice_is_a_view", octets_hexadecimal=ten, **({} if start is None else {"start": start}), **({} if end is None else {"end": end}))
  # writing and reading numbers
  for size, offset, value in ((4, None, 0), (4, None, 1), (4, 0, 305419896), (4, None, 4294967295), (4, None, 4294967296), (4, None, -1), (8, 4, 4294967295), (8, 5, 1), (3, None, 1), (0, None, 1), (8, -1, 1), (8, 1, 7), (8, 4.5, 1)):
    add("write_u32be", size=size, value=value, **({} if offset is None else {"offset": offset}))
  for size, offset, value in ((1, None, 0), (1, None, 255), (1, None, 256), (1, None, -1), (3, 2, 7), (3, 3, 7), (0, None, 1)):
    add("write_u8", size=size, value=value, **({} if offset is None else {"offset": offset}))
  for size, offset, value in ((2, None, 0), (2, None, 65535), (2, None, 65536), (4, 2, 258), (4, 3, 258), (1, None, 1)):
    add("write_u16be", size=size, value=value, **({} if offset is None else {"offset": offset}))
  for size, offset, value in ((8, None, "0"), (8, None, "18446744073709551615"), (8, None, "18446744073709551616"), (10, 2, "72623859790382856"), (8, 1, "1"), (4, None, "1")):
    add("write_u64be", size=size, value_decimal_text=value, **({} if offset is None else {"offset": offset}))
  add("write_u64be_with_a_number", size=8, value=5)
  for octets, offset in ((_hexadecimal(bytes(range(8))), None), (_hexadecimal(bytes(range(8))), 2), (_hexadecimal(bytes(range(8))), 5), ("ffffffff", None), ("ffffffff00", 1), ("", None), ("0102", None), (_hexadecimal(bytes(range(8))), -1)):
    add("read_u32be", octets_hexadecimal=octets, **({} if offset is None else {"offset": offset}))
  for text, encoding in (("", "utf8"), ("abc", None), ("h\u00e9llo", "utf8"), ("\u65e5\u672c\u8a9e", "utf-8"), ("\U0001f600", "utf8"), ("\ud800", "utf8"), ("abcd", "hex"), ("abc", "hex"), ("Zm9v", "base64"),
                         ("Zm9vYg==", "base64"), ("Zm9vYg", "base64"), ("Zm9vYg", "base64url"), ("\u00e9", "latin1"), ("\u20ac", "latin1"), ("\u00e9", "ascii"), ("abc", "foo"),
                         ("zzzz", "hex"), ("Zm9v\nYg==", "base64"), ("Zm9v!", "base64"), ("=", "base64"), ("==", "base64"), ("===", "base64"), ("A", "base64"), ("abc", ""), ("\u00e9", "binary")):
    add("byte_length", text=text, **({} if encoding is None else {"encoding": encoding}))
  add("byte_length_of_octets", octets_hexadecimal="010203")
  for kind in ("buffer", "uint8array", "string", "null", "array"):
    add("is_buffer", kind=kind)
  for _ in range(6):
    add("to_json", octets_hexadecimal=_hexadecimal(random_source.randbytes(random_source.randint(0, 10))))
  return cases


def make_the_sha2_cases(random_source: random.Random) -> Tuple[List[dict], List[object]]:
  """Returns the cases and, in the same order, what hashlib and the base64 module of Python say: for a case whose digest is a plain digest the digest in hexadecimal (a text); for a case that asks for
  another output, the expected outcome as the programs report it (`{"value": ...}`); for a case that uses the hash after its digest was taken, `{"throws": true}`."""
  cases: List[dict] = []
  expected_hexadecimal: List[object] = []
  boundary_lengths = [55, 56, 57, 63, 64, 65, 111, 112, 113, 119, 120, 127, 128, 129, 239, 240, 255, 256, 257, 1000, 4096, 20000]

  def add_one(algorithm: str, message: bytes, output: str = "hex") -> None:
    cases.append({"algorithm": algorithm, "chunks": [{"octets_hexadecimal": _hexadecimal(message)}], "output": output})
    expected_hexadecimal.append(hashlib.new(algorithm.lower(), message).hexdigest())

  for algorithm, longest in (("sha256", 300), ("sha512", 300), ("sha384", 140)):
    for length in range(0, longest + 1):
      add_one(algorithm, random_source.randbytes(length))
    for length in boundary_lengths:
      if length > longest:
        add_one(algorithm, random_source.randbytes(length))
  for algorithm in ("SHA256", "SHA512"):
    add_one(algorithm, b"abc")
  # the forms in which update() is given the octets (found necessary by mutation testing on 2026-12-17): a view into a larger buffer must hash its own octets only; the octets that were given must be
  # taken as they were at the call of update() (changed afterwards, the digest is the same); a plain Uint8Array, a DataView and a Uint16Array are accepted by Node and hash their octets
  for algorithm in ("sha256", "sha512"):
    message = random_source.randbytes(100)
    for form in ("buffer", "plain_uint8array", "buffer_view_with_an_offset", "dataview_with_an_offset", "uint16array_with_an_offset"):
      cases.append({"algorithm": algorithm, "chunks": [{"octets_hexadecimal": _hexadecimal(message), "form": form}], "output": "hex"})
      expected_hexadecimal.append(hashlib.new(algorithm, message).hexdigest())
    for form in ("buffer", "plain_uint8array", "buffer_view_with_an_offset", "dataview_with_an_offset", "uint16array_with_an_offset"):
      cases.append({"algorithm": algorithm, "chunks": [{"octets_hexadecimal": _hexadecimal(message), "form": form, "changed_after_update": True}, {"octets_hexadecimal": _hexadecimal(b"more"), "form": form}], "output": "hex"})
      expected_hexadecimal.append(hashlib.new(algorithm, message + b"more").hexdigest())
  # in several pieces (an empty piece among them), as text, as hexadecimal text, and with the other outputs
  for _ in range(10):
    message = random_source.randbytes(200)
    cut_points = sorted(random_source.sample(range(0, 201), random_source.randint(1, 4)))
    pieces = [message[start:end] for start, end in zip([0] + cut_points, cut_points + [200])]
    pieces.insert(random_source.randrange(len(pieces) + 1), b"")
    cases.append({"algorithm": "sha256", "chunks": [{"octets_hexadecimal": _hexadecimal(piece)} for piece in pieces], "output": "hex"})
    expected_hexadecimal.append(hashlib.sha256(message).hexdigest())
  cases.append({"algorithm": "sha256", "chunks": [{"text": "h\u00e9llo", "encoding": "utf8"}, {"text": "68656c6c6f", "encoding": "hex"}, {"text": "abc"}], "output": "hex"})
  expected_hexadecimal.append(hashlib.sha256("h\u00e9llo".encode() + b"hello" + b"abc").hexdigest())
  cases.append({"algorithm": "sha512", "chunks": [{"text": "\u00e9", "encoding": "latin1"}, {"text": "Zm9v", "encoding": "base64"}], "output": "hex"})
  expected_hexadecimal.append(hashlib.sha512(b"\xe9" + b"foo").hexdigest())
  digest_of_abc = hashlib.sha256(b"abc").digest()
  expected_outcome_by_output = {
    None: {"value": {"octets_hexadecimal": digest_of_abc.hex(), "is_buffer": True}}, "buffer": {"value": {"octets_hexadecimal": digest_of_abc.hex(), "is_buffer": True}},
    "base64": {"value": base64.b64encode(digest_of_abc).decode("ascii")}, "base64url": {"value": base64.urlsafe_b64encode(digest_of_abc).decode("ascii").rstrip("=")},
    "hex": {"value": digest_of_abc.hex()}}
  for output in (None, "base64", "base64url", "hex", "buffer"):
    cases.append({"algorithm": "sha256", "chunks": [{"octets_hexadecimal": _hexadecimal(b"abc")}], **({} if output is None else {"output": output})})
    expected_hexadecimal.append(expected_outcome_by_output[output])
  for after in ("digest_again", "update"):
    cases.append({"algorithm": "sha256", "chunks": [{"octets_hexadecimal": "616263"}], "output": "hex", "after_the_digest": after})
    expected_hexadecimal.append({"throws": True})
  return cases, expected_hexadecimal


def make_the_random_cases() -> List[dict]:
  cases: List[dict] = []
  for size in (0, 1, 2, 16, 32, 33, 100, 65536, 65537, 200000, -1, 1.5, "5", None):
    cases.append({"operation": "random_bytes", "size": size})
  for minimum_or_maximum, maximum in ((10, None), (1, None), (0, 1), (5, 10), (-5, 5), (0, 2**40), (5, 5), (10, 5), (1.5, None), ("a", None), (2**48 + 1, None), (0, 2**48 - 1), (0, 2**48)):
    cases.append({"operation": "random_int", "minimum_or_maximum": minimum_or_maximum, **({} if maximum is None else {"maximum": maximum}), "number_of_draws": 100})
  return cases


def make_the_timing_safe_equal_cases(random_source: random.Random) -> List[dict]:
  cases = [{"first_hexadecimal": "", "second_hexadecimal": ""}, {"first_hexadecimal": "00", "second_hexadecimal": "00"}, {"first_hexadecimal": "00", "second_hexadecimal": "01"},
           {"first_hexadecimal": "0001", "second_hexadecimal": "00"}, {"first_hexadecimal": "00", "second_hexadecimal": ""}, {"first_hexadecimal": "616263", "second_hexadecimal": "616263", "not_octets": True}]
  for _ in range(10):
    octets = random_source.randbytes(32)
    cases.append({"first_hexadecimal": _hexadecimal(octets), "second_hexadecimal": _hexadecimal(octets)})
    changed = bytearray(octets)
    changed[random_source.randrange(32)] ^= 1 << random_source.randrange(8)
    cases.append({"first_hexadecimal": _hexadecimal(octets), "second_hexadecimal": _hexadecimal(bytes(changed))})
  return cases


def _ed25519_public_key_info(public_key: bytes) -> bytes:
  return DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY_INFO + public_key


def make_the_ed25519_cases(random_source: random.Random) -> Tuple[List[dict], List[dict]]:
  """Returns the cases and, in the same order, the verdict of OpenSSL (the `cryptography` package): {"verdict": true|false|"refused"} for each."""
  from cryptography.exceptions import InvalidSignature
  from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
  from cryptography.hazmat.primitives.serialization import load_der_public_key

  cases: List[dict] = []
  verdicts_of_openssl: List[dict] = []

  def add(public_key_info: bytes, message: bytes, signature: bytes, name: str, verdict_that_the_form_of_an_argument_makes_certain: object = None, **forms_of_the_arguments: str) -> None:
    """`forms_of_the_arguments` (algorithm, key_form, data_form, signature_form) say in which form verify() is given an argument; when Node refuses the form, the verdict is "refused"."""
    cases.append({"name": name, "public_key_spki_der_hexadecimal": _hexadecimal(public_key_info), "message_hexadecimal": _hexadecimal(message), "signature_hexadecimal": _hexadecimal(signature), **forms_of_the_arguments})
    if verdict_that_the_form_of_an_argument_makes_certain is not None:
      verdicts_of_openssl.append({"verdict": verdict_that_the_form_of_an_argument_makes_certain})
      return
    try:
      public_key = load_der_public_key(public_key_info)
      if not isinstance(public_key, Ed25519PublicKey):
        verdicts_of_openssl.append({"verdict": "refused"})
        return
      try:
        public_key.verify(signature, message)
        verdicts_of_openssl.append({"verdict": True})
      except InvalidSignature:
        verdicts_of_openssl.append({"verdict": False})
    except (ValueError, TypeError):
      verdicts_of_openssl.append({"verdict": "refused"})

  rfc_vectors = json.loads((PROJECT_ROOT / "vectors" / "rfc_8032_section_7_1_ed25519.json").read_text(encoding="utf-8"))["values"]["vectors"]
  for vector in rfc_vectors:
    public_key = bytes.fromhex(vector["public_key_hexadecimal"])
    message = bytes.fromhex(vector["message_hexadecimal"])
    signature = bytes.fromhex(vector["signature_hexadecimal"])
    add(_ed25519_public_key_info(public_key), message, signature, f"RFC 8032 {vector['name']}")
    add(_ed25519_public_key_info(public_key), message + b"\x00", signature, f"RFC 8032 {vector['name']} with a message that is one octet longer")
    for bit in (0, 7, 255, 256, 300, 511):
      damaged = bytearray(signature)
      damaged[bit // 8] ^= 1 << (bit % 8)
      add(_ed25519_public_key_info(public_key), message, bytes(damaged), f"RFC 8032 {vector['name']} with bit {bit} of the signature changed")
    damaged_key = bytearray(public_key)
    damaged_key[5] ^= 0x10
    add(_ed25519_public_key_info(bytes(damaged_key)), message, signature, f"RFC 8032 {vector['name']} with a changed public key")
    s_value = int.from_bytes(signature[32:], "little")
    if s_value + ORDER_OF_THE_ED25519_BASE_POINT_GROUP < 2**256:
      add(_ed25519_public_key_info(public_key), message, signature[:32] + (s_value + ORDER_OF_THE_ED25519_BASE_POINT_GROUP).to_bytes(32, "little"), f"RFC 8032 {vector['name']} with S + L (a non canonical S)")
    add(_ed25519_public_key_info(public_key), message, signature[:63], f"RFC 8032 {vector['name']} with a signature of 63 octets")
    add(_ed25519_public_key_info(public_key), message, signature + b"\x00", f"RFC 8032 {vector['name']} with a signature of 65 octets")
    add(_ed25519_public_key_info(public_key), message, b"", f"RFC 8032 {vector['name']} with an empty signature")
    add(_ed25519_public_key_info(public_key), message, signature[:32] + bytes(32), f"RFC 8032 {vector['name']} with S = 0")
    add(_ed25519_public_key_info(public_key), message, bytes(32) + signature[32:], f"RFC 8032 {vector['name']} with R = 0")
  # small order public keys: the identity and the other points of order 1, 2, 4 and 8, with a signature that is R = base point, S = 1 (valid for the identity key by the equation without the cofactor)
  base_point_encoding = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
  small_order_encodings = {
    "the identity": "0100000000000000000000000000000000000000000000000000000000000000",
    "order 2": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "order 4 (first)": "0000000000000000000000000000000000000000000000000000000000000000",
    "order 4 (second)": "0000000000000000000000000000000000000000000000000000000000000080",
    "order 8 (first)": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "order 8 (second)": "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "order 8 (third)": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "order 8 (fourth)": "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    # the same points written in the ways that RFC 8032 refuses and OpenSSL accepts (found by mutation testing on 2026-12-17; the probe on this machine: Node 20.19.2 with OpenSSL 3.5.8 and the
    # `cryptography` package both verify the signature R = base point, S = 1 under the identity written like this): x = 0 with the sign bit set, and a y that is not below the prime 2^255 - 19
    "the identity with the sign bit set (x = 0)": "0100000000000000000000000000000000000000000000000000000000000080",
    "order 2 with the sign bit set (x = 0)": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "the identity as y = p + 1 (not below the prime)": "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "the identity as y = p + 1 with the sign bit set": "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "order 4 as y = p (not below the prime)": "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "order 4 as y = p with the sign bit set": "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  }
  for name, encoding_hexadecimal in small_order_encodings.items():
    add(_ed25519_public_key_info(bytes.fromhex(encoding_hexadecimal)), b"any message", base_point_encoding + (1).to_bytes(32, "little"), f"a public key of small order: {name}, with the signature R = base point, S = 1")
    add(_ed25519_public_key_info(bytes.fromhex(encoding_hexadecimal)), b"any message", bytes(64), f"a public key of small order: {name}, with the signature of all zero octets")
  # a valid signature under the identity written as a key (R = base point, S = 1) with one octet of R changed, for each octet but the first: the defect that compares the first octet of R only says valid
  # (the identity gives the same recomputed R whatever the challenge is, so only the octets that differ decide; the first octet is the one that the changed copies share with the valid one)
  identity_key_info = _ed25519_public_key_info(bytes.fromhex(small_order_encodings["the identity"]))
  for position in range(1, 32):
    changed_base_point_encoding = bytearray(base_point_encoding)
    changed_base_point_encoding[position] ^= 0x01
    add(identity_key_info, b"any message", bytes(changed_base_point_encoding) + (1).to_bytes(32, "little"), f"the identity as the key, R = the base point with octet {position} changed, S = 1")
  # keys and signatures of fresh random keys, and the same with one bit changed
  for index in range(20):
    private_key = Ed25519PrivateKey.from_private_bytes(random_source.randbytes(32))
    public_key = private_key.public_key().public_bytes_raw()
    message = random_source.randbytes(random_source.choice([0, 1, 31, 32, 33, 64, 100, 1000]))
    signature = private_key.sign(message)
    add(_ed25519_public_key_info(public_key), message, signature, f"a fresh key {index}, the signature as it is")
    damaged_message = bytearray(message or b"\x00")
    damaged_message[random_source.randrange(len(damaged_message))] ^= 1 << random_source.randrange(8)
    add(_ed25519_public_key_info(public_key), bytes(damaged_message) if message else b"\x01", signature, f"a fresh key {index}, a changed message")
    damaged_signature = bytearray(signature)
    damaged_signature[random_source.randrange(64)] ^= 1 << random_source.randrange(8)
    add(_ed25519_public_key_info(public_key), message, bytes(damaged_signature), f"a fresh key {index}, a signature with one bit changed")
  # the forms in which verify() is given its arguments (found necessary by mutation testing on 2026-12-17; the reference is Node 20: it reads a text as the data in UTF-8, accepts a plain Uint8Array, a
  # DataView and a view with an offset for the data and the signature, accepts `undefined` for the algorithm, and refuses a digest name for an Ed25519 key, an ArrayBuffer as the data, a text or an
  # ArrayBuffer as the signature, and anything that is not a key object as the key)
  vector_with_an_empty_message, vector_with_two_octets = rfc_vectors[0], rfc_vectors[2]
  for vector in (vector_with_an_empty_message, vector_with_two_octets):
    key_info = _ed25519_public_key_info(bytes.fromhex(vector["public_key_hexadecimal"]))
    message = bytes.fromhex(vector["message_hexadecimal"])
    signature = bytes.fromhex(vector["signature_hexadecimal"])
    label = f"RFC 8032 {vector['name']}"
    add(key_info, message, signature, f"{label}, the algorithm given as undefined", algorithm="undefined")
    add(key_info, message, signature, f"{label}, the algorithm given as null", algorithm="null")
    add(key_info, message, signature, f"{label}, the algorithm given as the digest name sha256", "refused", algorithm="sha256")
    add(key_info, message, signature, f"{label}, the algorithm given as the digest name sha512", "refused", algorithm="sha512")
    add(key_info, message, signature, f"{label}, the algorithm given as an empty text", "refused", algorithm="empty_text")
    if message.isascii():  # a message can be given as a text only when its octets are a text (the message of the second vector is not UTF-8)
      add(key_info, message, signature, f"{label}, the message given as a text", data_form="text")
    add(key_info, message, signature, f"{label}, the message given as an ArrayBuffer", "refused", data_form="array_buffer")
    add(key_info, message, signature, f"{label}, the signature given as a text", "refused", signature_form="text")
    add(key_info, message, signature, f"{label}, the signature given as an ArrayBuffer", "refused", signature_form="array_buffer")
    add(key_info, message, signature, f"{label}, the key given as the octets of its key info", "refused", key_form="der_buffer")
    add(key_info, message, signature, f"{label}, the key given as a text", "refused", key_form="text")
    for form in ("plain_uint8array", "buffer_view_with_an_offset", "dataview_with_an_offset"):
      add(key_info, message, signature, f"{label}, the message given as {form}", data_form=form)
      add(key_info, message, signature, f"{label}, the signature given as {form}", signature_form=form)
      add(key_info, message, signature, f"{label}, the message and the signature given as {form}", data_form=form, signature_form=form)
  key_info = _ed25519_public_key_info(bytes.fromhex(vector_with_two_octets["public_key_hexadecimal"]))
  add(key_info, bytes.fromhex(vector_with_two_octets["message_hexadecimal"]), bytes.fromhex(vector_with_two_octets["signature_hexadecimal"]), "RFC 8032 the message given as uint16array_with_an_offset",
      data_form="uint16array_with_an_offset")
  private_key_for_texts = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
  key_info_for_texts = _ed25519_public_key_info(private_key_for_texts.public_key().public_bytes_raw())
  for text in ("abc", "h\u00e9llo world"):
    add(key_info_for_texts, text.encode("utf-8"), private_key_for_texts.sign(text.encode("utf-8")), f"a message that is the text {text!r}, given as a text", data_form="text")
    add(key_info_for_texts, (text + "!").encode("utf-8"), private_key_for_texts.sign(text.encode("utf-8")), f"a message that is the text {text!r} with a change, given as a text", data_form="text")
  # keys that are not what the library gives: a wrong prefix, a wrong length, trailing octets, garbage, another type of key
  public_key = bytes.fromhex(rfc_vectors[0]["public_key_hexadecimal"])
  signature = bytes.fromhex(rfc_vectors[0]["signature_hexadecimal"])
  good_info = _ed25519_public_key_info(public_key)
  add(good_info[:-1], b"", signature, "a public key info that is one octet short")
  add(good_info + b"\x00", b"", signature, "a public key info with one octet too many")
  # the `cryptography` package refuses octets after the key info, Node (OpenSSL's d2i) reads the first object and ignores them, and the shim does what Node does: the verdict of Node is the reference here
  verdicts_of_openssl[-1] = {"verdict": VERDICT_TEXT_FOR_A_CASE_THAT_NODE_AND_THE_CRYPTOGRAPHY_PACKAGE_ANSWER_DIFFERENTLY}
  add(bytes([good_info[0] ^ 1]) + good_info[1:], b"", signature, "a public key info that starts with another octet")
  add(good_info[:8] + bytes([0x71]) + good_info[9:], b"", signature, "a public key info with another algorithm identifier")
  add(b"", b"", signature, "an empty public key info")
  add(random_source.randbytes(44), b"", signature, "a public key info of random octets")
  add(bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004") + random_source.randbytes(64), b"", signature, "a public key info of another type (an EC key shape)")
  return cases, verdicts_of_openssl


def make_the_path_cases() -> List[dict]:
  cases: List[dict] = []
  for arguments in ([], [""], ["a"], ["a", "b"], ["/a", "b"], ["a", "", "b"], ["a/", "/b"], ["a/..", "b"], ["..", "a"], ["../..", "a"], ["/", "a"], ["/a/b/../c"], ["a", "../.."], ["a//b"], ["./a"], ["a/."], ["/.."],
                    ["", "", ""], ["a", "b", "c", "d"], ["/spec", "poseidon.json"], ["javascript/src/core", "..", "..", ".."], ["a", 5], ["/a/b/", ".."], ["//a", "b"], ["a", "b/", "../c/"]):
    cases.append({"function_name": "join", "arguments": arguments})
  for argument in ["", ".", "..", "/", "//", "///", "/..", "a/b/../c", "a//b", "./a/./b/", "a/b/", "/a/b/", "../a", "a/../../b", "/a/../..", "a/..", "a/../", ".//", "...", ".../a", "a/.../b", "/a/./b", "a/./", "./", "../", "a/b/../..", "a/b/../../.."]:
    cases.append({"function_name": "normalize", "arguments": [argument]})
  cases.append({"function_name": "normalize", "arguments": [5]})
  for arguments in (["a"], ["a", "b"], ["/a", "b"], ["a", "/b"], ["a", "/b", "c"], ["..", "a"], ["/a/b", "../c"], ["", "a"], ["a", ""], ["/a/b/", ".."], ["//a"], ["/a//b"], ["/.."], ["a", ".."], ["/"], ["a/b", "../../.."], [""], [], ["a", 5]):
    cases.append({"function_name": "resolve", "arguments": arguments})
  for argument in ["", "/", "//", "///", "a", "/a", "/a/b", "/a/b/", "a/b", "a/b/", "a//b", "//a", "///a", "/a//", ".", "..", "a/", "/a/b/c.txt", "a/b/c/", "a/b//", "/a/b//c"]:
    cases.append({"function_name": "dirname", "arguments": [argument]})
  cases.append({"function_name": "dirname", "arguments": [5]})
  for arguments in (["/a/b.txt"], ["/a/b.txt", ".txt"], ["b.txt", "b.txt"], ["/a/b/"], ["/"], [""], ["a"], ["/a/b.txt", "t"], ["/a/b.txt", "xt"], ["//a//"], ["a.b.c", ".c"], ["a", "a"], ["/a/b", "b"], ["/a/.hidden", ".hidden"],
                    ["a/b", "a/b"], ["/a/b.txt", ""], ["a/b.txt", "b.txt"], ["/a/b", "/a/b"], ["aaa", "aa"], ["a.txt", ".txt"], [".txt", ".txt"], ["x/.txt", ".txt"],
                    ["/a/b///", "b"], ["a/bb", "b"], ["a/ab", "ab"], ["//", "x"], ["a/b/", "/"], ["a/b/", "b/"], ["a/b", "a"], ["x/aab", "ab"], ["a/b", 5]):
    cases.append({"function_name": "basename", "arguments": arguments})
  return cases


def make_the_url_cases() -> List[dict]:
  cases: List[dict] = []
  for text in ("file:///a/b", "file:///a/b%20c", "file:///a/b%2Fc", "file:///a/b%2fc", "file:///a/b%E2%82%AC", "file:///", "file://localhost/a", "file://host/a", "file:///a/b?x=1#frag", "file:///a/../b", "file:///a//b",
               "file:///C:/x", "relative/path", "", "file:", "file:a/b", "file:///a/%zz", "file:///a/%00b", "FILE:///A/B", "ftp://h/a", "data:text/plain,abc"):
    cases.append({"input": text, "as_a_url_object": False})
    if text.startswith(("file:", "FILE:")) and text != "file:///a/%zz":
      cases.append({"input": text, "as_a_url_object": True})
  return cases


def make_the_fs_cases() -> dict:
  files = {
    "/a/b.json": _hexadecimal(b'{"k": 1}\n'),
    "/a/c/d.txt": _hexadecimal(b"hello"),
    "/a/c/e.bin": _hexadecimal(bytes([0, 255, 128, 10, 13, 200])),
    "/x/y.json": _hexadecimal("\ufeff{\"name\": \"caf\u00e9\"}".encode()),
    "/empty": "",
    "/a/b c.json": _hexadecimal(b'{"k": 2}\n'),
    "/a/100%.txt": _hexadecimal(b"percent"),
  }
  operations: List[dict] = []
  for path in ["/a/b.json", "/a", "/a/", "/a/c", "/a/c/", "/a/nope", "/nope", "/", "", "/a/b.json/", "/x/y.json", "/empty", "/a/c/d.txt", "/x", "/a/c/e.bin", "/a/b.json/x", "/empty/"]:
    operations.append({"operation": "exists", "path": path})
  for path in ["/a/b.json", "/a/c/e.bin", "/empty", "/a", "/nope", "/a/c/", "/a/b.json/", "/x/y.json", "/a/b.json/x", "/a/c/d.txt/", "/a/c/d.txt/e/f", "/nope/"]:
    operations.append({"operation": "read", "path": path})
  for path, encoding in (("/a/b.json", None), ("/a/b.json", "utf8"), ("/x/y.json", "utf8"), ("/x/y.json", None), ("/a/c/e.bin", "hex"), ("/a/c/e.bin", "base64"), ("/nope", "utf8"), ("/empty", "utf8"), ("/a", "utf8")):
    operations.append({"operation": "read_text", "path": path, **({} if encoding is None else {"encoding": encoding})})
  for path in ["/a/b.json", "/a", "/a/c", "/", "/nope", "/empty", "/x/", "/a/c/e.bin", "/a/b.json/", "/a/b.json/x", "/nope/x"]:
    operations.append({"operation": "stat", "path": path})
  for path in ["/a", "/a/c", "/x", "/", "/a/b.json", "/nope", "/a/", "/a/b.json/x", "/a/b.json/", "/empty"]:
    operations.append({"operation": "readdir", "path": path})
  # a file: URL object as the path: the percent-encoded characters are decoded (the names with a space and with a percent sign are the cases; found necessary by mutation testing on 2026-12-17)
  for path in ["/a/b c.json", "/a/100%.txt", "/a/b.json", "/nope", "/a", "/a/c/d.txt", "/empty"]:
    operations.append({"operation": "read_by_url", "path": path})
  for path in ["/a/b c.json", "/a/100%.txt", "/a/b%20c.json", "/nope"]:
    operations.append({"operation": "exists_by_url", "path": path})
  return {"files": files, "operations": operations}


def make_the_typed_cases() -> Tuple[dict, dict]:
  """The cases that only the shims have, and what each must give (typed here, since Node has nothing to compare with)."""
  not_provided = NAME_OF_THE_ERROR_CODE_OF_A_FUNCTION_THAT_THE_SHIMS_DO_NOT_PROVIDE
  named_error_calls = [
    {"namespace": "crypto", "function_name": "createHmac", "arguments": ["sha256", "key"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createPrivateKey", "arguments": ["abc"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "generateKeyPairSync", "arguments": ["ed25519"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "sign", "arguments": [None, "abc", "key"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createCipheriv", "arguments": ["aes-256-gcm", "key", "iv"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createDecipheriv", "arguments": ["aes-256-gcm", "key", "iv"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "hkdfSync", "arguments": ["sha256", "key", "salt", "info", 32], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "X509Certificate", "arguments": ["abc"], "constructs_it": True, "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createHash", "arguments": ["md5"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createHash", "arguments": ["sha1"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "createPublicKey", "arguments": ["-----BEGIN PUBLIC KEY-----"], "expected_error_code": not_provided},
    {"namespace": "crypto", "function_name": "verify", "arguments": ["sha256", "data", "key", "signature"], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "openSync", "arguments": ["/a", "w"], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "closeSync", "arguments": [3], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "writeSync", "arguments": [3, "x"], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "fsyncSync", "arguments": [3], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "mkdirSync", "arguments": ["/a"], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "unlinkSync", "arguments": ["/a"], "expected_error_code": not_provided},
    {"namespace": "fs", "function_name": "linkSync", "arguments": ["/a", "/b"], "expected_error_code": not_provided},
    {"namespace": "os_and_child_process", "function_name": "homedir", "arguments": [], "expected_error_code": not_provided},
    {"namespace": "os_and_child_process", "function_name": "platform", "arguments": [], "expected_error_code": not_provided},
    {"namespace": "os_and_child_process", "function_name": "spawn", "arguments": ["ls"], "expected_error_code": not_provided},
    {"namespace": "os_and_child_process", "function_name": "spawnSync", "arguments": ["ls"], "expected_error_code": not_provided},
    {"namespace": "Buffer", "function_name": "from", "arguments": ["abc", "utf16le"], "expected_error_code": "ERR_UNKNOWN_ENCODING"},
    {"namespace": "Buffer", "function_name": "from", "arguments": ["abc", "ucs2"], "expected_error_code": "ERR_UNKNOWN_ENCODING"},
  ]
  http_url_paths = [
    {"input": "http://127.0.0.1:1234/javascript/src/core/x.mjs", "expected_path": "/javascript/src/core/x.mjs"},
    {"input": "https://example.org/a%20b/c", "expected_path": "/a b/c"},
    {"input": "http://h/", "expected_path": "/"},
  ]
  document = {"named_error_calls": [{key: value for key, value in call.items() if key != "expected_error_code"} for call in named_error_calls],
              "http_url_paths": [{"input": entry["input"]} for entry in http_url_paths]}
  expectations = {"named_error_calls": [call["expected_error_code"] for call in named_error_calls], "http_url_paths": [entry["expected_path"] for entry in http_url_paths]}
  return document, expectations


def make_the_shim_cases_document() -> Tuple[dict, dict]:
  """Returns (the document for the JavaScript programs, the expectations from the other oracles)."""
  random_source = random.Random(SEED_OF_THE_RANDOM_CASES)
  sha2_cases, sha2_expected_hexadecimal = make_the_sha2_cases(random_source)
  ed25519_cases, ed25519_verdicts_of_openssl = make_the_ed25519_cases(random_source)
  typed_cases, typed_expectations = make_the_typed_cases()
  document = {
    "format": "airs-zkpr-browser-shim-cases-v1",
    "buffer_cases": make_the_buffer_cases(random_source),
    "sha2_cases": sha2_cases,
    "random_cases": make_the_random_cases(),
    "timing_safe_equal_cases": make_the_timing_safe_equal_cases(random_source),
    "ed25519_cases": ed25519_cases,
    "path_cases": make_the_path_cases(),
    "url_cases": make_the_url_cases(),
    "fs_cases": make_the_fs_cases(),
    "typed_cases": typed_cases,
  }
  expectations: Dict[str, object] = {"sha2_expected_hexadecimal": sha2_expected_hexadecimal, "ed25519_verdicts_of_openssl": ed25519_verdicts_of_openssl, "typed": typed_expectations}
  return document, expectations
