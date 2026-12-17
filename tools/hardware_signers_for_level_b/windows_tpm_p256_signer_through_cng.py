"""A Level B hardware signer for a P-256 key that lives in the TPM of a Windows machine.

WHAT IT IS. The prover of the Level B recipes (python/.../presentations/hardware_key_presentations.py) never holds the private key: it is given a SIGNER, a function from the 32-octet SHA-256 digest of the
Level B message to the octets of an ECDSA signature. This module makes that function for a key stored in the Trusted Platform Module through the Windows "Cryptography API: Next Generation" (CNG), provider
"Microsoft Platform Crypto Provider". The private key is created INSIDE the TPM and cannot be exported: this program only ever sees the public key and the signatures.

HOW. Only the Python standard library is used (ctypes on ncrypt.dll), so the signer needs no installation on the machine that holds the TPM. The signature that CNG gives for an ECDSA P-256 key is the 64 octets r then s
(IEEE P1363), which is one of the two forms that the library's reader accepts (core/hardware_key_arithmetic_for_level_b.py: read_an_ecdsa_p256_signature_from_octets_or_refuse). The digest is signed AS IT IS
(no second hashing): CNG's NCryptSignHash signs a hash value, which is exactly what the circuit expects (the signed message is hashed once, by the caller).

WHY IT IS A TOOL AND NOT PART OF THE LIBRARY. It works on Windows only, and the library's contract is the signer FUNCTION (DECISIONS F55 (8): "THE PROVER takes a SIGNER (a function from the 32-octet digest to a signature)"); any device that
can sign a digest can be adapted in about this much code. Gate C6.7 uses it.

WHAT IT NEVER DOES. It never prints or stores a private key (there is none to print), never asks for a PIN, and never deletes a key that it did not create in this run unless the caller asks for that by name.
A key that was created by this module is a PERSISTED key of the current Windows user (not a machine key, so no administrator right is needed); the caller must delete it when the test is over.
"""
from __future__ import annotations

import base64
import sys
from typing import Any, Callable, Dict, Optional, Tuple

NAME_OF_THE_WINDOWS_STORAGE_PROVIDER_THAT_KEEPS_KEYS_INSIDE_THE_TPM = "Microsoft Platform Crypto Provider"
NAME_OF_THE_CNG_ALGORITHM_ECDSA_ON_THE_CURVE_P256 = "ECDSA_P256"
NAME_OF_THE_CNG_BLOB_TYPE_OF_AN_ECC_PUBLIC_KEY = "ECCPUBLICBLOB"
NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_WHAT_A_KEY_MAY_BE_USED_FOR = "Key Usage"
NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_WHETHER_A_KEY_MAY_BE_EXPORTED = "Export Policy"
VALUE_OF_THE_CNG_KEY_USAGE_FLAG_ALLOW_SIGNING = 0x00000002
VALUE_OF_THE_CNG_EXPORT_POLICY_THAT_ALLOWS_NO_EXPORT = 0x00000000
NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_HOW_A_KEY_IS_IMPLEMENTED = "Impl Type"  # NCRYPT_IMPL_TYPE_PROPERTY
NAME_OF_THE_CNG_PROPERTY_OF_THE_ALGORITHM_NAME_OF_A_KEY = "Algorithm Name"
NAME_OF_THE_CNG_PROPERTY_OF_THE_LENGTH_OF_A_KEY_IN_BITS = "Length"
NAME_OF_THE_CNG_PROPERTY_OF_THE_NAME_OF_AN_OBJECT = "Name"  # of a provider handle: the name of the provider
VALUE_OF_THE_CNG_IMPLEMENTATION_TYPE_FLAG_HARDWARE = 0x00000001  # NCRYPT_IMPL_HARDWARE_FLAG
VALUE_OF_THE_CNG_IMPLEMENTATION_TYPE_FLAG_SOFTWARE = 0x00000002  # NCRYPT_IMPL_SOFTWARE_FLAG
MAGIC_NUMBER_OF_A_CNG_ECDSA_P256_PUBLIC_KEY_BLOB_ECS1 = 0x31534345
NUMBER_OF_OCTETS_OF_ONE_P256_COORDINATE = 32
NUMBER_OF_OCTETS_OF_THE_DIGEST_THAT_IS_SIGNED = 32
NUMBER_OF_OCTETS_OF_A_P256_SIGNATURE_IN_THE_FORM_R_THEN_S = 64
WINDOWS_STATUS_CODE_NTE_BAD_KEYSET_THE_KEY_DOES_NOT_EXIST = 0x80090016
WINDOWS_STATUS_CODE_NTE_EXISTS_A_KEY_OF_THAT_NAME_EXISTS = 0x8009000F


class TpmKeyOperationFailed(Exception):
  """A call of the Windows key storage API failed. The message names the call and the status code (a number, never a secret)."""


def load_the_windows_ncrypt_library_with_the_types_of_the_functions_that_this_module_calls_or_refuse() -> Any:
  if sys.platform != "win32":
    raise TpmKeyOperationFailed("this signer works only on Windows (the TPM is reached through ncrypt.dll)")
  import ctypes  # imported here so that this file can be read (and its other parts tested) on any system
  library = ctypes.WinDLL("ncrypt.dll")
  handle_type = ctypes.c_size_t  # NCRYPT_HANDLE is a ULONG_PTR
  status_type = ctypes.c_long  # SECURITY_STATUS
  pointer_to_handle_type = ctypes.POINTER(handle_type)
  pointer_to_unsigned_long_type = ctypes.POINTER(ctypes.c_ulong)
  library.NCryptOpenStorageProvider.argtypes = [pointer_to_handle_type, ctypes.c_wchar_p, ctypes.c_ulong]
  library.NCryptOpenStorageProvider.restype = status_type
  library.NCryptCreatePersistedKey.argtypes = [handle_type, pointer_to_handle_type, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong]
  library.NCryptCreatePersistedKey.restype = status_type
  library.NCryptSetProperty.argtypes = [handle_type, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
  library.NCryptSetProperty.restype = status_type
  library.NCryptFinalizeKey.argtypes = [handle_type, ctypes.c_ulong]
  library.NCryptFinalizeKey.restype = status_type
  library.NCryptOpenKey.argtypes = [handle_type, pointer_to_handle_type, ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong]
  library.NCryptOpenKey.restype = status_type
  library.NCryptExportKey.argtypes = [handle_type, handle_type, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, pointer_to_unsigned_long_type, ctypes.c_ulong]
  library.NCryptExportKey.restype = status_type
  library.NCryptSignHash.argtypes = [handle_type, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, pointer_to_unsigned_long_type, ctypes.c_ulong]
  library.NCryptSignHash.restype = status_type
  library.NCryptGetProperty.argtypes = [handle_type, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_ulong, pointer_to_unsigned_long_type, ctypes.c_ulong]
  library.NCryptGetProperty.restype = status_type
  library.NCryptDeleteKey.argtypes = [handle_type, ctypes.c_ulong]
  library.NCryptDeleteKey.restype = status_type
  library.NCryptFreeObject.argtypes = [handle_type]
  library.NCryptFreeObject.restype = status_type
  return library


def raise_unless_the_windows_status_code_says_success(name_of_the_call_that_returned_it: str, status_code_that_the_call_returned: int) -> None:
  if status_code_that_the_call_returned != 0:
    raise TpmKeyOperationFailed(f"{name_of_the_call_that_returned_it} failed with the Windows status code 0x{status_code_that_the_call_returned & 0xFFFFFFFF:08X}")


def encode_octets_as_base64_url_text_without_padding(octets: bytes) -> str:
  return base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii")


class P256KeyInsideTheTpmOfThisWindowsMachine:
  """One P-256 signing key that is kept inside the TPM, opened or created through CNG. Use it in a `with` block: leaving the block frees the handles and KEEPS the key; call
  `delete_this_key_from_the_tpm_and_free_its_handles()` to remove the key."""

  def __init__(self, *, windows_key_name: str, library_with_typed_functions: Any, storage_provider_handle: int, key_handle: int) -> None:
    self.windows_key_name = windows_key_name
    self._library_with_typed_functions = library_with_typed_functions
    self._storage_provider_handle = storage_provider_handle
    self._key_handle = key_handle
    self._the_handles_have_been_freed_or_the_key_deleted = False

  @classmethod
  def create_a_new_non_exportable_signing_key_in_the_tpm_under_this_name(cls, windows_key_name: str) -> "P256KeyInsideTheTpmOfThisWindowsMachine":
    """Creates the key; refuses (does NOT overwrite) when a key of that name already exists."""
    import ctypes
    if type(windows_key_name) is not str or len(windows_key_name) < 8:
      raise ValueError("the Windows key name must be a text of at least 8 characters, so that it cannot be mistaken for a key of another program")
    library = load_the_windows_ncrypt_library_with_the_types_of_the_functions_that_this_module_calls_or_refuse()
    provider_handle = ctypes.c_size_t(0)
    raise_unless_the_windows_status_code_says_success(
      "NCryptOpenStorageProvider", library.NCryptOpenStorageProvider(ctypes.byref(provider_handle), NAME_OF_THE_WINDOWS_STORAGE_PROVIDER_THAT_KEEPS_KEYS_INSIDE_THE_TPM, 0))
    key_handle = ctypes.c_size_t(0)
    try:
      # dwFlags 0: a key of the current user (the flag NCRYPT_OVERWRITE_KEY_FLAG is NOT given, so that a key of the same name is never replaced).
      raise_unless_the_windows_status_code_says_success(
        "NCryptCreatePersistedKey", library.NCryptCreatePersistedKey(provider_handle.value, ctypes.byref(key_handle), NAME_OF_THE_CNG_ALGORITHM_ECDSA_ON_THE_CURVE_P256, windows_key_name, 0, 0))
      allow_signing_only = ctypes.c_ulong(VALUE_OF_THE_CNG_KEY_USAGE_FLAG_ALLOW_SIGNING)
      raise_unless_the_windows_status_code_says_success(
        "NCryptSetProperty(Key Usage)", library.NCryptSetProperty(key_handle.value, NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_WHAT_A_KEY_MAY_BE_USED_FOR, ctypes.byref(allow_signing_only), 4, 0))
      no_export = ctypes.c_ulong(VALUE_OF_THE_CNG_EXPORT_POLICY_THAT_ALLOWS_NO_EXPORT)
      raise_unless_the_windows_status_code_says_success(
        "NCryptSetProperty(Export Policy)", library.NCryptSetProperty(key_handle.value, NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_WHETHER_A_KEY_MAY_BE_EXPORTED, ctypes.byref(no_export), 4, 0))
      raise_unless_the_windows_status_code_says_success("NCryptFinalizeKey", library.NCryptFinalizeKey(key_handle.value, 0))
    except BaseException:
      if key_handle.value != 0:
        library.NCryptFreeObject(key_handle.value)
      library.NCryptFreeObject(provider_handle.value)
      raise
    return cls(windows_key_name=windows_key_name, library_with_typed_functions=library, storage_provider_handle=provider_handle.value, key_handle=key_handle.value)

  @classmethod
  def open_an_existing_key_of_the_tpm_by_its_name(cls, windows_key_name: str) -> "P256KeyInsideTheTpmOfThisWindowsMachine":
    import ctypes
    library = load_the_windows_ncrypt_library_with_the_types_of_the_functions_that_this_module_calls_or_refuse()
    provider_handle = ctypes.c_size_t(0)
    raise_unless_the_windows_status_code_says_success(
      "NCryptOpenStorageProvider", library.NCryptOpenStorageProvider(ctypes.byref(provider_handle), NAME_OF_THE_WINDOWS_STORAGE_PROVIDER_THAT_KEEPS_KEYS_INSIDE_THE_TPM, 0))
    key_handle = ctypes.c_size_t(0)
    status_code = library.NCryptOpenKey(provider_handle.value, ctypes.byref(key_handle), windows_key_name, 0, 0)
    if status_code != 0:
      library.NCryptFreeObject(provider_handle.value)
      raise_unless_the_windows_status_code_says_success("NCryptOpenKey", status_code)
    return cls(windows_key_name=windows_key_name, library_with_typed_functions=library, storage_provider_handle=provider_handle.value, key_handle=key_handle.value)

  def __enter__(self) -> "P256KeyInsideTheTpmOfThisWindowsMachine":
    return self

  def __exit__(self, exception_type: Any, exception_value: Any, traceback: Any) -> None:
    self.free_the_handles_and_keep_the_key_in_the_tpm()

  def free_the_handles_and_keep_the_key_in_the_tpm(self) -> None:
    if self._the_handles_have_been_freed_or_the_key_deleted:
      return
    self._the_handles_have_been_freed_or_the_key_deleted = True
    self._library_with_typed_functions.NCryptFreeObject(self._key_handle)
    self._library_with_typed_functions.NCryptFreeObject(self._storage_provider_handle)

  def delete_this_key_from_the_tpm_and_free_its_handles(self) -> None:
    if self._the_handles_have_been_freed_or_the_key_deleted:
      raise TpmKeyOperationFailed("the key was already deleted or its handles were already freed")
    self._the_handles_have_been_freed_or_the_key_deleted = True
    status_code_of_the_deletion = self._library_with_typed_functions.NCryptDeleteKey(self._key_handle, 0)  # on success this also frees the key handle
    self._library_with_typed_functions.NCryptFreeObject(self._storage_provider_handle)
    raise_unless_the_windows_status_code_says_success("NCryptDeleteKey", status_code_of_the_deletion)

  def read_the_public_key_coordinates_x_and_y_as_integers(self) -> Tuple[int, int]:
    import ctypes
    number_of_octets_needed = ctypes.c_ulong(0)
    library = self._library_with_typed_functions
    raise_unless_the_windows_status_code_says_success(
      "NCryptExportKey(size)", library.NCryptExportKey(self._key_handle, 0, NAME_OF_THE_CNG_BLOB_TYPE_OF_AN_ECC_PUBLIC_KEY, None, None, 0, ctypes.byref(number_of_octets_needed), 0))
    output_buffer = ctypes.create_string_buffer(number_of_octets_needed.value)
    number_of_octets_written = ctypes.c_ulong(0)
    raise_unless_the_windows_status_code_says_success(
      "NCryptExportKey", library.NCryptExportKey(self._key_handle, 0, NAME_OF_THE_CNG_BLOB_TYPE_OF_AN_ECC_PUBLIC_KEY, None, output_buffer, number_of_octets_needed.value, ctypes.byref(number_of_octets_written), 0))
    blob = output_buffer.raw[:number_of_octets_written.value]
    magic_number = int.from_bytes(blob[0:4], "little")
    number_of_octets_per_coordinate = int.from_bytes(blob[4:8], "little")
    if magic_number != MAGIC_NUMBER_OF_A_CNG_ECDSA_P256_PUBLIC_KEY_BLOB_ECS1 or number_of_octets_per_coordinate != NUMBER_OF_OCTETS_OF_ONE_P256_COORDINATE or len(blob) != 8 + 2 * NUMBER_OF_OCTETS_OF_ONE_P256_COORDINATE:
      raise TpmKeyOperationFailed("the public key blob of the TPM key is not that of an ECDSA P-256 key (magic number, coordinate size or length differs)")
    return int.from_bytes(blob[8:40], "big"), int.from_bytes(blob[40:72], "big")

  def read_the_public_key_as_a_json_web_key(self) -> Dict[str, str]:
    x_coordinate, y_coordinate = self.read_the_public_key_coordinates_x_and_y_as_integers()
    return {"kty": "EC", "crv": "P-256", "x": encode_octets_as_base64_url_text_without_padding(x_coordinate.to_bytes(32, "big")), "y": encode_octets_as_base64_url_text_without_padding(y_coordinate.to_bytes(32, "big"))}

  def sign_a_32_octet_digest_and_return_the_64_octet_signature_r_then_s(self, digest_octets: bytes) -> bytes:
    import ctypes
    if type(digest_octets) is not bytes or len(digest_octets) != NUMBER_OF_OCTETS_OF_THE_DIGEST_THAT_IS_SIGNED:
      raise ValueError("the digest that is signed must be exactly 32 octets")
    library = self._library_with_typed_functions
    signature_buffer = ctypes.create_string_buffer(NUMBER_OF_OCTETS_OF_A_P256_SIGNATURE_IN_THE_FORM_R_THEN_S)
    number_of_octets_written = ctypes.c_ulong(0)
    raise_unless_the_windows_status_code_says_success(
      "NCryptSignHash", library.NCryptSignHash(self._key_handle, None, digest_octets, len(digest_octets), signature_buffer, len(signature_buffer), ctypes.byref(number_of_octets_written), 0))
    if number_of_octets_written.value != NUMBER_OF_OCTETS_OF_A_P256_SIGNATURE_IN_THE_FORM_R_THEN_S:
      raise TpmKeyOperationFailed("the TPM gave a signature that is not 64 octets long")
    return signature_buffer.raw[:number_of_octets_written.value]

  def make_the_level_b_hardware_signer_function_of_this_key(self) -> Callable[[bytes], bytes]:
    """The function that the Level B prover takes as its `hardware_signer`: digest in, signature out."""
    return self.sign_a_32_octet_digest_and_return_the_64_octet_signature_r_then_s

  def read_the_properties_that_windows_reports_about_where_this_key_lives(self) -> Dict[str, Any]:
    """PUBLIC facts that CNG itself reports about this key and its provider (nothing secret): the implementation type flags of the key (bit 0x1 = hardware, 0x2 = software), the export policy (0 = the
    private key can never leave), the algorithm, the length and the name of the provider. This is what the operating system says; it is not a TPM attestation (a quote that a remote party could verify),
    so a record that holds it must say so. A property that cannot be read gives the text of the failure instead of a value (it is never guessed)."""
    import ctypes
    library = self._library_with_typed_functions

    def read_one_property_of_a_handle_as_octets(handle: int, name_of_the_property: str) -> bytes:
      number_of_octets_needed = ctypes.c_ulong(0)
      raise_unless_the_windows_status_code_says_success(
        f"NCryptGetProperty({name_of_the_property}, size)", library.NCryptGetProperty(handle, name_of_the_property, None, 0, ctypes.byref(number_of_octets_needed), 0))
      output_buffer = ctypes.create_string_buffer(number_of_octets_needed.value)
      number_of_octets_written = ctypes.c_ulong(0)
      raise_unless_the_windows_status_code_says_success(
        f"NCryptGetProperty({name_of_the_property})",
        library.NCryptGetProperty(handle, name_of_the_property, output_buffer, number_of_octets_needed.value, ctypes.byref(number_of_octets_written), 0))
      return output_buffer.raw[:number_of_octets_written.value]

    def read_one_property_as_a_number_or_the_text_of_the_failure(handle: int, name_of_the_property: str) -> Any:
      try:
        return int.from_bytes(read_one_property_of_a_handle_as_octets(handle, name_of_the_property), "little")
      except TpmKeyOperationFailed as problem:
        return f"unreadable: {problem}"

    def read_one_property_as_text_or_the_text_of_the_failure(handle: int, name_of_the_property: str) -> Any:
      try:
        return read_one_property_of_a_handle_as_octets(handle, name_of_the_property).decode("utf-16-le").rstrip("\x00")
      except TpmKeyOperationFailed as problem:
        return f"unreadable: {problem}"
    # (measured on the Windows 10 laptop `rog`, 2026-12-16: the key handle of the Platform Crypto Provider does NOT support "Impl Type" (status 0x80090029, not supported); the provider handle is asked too)
    implementation_type_flags_of_the_key = read_one_property_as_a_number_or_the_text_of_the_failure(self._key_handle, NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_HOW_A_KEY_IS_IMPLEMENTED)
    implementation_type_flags_of_the_provider = read_one_property_as_a_number_or_the_text_of_the_failure(self._storage_provider_handle, NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_HOW_A_KEY_IS_IMPLEMENTED)
    return {
      "provider_name": read_one_property_as_text_or_the_text_of_the_failure(self._storage_provider_handle, NAME_OF_THE_CNG_PROPERTY_OF_THE_NAME_OF_AN_OBJECT),
      "algorithm_name": read_one_property_as_text_or_the_text_of_the_failure(self._key_handle, NAME_OF_THE_CNG_PROPERTY_OF_THE_ALGORITHM_NAME_OF_A_KEY),
      "key_length_in_bits": read_one_property_as_a_number_or_the_text_of_the_failure(self._key_handle, NAME_OF_THE_CNG_PROPERTY_OF_THE_LENGTH_OF_A_KEY_IN_BITS),
      "export_policy_flags": read_one_property_as_a_number_or_the_text_of_the_failure(self._key_handle, NAME_OF_THE_CNG_PROPERTY_THAT_SAYS_WHETHER_A_KEY_MAY_BE_EXPORTED),
      "implementation_type_flags_of_the_key": implementation_type_flags_of_the_key,
      "implementation_type_flags_of_the_provider": implementation_type_flags_of_the_provider,
      "implementation_type_flags_of_the_key_or_of_its_provider_include_hardware": any(
        isinstance(flags, int) and bool(flags & VALUE_OF_THE_CNG_IMPLEMENTATION_TYPE_FLAG_HARDWARE) for flags in (implementation_type_flags_of_the_key, implementation_type_flags_of_the_provider)),
      "implementation_type_flags_of_the_key_or_of_its_provider_include_software": any(
        isinstance(flags, int) and bool(flags & VALUE_OF_THE_CNG_IMPLEMENTATION_TYPE_FLAG_SOFTWARE) for flags in (implementation_type_flags_of_the_key, implementation_type_flags_of_the_provider))}
