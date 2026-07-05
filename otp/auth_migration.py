"""Encodes OtpEntry rows into a Google-Authenticator-compatible
`otpauth-migration://offline?data=...` URI — the same format GA's own
"Export accounts" / "Transfer accounts" flow produces, so a real Google
Authenticator app can scan the resulting QR code to import them.

Mirrors the frontend decoder (src/app/core/google-auth-migration.ts) byte
for byte; see that file's docstring for the message schema. Deliberately
hand-rolled rather than pulling in a protobuf runtime for one fixed,
all-scalar message shape.
"""

import base64
from urllib.parse import quote

_ALGORITHM_CODE = {"SHA1": 1, "SHA256": 2, "SHA512": 3}
_DIGITS_CODE = {6: 1, 8: 2}


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    return _varint((field_number << 3) | wire_type)


def _len_delim(field_number: int, data: bytes) -> bytes:
    return _tag(field_number, 2) + _varint(len(data)) + data


def _varint_field(field_number: int, value: int) -> bytes:
    return _tag(field_number, 0) + _varint(value)


def build_migration_export(entries):
    """Returns (otpauth_migration_uri, exported_count, skipped_names).

    Entries with a digit count Google Authenticator's format has no slot
    for (only 6 or 8 are representable) are skipped rather than silently
    exported with the wrong digit count.
    """
    payload = bytearray()
    exported = 0
    skipped_names = []

    for entry in entries:
        digits_code = _DIGITS_CODE.get(entry.digits)
        if digits_code is None:
            skipped_names.append(entry.name)
            continue

        secret = entry.secret.strip().upper()
        secret_bytes = base64.b32decode(secret + "=" * (-len(secret) % 8))

        params = bytearray()
        params += _len_delim(1, secret_bytes)
        params += _len_delim(2, (entry.account or entry.name).encode())
        params += _len_delim(3, entry.issuer.encode())
        params += _varint_field(4, _ALGORITHM_CODE.get(entry.algorithm, 1))
        params += _varint_field(5, digits_code)
        params += _varint_field(6, 2)  # OTP_TYPE_TOTP
        payload += _len_delim(1, bytes(params))
        exported += 1

    payload += _varint_field(2, 1)  # version
    payload += _varint_field(3, 1)  # batch_size — no multi-QR splitting
    payload += _varint_field(4, 0)  # batch_index
    payload += _varint_field(5, 0)  # batch_id

    data_b64 = base64.b64encode(bytes(payload)).decode()
    uri = f"otpauth-migration://offline?data={quote(data_b64)}"
    return uri, exported, skipped_names
