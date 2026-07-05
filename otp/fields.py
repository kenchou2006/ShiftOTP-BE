"""Field-level encryption for data that must never sit in the database as
plaintext (TOTP secrets: whoever reads the DB can otherwise generate valid
codes for every account forever).

Deliberately not django-cryptography: its last release (1.1, Apr 2022)
declares support only up to Django 4.0, while this project runs Django 6.
A small Fernet-based field keeps the dependency surface to `cryptography`
itself (already installed transitively via `webauthn`), which is
maintained and has no Django-version coupling to break.
"""

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.db import models


def _multi_fernet():
    keys = getattr(settings, 'FIELD_ENCRYPTION_KEYS', [])
    if not keys:
        return None
    return MultiFernet([Fernet(k) for k in keys])


class EncryptedTextField(models.TextField):
    """Transparently encrypts on write, decrypts on read.

    Uses the first key in FIELD_ENCRYPTION_KEYS to encrypt; all configured
    keys are tried in order to decrypt, so rotation is just: prepend the new
    key, redeploy, then re-save existing rows to migrate them onto it
    (old key can stay listed, for decrypting anything not yet re-saved).

    Values that fail to decrypt as a Fernet token are returned as-is rather
    than raising. This is what makes `0007_encrypt_otp_secrets` a plain
    "read every row, save it back" migration: rows written before this field
    existed are legacy plaintext, decrypt as a no-op, and get encrypted the
    moment they're saved again.
    """

    description = "Fernet-encrypted text"

    def from_db_value(self, value, expression, connection):
        if value is None or value == "":
            return value
        fernet = _multi_fernet()
        if not fernet:
            return value
        try:
            return fernet.decrypt(value.encode()).decode()
        except (InvalidToken, ValueError):
            # If the value looks like a Fernet token (starts with gAAAAA), it means
            # we are missing the correct decryption key. We shouldn't return the
            # ciphertext as-is, because the application will crash mysteriously later.
            if value.startswith("gAAAAA"):
                raise ValueError(
                    "Failed to decrypt database field. You may have changed "
                    "FIELD_ENCRYPTION_KEYS without keeping the old key in the list."
                )
            
            # Otherwise, assume it's legacy plaintext from before encryption
            # was added, or a manually-restored row. Surface it unchanged.
            return value

    def to_python(self, value):
        # Called on assignment/deserialization; already-decrypted Python
        # strings (or None) pass straight through.
        return value

    def get_prep_value(self, value):
        if value is None or value == "":
            return value
        value = str(value)
        fernet = _multi_fernet()
        if not fernet:
            return value
        return fernet.encrypt(value.encode()).decode()
