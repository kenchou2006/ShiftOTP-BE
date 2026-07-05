"""Re-save every OtpEntry to force its `secret` through the new
EncryptedTextField's encryption on write.

Safe to run more than once: EncryptedTextField.from_db_value() returns
already-encrypted values unchanged (they decrypt to themselves before
get_prep_value() re-encrypts them — actually decrypts to plaintext, then
re-encrypts; a fresh Fernet token each time, which is expected and fine).
Rows that are already encrypted just get re-encrypted with the current
first key; legacy plaintext rows (from before 0004) get encrypted for the
first time.
"""

from django.db import migrations


def encrypt_existing_secrets(apps, schema_editor):
    OtpEntry = apps.get_model("otp", "OtpEntry")
    for entry in OtpEntry.objects.all():
        # Reading `entry.secret` already ran it through the field's
        # from_db_value (decrypt-or-passthrough); saving runs it through
        # get_prep_value (always encrypts).
        entry.save(update_fields=["secret"])


def noop_reverse(apps, schema_editor):
    # Intentionally irreversible: we don't want a `migrate otp 0004` to
    # silently decrypt secrets back to plaintext in the database.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ("otp", "0004_alter_otpentry_secret"),
    ]

    operations = [
        migrations.RunPython(encrypt_existing_secrets, noop_reverse),
    ]
