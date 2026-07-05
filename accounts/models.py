from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """ShiftOTP user.

    Roles:
    - superuser: full control, the only role that can manage OTP entries/groups
    - staff (admin): can manage group memberships (grant view access)
    - regular user: can view OTP codes of groups they belong to
    """

    avatar_url = models.URLField(max_length=500, blank=True)

    # Per-user display order of OTP entries on the codes dashboard
    # (list of entry ids; entries not listed sort last in default order).
    code_order = models.JSONField(default=list, blank=True)


class WebAuthnCredential(models.Model):
    """A passkey (WebAuthn credential) registered by a user."""

    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="webauthn_credentials"
    )
    credential_id = models.TextField(unique=True)  # base64url
    public_key = models.TextField()  # base64url-encoded COSE public key
    sign_count = models.PositiveBigIntegerField(default=0)
    # AAGUID identifies the authenticator provider (e.g. Proton Pass,
    # iCloud Keychain) — the frontend maps it to a display name and icon.
    aaguid = models.CharField(max_length=36, blank=True)
    transports = models.JSONField(default=list, blank=True)
    name = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.user.username} · {self.name or self.credential_id[:12]}"


class SiteSettings(models.Model):
    allow_registration = models.BooleanField(default=False)

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @classmethod
    def get_solo(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj
