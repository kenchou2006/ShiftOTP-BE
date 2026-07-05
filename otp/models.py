from django.conf import settings
from django.db import models

from .fields import EncryptedTextField


class OtpGroup(models.Model):
    """A sharing group. Members can view the codes of every entry shared
    to the group; group admins can also manage the member list."""

    name = models.CharField(max_length=150, unique=True)
    description = models.TextField(blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_otp_groups",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class GroupMembership(models.Model):
    ROLE_MEMBER = "member"
    ROLE_ADMIN = "admin"
    ROLE_CHOICES = [
        (ROLE_MEMBER, "Member"),
        (ROLE_ADMIN, "Admin"),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="group_memberships",
    )
    group = models.ForeignKey(
        OtpGroup, on_delete=models.CASCADE, related_name="memberships"
    )
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default=ROLE_MEMBER)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "group"], name="unique_user_group_membership"
            )
        ]

    def __str__(self):
        return f"{self.user} ∈ {self.group} ({self.role})"


class OtpEntry(models.Model):
    """A TOTP secret. Only superusers can create/update/delete entries;
    the raw secret is never exposed through the API."""

    ALGO_SHA1 = "SHA1"
    ALGO_SHA256 = "SHA256"
    ALGO_SHA512 = "SHA512"
    ALGO_CHOICES = [
        (ALGO_SHA1, "SHA1"),
        (ALGO_SHA256, "SHA256"),
        (ALGO_SHA512, "SHA512"),
    ]

    name = models.CharField(max_length=200)
    issuer = models.CharField(max_length=200, blank=True)
    account = models.CharField(max_length=200, blank=True)
    icon_url = models.URLField(max_length=500, blank=True)
    # Encrypted at rest (otp.fields.EncryptedTextField) — base32 TOTP seed.
    secret = EncryptedTextField()
    algorithm = models.CharField(max_length=10, choices=ALGO_CHOICES, default=ALGO_SHA1)
    digits = models.PositiveSmallIntegerField(default=6)
    period = models.PositiveSmallIntegerField(default=30)
    groups = models.ManyToManyField(OtpGroup, related_name="entries", blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_otp_entries",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["issuer", "name"]
        verbose_name_plural = "OTP entries"

    def __str__(self):
        return f"{self.issuer + ': ' if self.issuer else ''}{self.name}"
