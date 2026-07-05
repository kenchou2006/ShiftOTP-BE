from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer

from .models import WebAuthnCredential, SiteSettings

User = get_user_model()


class SiteSettingsSerializer(serializers.ModelSerializer):
    class Meta:
        model = SiteSettings
        fields = ["allow_registration"]


class RegisterSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=True, min_length=8)
    email = serializers.EmailField(required=False, allow_blank=True)

    class Meta:
        model = User
        fields = ["username", "email", "password"]

    def validate_password(self, value):
        # Apply Django's configured password validators (common-password,
        # numeric-only, similarity, …) — same rules as PasswordChangeView.
        validate_password(value)
        return value

    def create(self, validated_data):
        user = User.objects.create_user(
            username=validated_data["username"],
            email=validated_data.get("email", ""),
            password=validated_data["password"],
        )
        return user


class UserSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=False, min_length=8)
    password_login_disabled = serializers.SerializerMethodField()
    has_passkey = serializers.SerializerMethodField()

    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "avatar_url",
            "is_staff",
            "is_superuser",
            "password",
            "password_login_disabled",
            "has_passkey",
        ]
        extra_kwargs = {"is_superuser": {"required": False}}

    def get_password_login_disabled(self, obj):
        return not obj.has_usable_password()

    def get_has_passkey(self, obj):
        return len(obj.webauthn_credentials.all()) > 0

    def create(self, validated_data):
        password = validated_data.pop("password", None)
        user = User(**validated_data)
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save()
        return user

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        user = super().update(instance, validated_data)
        if password:
            user.set_password(password)
            user.save(update_fields=["password"])
        return user


class ProfileSerializer(serializers.ModelSerializer):
    """Self-service profile fields — no role escalation possible here.
    Username changes go through the model's own validators/uniqueness."""
    password_login_disabled = serializers.BooleanField(required=False, write_only=True)

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "avatar_url", "password_login_disabled"]

    def update(self, instance, validated_data):
        disable_pw = validated_data.pop("password_login_disabled", None)

        # Re-enabling password login requires the user to first set a password
        # (via the password-change endpoint). Validate before mutating anything.
        if disable_pw is False and not instance.has_usable_password():
            raise serializers.ValidationError(
                {"password_login_disabled": ["ERRORS.MUST_SET_NEW_PASSWORD"]}
            )

        user = super().update(instance, validated_data)
        if disable_pw is True and user.has_usable_password():
            user.set_unusable_password()
            user.save(update_fields=["password"])
        return user


class TokenObtainPairWithUserSerializer(TokenObtainPairSerializer):
    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token["username"] = user.username
        token["is_staff"] = user.is_staff
        token["is_superuser"] = user.is_superuser
        return token


class WebAuthnCredentialSerializer(serializers.ModelSerializer):
    class Meta:
        model = WebAuthnCredential
        fields = ["id", "name", "aaguid", "transports", "created_at", "last_used_at"]
