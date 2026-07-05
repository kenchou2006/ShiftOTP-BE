import json
import secrets

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import models
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .models import WebAuthnCredential, SiteSettings
from .serializers import (
    ProfileSerializer,
    TokenObtainPairWithUserSerializer,
    UserSerializer,
    WebAuthnCredentialSerializer,
    SiteSettingsSerializer,
    RegisterSerializer,
)

User = get_user_model()

CHALLENGE_TTL = 300  # seconds


class IsSuperUser(permissions.BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_superuser)


class IsAdminOrSuperUser(permissions.BasePermission):
    def has_permission(self, request, view):
        return bool(
            request.user and (request.user.is_staff or request.user.is_superuser)
        )


class CleanTokenObtainPairView(TokenObtainPairView):
    """Login. Expired-token cleanup is handled by the post_save signal on
    OutstandingToken (accounts/signals.py), debounced to once per hour."""

    serializer_class = TokenObtainPairWithUserSerializer

    def post(self, request, *args, **kwargs):
        username = request.data.get("username")
        if username:
            try:
                user = User.objects.get(models.Q(username__iexact=username) | models.Q(email__iexact=username))
                if not user.has_usable_password():
                    return Response(
                        {"detail": "ERRORS.PASSWORD_LOGIN_DISABLED"},
                        status=status.HTTP_401_UNAUTHORIZED,
                    )
            except (User.DoesNotExist, User.MultipleObjectsReturned):
                pass

        return super().post(request, *args, **kwargs)


class CleanTokenRefreshView(TokenRefreshView):
    """Refresh. Expired-token cleanup is handled by the post_save signal on
    OutstandingToken (accounts/signals.py)."""


class MeView(APIView):
    def get(self, request):
        return Response(UserSerializer(request.user).data)

    def patch(self, request):
        serializer = ProfileSerializer(
            request.user, data=request.data, partial=True
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(UserSerializer(request.user).data)


class PasswordChangeView(APIView):
    def post(self, request):
        current = request.data.get("current_password", "")
        new = request.data.get("new_password", "")
        if request.user.has_usable_password() and not request.user.check_password(current):
            return Response(
                {"detail": "Current password is incorrect."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            validate_password(new, request.user)
        except DjangoValidationError as exc:
            return Response(
                {"detail": " ".join(exc.messages)},
                status=status.HTTP_400_BAD_REQUEST,
            )
        request.user.set_password(new)
        request.user.save(update_fields=["password"])
        return Response(status=status.HTTP_204_NO_CONTENT)


class UserViewSet(viewsets.ModelViewSet):
    """User management. Admins can manage regular users;
    superusers can manage anyone."""

    queryset = User.objects.all().prefetch_related("webauthn_credentials").order_by("username")
    serializer_class = UserSerializer

    def get_permissions(self):
        return [IsAdminOrSuperUser()]

    def create(self, request, *args, **kwargs):
        if not request.user.is_superuser:
            if self._as_bool(request.data.get("is_superuser")) or self._as_bool(
                request.data.get("is_staff")
            ):
                return Response(
                    {"detail": "ERRORS.ADMIN_CANNOT_CREATE_ADMIN"},
                    status=status.HTTP_403_FORBIDDEN,
                )
        return super().create(request, *args, **kwargs)

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        # Superusers can delete anyone (other superusers included) —
        # except their own account, to avoid orphaning the session.
        if instance == request.user:
            return Response(
                {"detail": "ERRORS.CANNOT_DELETE_SELF"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not request.user.is_superuser:
            if instance.is_superuser or instance.is_staff:
                return Response(
                    {"detail": "ERRORS.ADMIN_CANNOT_DELETE_ADMIN"},
                    status=status.HTTP_403_FORBIDDEN,
                )
        return super().destroy(request, *args, **kwargs)

    @staticmethod
    def _as_bool(value, default=False):
        """Normalize a request value (JSON bool, or "true"/1 from form data)."""
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "1", "yes", "on")

    def update(self, request, *args, **kwargs):
        instance = self.get_object()
        wants_staff = self._as_bool(request.data.get("is_staff"))
        wants_superuser = self._as_bool(request.data.get("is_superuser"))

        if not request.user.is_superuser:
            # Admins may not edit superusers, nor other admins (only themselves).
            if instance.is_superuser or (instance.is_staff and instance != request.user):
                return Response(
                    {"detail": "ERRORS.ADMIN_CANNOT_EDIT_ADMIN"},
                    status=status.HTTP_403_FORBIDDEN,
                )
            # …and may not promote anyone to admin/superuser.
            if wants_staff or wants_superuser:
                return Response(
                    {"detail": "ERRORS.ADMIN_CANNOT_PROMOTE_ADMIN"},
                    status=status.HTTP_403_FORBIDDEN,
                )

        # Prevent superusers from demoting themselves — that would lock out
        # the session immediately and could leave the system without any
        # superuser at all.
        if instance == request.user and "is_superuser" in request.data:
            if not wants_superuser:
                return Response(
                    {"detail": "ERRORS.CANNOT_REMOVE_OWN_SUPERUSER"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        return super().update(request, *args, **kwargs)


def _issue_token_pair(user):
    refresh = RefreshToken.for_user(user)
    refresh["username"] = user.username
    refresh["is_staff"] = user.is_staff
    refresh["is_superuser"] = user.is_superuser
    return {"refresh": str(refresh), "access": str(refresh.access_token)}


class PasskeyCredentialListView(APIView):
    """List / delete the current user's registered passkeys."""

    def get(self, request):
        creds = request.user.webauthn_credentials.all()
        return Response(WebAuthnCredentialSerializer(creds, many=True).data)

    def delete(self, request, pk=None):
        cred = request.user.webauthn_credentials.filter(pk=pk).first()
        if cred is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        # Guard against lockout: a passkey-only account (password login
        # disabled) must keep at least one passkey. To remove the last one,
        # re-enable password login first.
        is_last = request.user.webauthn_credentials.count() == 1
        if is_last and not request.user.has_usable_password():
            return Response(
                {"detail": "ERRORS.CANNOT_DELETE_LAST_PASSKEY"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        cred.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class PasskeyRegisterOptionsView(APIView):
    def post(self, request):
        user = request.user
        exclude = [
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
            for c in user.webauthn_credentials.all()
        ]
        options = generate_registration_options(
            rp_id=settings.WEBAUTHN_RP_ID,
            rp_name=settings.WEBAUTHN_RP_NAME,
            user_id=str(user.pk).encode(),
            user_name=user.username,
            user_display_name=user.get_full_name() or user.username,
            exclude_credentials=exclude,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.PREFERRED,
            ),
        )
        cache.set(
            f"webauthn:reg:{user.pk}",
            bytes_to_base64url(options.challenge),
            CHALLENGE_TTL,
        )
        return Response(json.loads(options_to_json(options)))


class PasskeyRegisterVerifyView(APIView):
    def post(self, request):
        user = request.user
        challenge = cache.get(f"webauthn:reg:{user.pk}")
        if not challenge:
            return Response(
                {"detail": "Registration challenge expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        credential = request.data.get("credential")
        if not credential:
            return Response(
                {"detail": "Missing credential."}, status=status.HTTP_400_BAD_REQUEST
            )
        try:
            verification = verify_registration_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=settings.WEBAUTHN_RP_ID,
                expected_origin=settings.WEBAUTHN_ORIGINS,
            )
        except InvalidRegistrationResponse as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        cache.delete(f"webauthn:reg:{user.pk}")
        cred = WebAuthnCredential.objects.create(
            user=user,
            credential_id=bytes_to_base64url(verification.credential_id),
            public_key=bytes_to_base64url(verification.credential_public_key),
            sign_count=verification.sign_count,
            aaguid=verification.aaguid or "",
            transports=credential.get("response", {}).get("transports", [])
            if isinstance(credential, dict)
            else [],
            name=request.data.get("name", ""),
        )
        return Response(
            WebAuthnCredentialSerializer(cred).data, status=status.HTTP_201_CREATED
        )


class PasskeyLoginOptionsView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        username = request.data.get("username", "")
        allow_credentials = []
        if username:
            allow_credentials = [
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id))
                for c in WebAuthnCredential.objects.filter(models.Q(user__username__iexact=username) | models.Q(user__email__iexact=username))
            ]
        options = generate_authentication_options(
            rp_id=settings.WEBAUTHN_RP_ID,
            allow_credentials=allow_credentials,
            user_verification=UserVerificationRequirement.PREFERRED,
        )
        state = secrets.token_urlsafe(24)
        cache.set(
            f"webauthn:auth:{state}",
            bytes_to_base64url(options.challenge),
            CHALLENGE_TTL,
        )
        return Response(
            {"state": state, "options": json.loads(options_to_json(options))}
        )


class PasskeyLoginVerifyView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        state = request.data.get("state", "")
        credential = request.data.get("credential")
        challenge = cache.get(f"webauthn:auth:{state}") if state else None
        if not challenge or not credential:
            return Response(
                {"detail": "Authentication challenge expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        raw_id = credential.get("rawId") if isinstance(credential, dict) else None
        if not raw_id:
            return Response(
                {"detail": "Missing credential rawId."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            cred = WebAuthnCredential.objects.select_related("user").get(
                credential_id=raw_id
            )
        except WebAuthnCredential.DoesNotExist:
            return Response(
                {"detail": "Unknown credential."}, status=status.HTTP_400_BAD_REQUEST
            )
        try:
            verification = verify_authentication_response(
                credential=credential,
                expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=settings.WEBAUTHN_RP_ID,
                expected_origin=settings.WEBAUTHN_ORIGINS,
                credential_public_key=base64url_to_bytes(cred.public_key),
                credential_current_sign_count=cred.sign_count,
                require_user_verification=False,
            )
        except InvalidAuthenticationResponse as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        cache.delete(f"webauthn:auth:{state}")
        cred.sign_count = verification.new_sign_count
        cred.last_used_at = timezone.now()
        cred.save(update_fields=["sign_count", "last_used_at"])
        # Token cleanup runs via the OutstandingToken post_save signal.
        return Response(_issue_token_pair(cred.user))


class SiteSettingsView(APIView):
    def get_permissions(self):
        if self.request.method == "PATCH":
            return [IsSuperUser()]
        return [permissions.AllowAny()]

    def get(self, request):
        settings = SiteSettings.get_solo()
        return Response(SiteSettingsSerializer(settings).data)

    def patch(self, request):
        settings = SiteSettings.get_solo()
        serializer = SiteSettingsSerializer(settings, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data)


class RegisterView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        settings = SiteSettings.get_solo()
        if not settings.allow_registration:
            return Response(
                {"detail": "Registration is not allowed."},
                status=status.HTTP_403_FORBIDDEN,
            )
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response(_issue_token_pair(user), status=status.HTTP_201_CREATED)
