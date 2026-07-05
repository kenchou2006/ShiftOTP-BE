from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

from accounts.signals import EXPIRED_TOKEN_CLEANUP_LOCK_KEY

User = get_user_model()


class TokenCleanupTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user("alice", password="x-Pass123")
        self.client = APIClient()

    def _arm_cleanup(self):
        """Clear the once-per-hour debounce lock so the next token issuance
        triggers the cleanup signal (accounts/signals.py)."""
        cache.delete(EXPIRED_TOKEN_CLEANUP_LOCK_KEY)

    def _login(self):
        res = self.client.post(
            "/api/auth/token/",
            {"username": "alice", "password": "x-Pass123"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        return res.json()

    def test_refresh_purges_expired_tokens(self):
        tokens = self._login()

        # simulate stale rows left over from old sessions
        stale = OutstandingToken.objects.create(
            user=self.user,
            jti="stale-jti",
            token="stale",
            created_at=timezone.now() - timedelta(days=30),
            expires_at=timezone.now() - timedelta(days=23),
        )

        self._arm_cleanup()
        res = self.client.post(
            "/api/auth/token/refresh/", {"refresh": tokens["refresh"]}, format="json"
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("access", res.json())
        self.assertFalse(OutstandingToken.objects.filter(pk=stale.pk).exists())
        # live tokens survive
        self.assertTrue(
            OutstandingToken.objects.filter(expires_at__gt=timezone.now()).exists()
        )

    def test_login_purges_expired_tokens(self):
        OutstandingToken.objects.create(
            user=self.user,
            jti="stale-jti-2",
            token="stale",
            created_at=timezone.now() - timedelta(days=30),
            expires_at=timezone.now() - timedelta(days=23),
        )
        self._arm_cleanup()
        self._login()
        self.assertFalse(OutstandingToken.objects.filter(jti="stale-jti-2").exists())

    def test_cleanup_debounced_within_interval(self):
        # second issuance inside the interval must NOT run cleanup again
        self._arm_cleanup()
        self._login()  # runs cleanup, takes the lock
        stale = OutstandingToken.objects.create(
            user=self.user,
            jti="stale-jti-3",
            token="stale",
            created_at=timezone.now() - timedelta(days=30),
            expires_at=timezone.now() - timedelta(days=23),
        )
        self._login()  # lock still held → stale survives
        self.assertTrue(OutstandingToken.objects.filter(pk=stale.pk).exists())

    def test_me_endpoint(self):
        tokens = self._login()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        res = self.client.get("/api/auth/me/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["username"], "alice")

    def test_profile_update(self):
        tokens = self._login()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        res = self.client.patch(
            "/api/auth/me/",
            {"first_name": "Alice", "email": "alice@example.com", "is_staff": True},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Alice")
        self.assertEqual(self.user.email, "alice@example.com")
        self.assertFalse(self.user.is_staff)  # no role escalation via profile

    def test_superuser_can_delete_other_superuser_but_not_self(self):
        boss = User.objects.create_superuser("boss", password="x-Pass123")
        other = User.objects.create_superuser("other", password="x-Pass123")
        self.client.force_authenticate(boss)

        res = self.client.delete(f"/api/auth/users/{other.pk}/")
        self.assertEqual(res.status_code, 204)
        self.assertFalse(User.objects.filter(pk=other.pk).exists())

        res = self.client.delete(f"/api/auth/users/{boss.pk}/")
        self.assertEqual(res.status_code, 400)
        self.assertTrue(User.objects.filter(pk=boss.pk).exists())

    def test_username_change(self):
        User.objects.create_user("taken", password="x-Pass123")
        tokens = self._login()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")

        res = self.client.patch(
            "/api/auth/me/", {"username": "taken"}, format="json"
        )
        self.assertEqual(res.status_code, 400)  # uniqueness enforced

        res = self.client.patch(
            "/api/auth/me/", {"username": "alice2"}, format="json"
        )
        self.assertEqual(res.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.username, "alice2")

    def test_password_change(self):
        tokens = self._login()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")

        res = self.client.post(
            "/api/auth/me/password/",
            {"current_password": "wrong", "new_password": "n3w-Pass456"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

        res = self.client.post(
            "/api/auth/me/password/",
            {"current_password": "x-Pass123", "new_password": "short"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

        res = self.client.post(
            "/api/auth/me/password/",
            {"current_password": "x-Pass123", "new_password": "n3w-Pass456"},
            format="json",
        )
        self.assertEqual(res.status_code, 204)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("n3w-Pass456"))


class AuthBackendTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            "carol", email="carol@example.com", password="x-Pass123"
        )

    def test_login_with_email(self):
        res = self.client.post(
            "/api/auth/token/",
            {"username": "carol@example.com", "password": "x-Pass123"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("access", res.json())

    def test_login_username_case_insensitive(self):
        res = self.client.post(
            "/api/auth/token/",
            {"username": "CAROL", "password": "x-Pass123"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)

    def test_ambiguous_email_resolves_to_exact_username(self):
        # a second user whose *username* equals the first user's email
        User.objects.create_user("carol@example.com", password="y-Pass123")
        # logging in with that string + the second user's password must match
        # the exact-username account, not the email-holder
        res = self.client.post(
            "/api/auth/token/",
            {"username": "carol@example.com", "password": "y-Pass123"},
            format="json",
        )
        self.assertEqual(res.status_code, 200)


class RegistrationTests(TestCase):
    def setUp(self):
        from accounts.models import SiteSettings

        self.client = APIClient()
        self.settings = SiteSettings.get_solo()

    def test_registration_disabled_by_default(self):
        res = self.client.post(
            "/api/auth/register/",
            {"username": "newbie", "password": "Str0ng-Pass1"},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_registration_enforces_password_validators(self):
        self.settings.allow_registration = True
        self.settings.save()
        # common/weak password rejected even though it is 8+ chars
        res = self.client.post(
            "/api/auth/register/",
            {"username": "newbie", "password": "password"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)

    def test_registration_success_when_enabled(self):
        self.settings.allow_registration = True
        self.settings.save()
        res = self.client.post(
            "/api/auth/register/",
            {"username": "newbie", "password": "Str0ng-Pass1"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        self.assertIn("access", res.json())
        self.assertTrue(User.objects.filter(username="newbie").exists())


class PasskeyDeletionLockoutTests(TestCase):
    def setUp(self):
        from accounts.models import WebAuthnCredential

        self.client = APIClient()
        self.user = User.objects.create_user("dave", password="x-Pass123")
        self.cred = WebAuthnCredential.objects.create(
            user=self.user, credential_id="c1", public_key="k1"
        )
        self.client.force_authenticate(self.user)

    def test_can_delete_last_passkey_when_password_login_enabled(self):
        res = self.client.delete(
            f"/api/auth/passkey/credentials/{self.cred.pk}/"
        )
        self.assertEqual(res.status_code, 204)

    def test_cannot_delete_last_passkey_when_password_login_disabled(self):
        self.user.set_unusable_password()
        self.user.save(update_fields=["password"])
        res = self.client.delete(
            f"/api/auth/passkey/credentials/{self.cred.pk}/"
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.json()["detail"], "ERRORS.CANNOT_DELETE_LAST_PASSKEY")
        self.assertTrue(
            self.user.webauthn_credentials.filter(pk=self.cred.pk).exists()
        )
