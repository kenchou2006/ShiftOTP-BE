import time

import pyotp
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from .models import GroupMembership, OtpEntry, OtpGroup
from .services import get_entry_code

User = get_user_model()

SECRET = pyotp.random_base32()


class OtpServiceTests(TestCase):
    def setUp(self):
        cache.clear()
        self.entry = OtpEntry.objects.create(name="Test", secret=SECRET)

    def test_code_matches_pyotp_and_is_cached(self):
        now = int(time.time())
        result = get_entry_code(self.entry, now=now)
        expected = pyotp.TOTP(SECRET).at(now)
        self.assertEqual(result["code"], expected)
        step = now // 30
        self.assertEqual(cache.get(f"otp:code:{self.entry.pk}:{step}"), expected)

    def test_ttl_aligned_to_clock_boundary(self):
        # 7 seconds into a window → expires at the :30 boundary, 23s left
        now = (int(time.time()) // 30) * 30 + 7
        result = get_entry_code(self.entry, now=now)
        self.assertEqual(result["remaining_seconds"], 23)
        self.assertEqual(result["expires_at"] % 30, 0)
        self.assertEqual(result["expires_at"] - result["valid_from"], 30)

    def test_same_window_hits_cache(self):
        window_start = (int(time.time()) // 30) * 30
        first = get_entry_code(self.entry, now=window_start + 2)
        self.entry.secret = pyotp.random_base32()  # would change the code…
        second = get_entry_code(self.entry, now=window_start + 20)
        self.assertEqual(first["code"], second["code"])  # …but cache wins


class PermissionTests(TestCase):
    def setUp(self):
        cache.clear()
        self.superuser = User.objects.create_superuser("root", password="x-Pass123")
        self.staff = User.objects.create_user("admin", password="x-Pass123", is_staff=True)
        self.member = User.objects.create_user("alice", password="x-Pass123")
        self.outsider = User.objects.create_user("bob", password="x-Pass123")

        self.group = OtpGroup.objects.create(name="DevOps")
        GroupMembership.objects.create(user=self.member, group=self.group)
        self.entry = OtpEntry.objects.create(name="Prod VPN", secret=SECRET)
        self.entry.groups.add(self.group)

        self.client = APIClient()

    def test_member_can_view_code(self):
        self.client.force_authenticate(self.member)
        res = self.client.get(f"/api/otp/entries/{self.entry.pk}/code/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("code", res.json())

    def test_outsider_cannot_view_code(self):
        self.client.force_authenticate(self.outsider)
        res = self.client.get(f"/api/otp/entries/{self.entry.pk}/code/")
        self.assertEqual(res.status_code, 404)

    def test_entry_create_allowed_for_staff_and_superuser(self):
        payload = {"name": "New", "secret": pyotp.random_base32()}
        for user, expected in [
            (self.member, 403),
            (self.staff, 201),
            (self.superuser, 201),
        ]:
            self.client.force_authenticate(user)
            res = self.client.post("/api/otp/entries/", payload, format="json")
            self.assertEqual(res.status_code, expected, user.username)

    def test_secret_never_exposed(self):
        self.client.force_authenticate(self.member)
        res = self.client.get("/api/otp/entries/")
        body = res.json()
        self.assertEqual(res.status_code, 200)
        self.assertNotIn("secret", body[0] if isinstance(body, list) else body["results"][0])

    def test_group_admin_can_add_member(self):
        # member management needs the group-admin role (staff alone doesn't).
        self.group.memberships.filter(user=self.member).update(role="admin")
        self.client.force_authenticate(self.member)
        res = self.client.post(
            f"/api/otp/groups/{self.group.pk}/members/",
            {"user_id": self.outsider.pk, "role": "member"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        # outsider can now see the code
        self.client.force_authenticate(self.outsider)
        res = self.client.get(f"/api/otp/entries/{self.entry.pk}/code/")
        self.assertEqual(res.status_code, 200)

    def test_plain_staff_cannot_add_member(self):
        # staff without a group-admin membership cannot manage members
        self.client.force_authenticate(self.staff)
        res = self.client.post(
            f"/api/otp/groups/{self.group.pk}/members/",
            {"user_id": self.outsider.pk, "role": "member"},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_add_member_by_username(self):
        self.group.memberships.filter(user=self.member).update(role="admin")
        self.client.force_authenticate(self.member)
        res = self.client.post(
            f"/api/otp/groups/{self.group.pk}/members/",
            {"username": self.outsider.username, "role": "member"},
            format="json",
        )
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json()["user_id"], self.outsider.pk)

        # unknown username → 400 with the i18n error key
        res = self.client.post(
            f"/api/otp/groups/{self.group.pk}/members/",
            {"username": "nobody", "role": "member"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.json()["detail"], "ERRORS.USER_NOT_FOUND")

    def test_group_creator_auto_admin_and_cannot_leave(self):
        # creating a group auto-joins the creator as group admin
        self.client.force_authenticate(self.superuser)
        res = self.client.post("/api/otp/groups/", {"name": "Creator"}, format="json")
        gid = res.json()["id"]
        self.assertEqual(res.json()["created_by"], self.superuser.pk)

        members = self.client.get(f"/api/otp/groups/{gid}/members/").json()
        self.assertEqual(len(members), 1)
        self.assertEqual(members[0]["user_id"], self.superuser.pk)
        self.assertEqual(members[0]["role"], "admin")
        creator_mid = members[0]["id"]

        # the creator cannot remove their own membership — must delete the group
        res = self.client.delete(f"/api/otp/groups/{gid}/members/{creator_mid}/")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.json()["detail"], "ERRORS.CREATOR_CANNOT_LEAVE")

    def test_member_can_leave_group(self):
        # any member may remove their own membership (self.group has no creator)
        mid = self.group.memberships.get(user=self.member).pk
        self.client.force_authenticate(self.member)
        res = self.client.delete(f"/api/otp/groups/{self.group.pk}/members/{mid}/")
        self.assertEqual(res.status_code, 204)

    def test_delete_group_deletes_exclusive_entries(self):
        other = OtpGroup.objects.create(name="Other")
        exclusive = OtpEntry.objects.create(name="OnlyHere", secret=SECRET)
        exclusive.groups.add(self.group)
        shared = OtpEntry.objects.create(name="Shared", secret=SECRET)
        shared.groups.add(self.group, other)

        self.client.force_authenticate(self.superuser)
        res = self.client.delete(f"/api/otp/groups/{self.group.pk}/")
        self.assertEqual(res.status_code, 204)

        # exclusive entry (and the setUp entry) died with the group
        self.assertFalse(OtpEntry.objects.filter(pk=exclusive.pk).exists())
        self.assertFalse(OtpEntry.objects.filter(pk=self.entry.pk).exists())
        # shared entry survives in the other group
        shared.refresh_from_db()
        self.assertEqual(list(shared.groups.all()), [other])

    def test_regular_member_cannot_add_member(self):
        self.client.force_authenticate(self.member)
        res = self.client.post(
            f"/api/otp/groups/{self.group.pk}/members/",
            {"user_id": self.outsider.pk, "role": "member"},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_custom_code_order(self):
        second = OtpEntry.objects.create(name="AWS", issuer="Amazon", secret=SECRET)
        second.groups.add(self.group)
        self.client.force_authenticate(self.member)

        # default order: issuer+name ("" sorts before "Amazon")
        res = self.client.get("/api/otp/codes/")
        ids = [c["entry_id"] for c in res.json()["codes"]]
        self.assertEqual(ids, [self.entry.pk, second.pk])

        # custom order flips it
        res = self.client.put(
            "/api/otp/codes/order/",
            {"order": [second.pk, self.entry.pk]},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        res = self.client.get("/api/otp/codes/")
        ids = [c["entry_id"] for c in res.json()["codes"]]
        self.assertEqual(ids, [second.pk, self.entry.pk])

        # order is per-user: another member still sees the default
        GroupMembership.objects.create(user=self.outsider, group=self.group)
        self.client.force_authenticate(self.outsider)
        res = self.client.get("/api/otp/codes/")
        ids = [c["entry_id"] for c in res.json()["codes"]]
        self.assertEqual(ids, [self.entry.pk, second.pk])

    def test_code_order_validation(self):
        self.client.force_authenticate(self.member)
        res = self.client.put(
            "/api/otp/codes/order/", {"order": ["x", 1]}, format="json"
        )
        self.assertEqual(res.status_code, 400)

    def test_bulk_codes_scoped_to_membership(self):
        self.client.force_authenticate(self.member)
        res = self.client.get("/api/otp/codes/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(res.json()["codes"]), 1)

        self.client.force_authenticate(self.outsider)
        res = self.client.get("/api/otp/codes/")
        self.assertEqual(len(res.json()["codes"]), 0)


class SecretEncryptionTests(TestCase):
    """otp/fields.py: OtpEntry.secret must never sit in the DB as plaintext."""

    def setUp(self):
        cache.clear()

    def test_secret_stored_encrypted_but_reads_back_decrypted(self):
        from django.db import connection

        entry = OtpEntry.objects.create(name="Encrypted", secret=SECRET)

        with connection.cursor() as cur:
            cur.execute(
                "SELECT secret FROM otp_otpentry WHERE id = %s", [entry.pk]
            )
            raw_db_value = cur.fetchone()[0]

        self.assertNotEqual(raw_db_value, SECRET)
        self.assertNotIn(SECRET, raw_db_value)

        entry.refresh_from_db()
        self.assertEqual(entry.secret, SECRET)

    def test_totp_codes_unaffected_by_encryption(self):
        entry = OtpEntry.objects.create(name="StillWorks", secret=SECRET)
        entry.refresh_from_db()
        result = get_entry_code(entry)
        expected = pyotp.TOTP(SECRET).at(result["server_time"])
        self.assertEqual(result["code"], expected)

    def test_decrypts_with_any_configured_key_then_reencrypts_with_first(self):
        from django.test import override_settings

        from .fields import _multi_fernet
        from cryptography.fernet import Fernet

        old_key = Fernet.generate_key().decode()
        new_key = Fernet.generate_key().decode()

        with override_settings(FIELD_ENCRYPTION_KEYS=[old_key]):
            entry = OtpEntry.objects.create(name="Rotated", secret=SECRET)
            entry_id = entry.pk

        # Simulate key rotation: new key first (used for future encryption),
        # old key still listed (so existing rows keep decrypting).
        with override_settings(FIELD_ENCRYPTION_KEYS=[new_key, old_key]):
            entry = OtpEntry.objects.get(pk=entry_id)
            self.assertEqual(entry.secret, SECRET)  # decrypted via old_key

            entry.save(update_fields=["secret"])  # re-encrypts with new_key

        # Drop the old key entirely — only still readable if it was
        # actually re-encrypted with new_key above.
        with override_settings(FIELD_ENCRYPTION_KEYS=[new_key]):
            entry = OtpEntry.objects.get(pk=entry_id)
            self.assertEqual(entry.secret, SECRET)

    def test_legacy_plaintext_value_is_returned_as_is_not_crashed_on(self):
        # Simulates a row written before this field existed (0005 migration
        # scenario): raw DB bytes are plaintext, not a Fernet token.
        entry = OtpEntry.objects.create(name="Legacy", secret=SECRET)
        from django.db import connection

        with connection.cursor() as cur:
            cur.execute(
                "UPDATE otp_otpentry SET secret = %s WHERE id = %s",
                [SECRET, entry.pk],
            )

        entry.refresh_from_db()
        self.assertEqual(entry.secret, SECRET)  # no crash, passthrough


class ExportEntriesTests(TestCase):
    """otp/auth_migration.py + ExportEntriesView."""

    def setUp(self):
        cache.clear()
        self.superuser = User.objects.create_superuser("root2", password="x-Pass123")
        self.staff = User.objects.create_user(
            "staff2", password="x-Pass123", is_staff=True
        )
        self.member = User.objects.create_user("dave2", password="x-Pass123")
        self.client = APIClient()

        self.group = OtpGroup.objects.create(name="ExportGroup")
        GroupMembership.objects.create(user=self.superuser, group=self.group)
        self.entry = OtpEntry.objects.create(
            name="Exportable", issuer="ExportCo", account="me@example.com",
            secret=SECRET, digits=6,
        )
        self.entry.groups.add(self.group)

    def test_only_superuser_can_export(self):
        for user, expected in [
            (self.member, 403),
            (self.staff, 403),
            (self.superuser, 200),
        ]:
            self.client.force_authenticate(user)
            res = self.client.post(
                "/api/otp/entries/export/",
                {"entry_ids": [self.entry.pk]},
                format="json",
            )
            self.assertEqual(res.status_code, expected, user.username)

    def test_export_roundtrips_secret_via_migration_uri(self):
        import base64
        from urllib.parse import urlparse, parse_qs

        self.client.force_authenticate(self.superuser)
        res = self.client.post(
            "/api/otp/entries/export/",
            {"entry_ids": [self.entry.pk]},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["exported_count"], 1)
        self.assertEqual(body["skipped_names"], [])

        uri = body["otpauth_migration_uri"]
        self.assertTrue(uri.startswith("otpauth-migration://offline?data="))
        parsed = urlparse(uri)
        data_b64 = parse_qs(parsed.query)["data"][0]
        raw = base64.b64decode(data_b64 + "=" * (-len(data_b64) % 4))
        # The base32 secret bytes must appear in the decoded protobuf blob
        # (a full protobuf parse is exercised on the frontend; this just
        # confirms the payload actually carries the right secret bytes).
        secret_bytes = base64.b32decode(SECRET + "=" * (-len(SECRET) % 8))
        self.assertIn(secret_bytes, raw)
        self.assertIn(b"ExportCo", raw)
        self.assertIn(b"me@example.com", raw)

    def test_export_scoped_to_visible_entries_even_for_superuser(self):
        other_superuser = User.objects.create_superuser(
            "root3", password="x-Pass123"
        )
        private_entry = OtpEntry.objects.create(name="NotYours", secret=SECRET)
        # private_entry has no group and a different creator — invisible to
        # self.superuser even though they're also a superuser.
        private_entry.created_by = other_superuser
        private_entry.save(update_fields=["created_by"])

        self.client.force_authenticate(self.superuser)
        res = self.client.post(
            "/api/otp/entries/export/",
            {"entry_ids": [self.entry.pk, private_entry.pk]},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        # only the visible one was exported, not silently rejected/erroring
        self.assertEqual(res.json()["exported_count"], 1)

    def test_export_skips_unrepresentable_digit_count(self):
        odd_entry = OtpEntry.objects.create(
            name="SevenDigits", secret=SECRET, digits=7
        )
        odd_entry.groups.add(self.group)

        self.client.force_authenticate(self.superuser)
        res = self.client.post(
            "/api/otp/entries/export/",
            {"entry_ids": [self.entry.pk, odd_entry.pk]},
            format="json",
        )
        body = res.json()
        self.assertEqual(body["exported_count"], 1)
        self.assertEqual(body["skipped_names"], ["SevenDigits"])

    def test_export_requires_entry_ids(self):
        self.client.force_authenticate(self.superuser)
        res = self.client.post("/api/otp/entries/export/", {}, format="json")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.json()["detail"], "ERRORS.EXPORT_NO_ENTRIES")
