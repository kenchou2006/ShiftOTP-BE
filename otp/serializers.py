import base64
import binascii

from django.contrib.auth import get_user_model
from rest_framework import serializers

from .models import GroupMembership, OtpEntry, OtpGroup

User = get_user_model()


class MembershipSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    # Either user_id (numeric) or username (via the view) identifies the member.
    user_id = serializers.PrimaryKeyRelatedField(
        source="user", queryset=User.objects.all()
    )

    class Meta:
        model = GroupMembership
        fields = ["id", "user_id", "username", "role", "created_at"]


class OtpGroupSerializer(serializers.ModelSerializer):
    member_count = serializers.IntegerField(source="memberships.count", read_only=True)
    entry_count = serializers.IntegerField(source="entries.count", read_only=True)
    created_by = serializers.PrimaryKeyRelatedField(read_only=True)
    is_member = serializers.SerializerMethodField()

    class Meta:
        model = OtpGroup
        fields = [
            "id",
            "name",
            "description",
            "member_count",
            "entry_count",
            "created_by",
            "created_at",
            "is_member",
        ]

    def get_is_member(self, obj):
        # Prefer the queryset annotation (see OtpGroupViewSet.get_queryset);
        # fall back to a query only when the object wasn't annotated.
        annotated = getattr(obj, "is_member", None)
        if annotated is not None:
            return annotated
        request = self.context.get("request")
        if request is None or not request.user.is_authenticated:
            return False
        return obj.memberships.filter(user=request.user).exists()


class OtpEntrySerializer(serializers.ModelSerializer):
    secret = serializers.CharField(write_only=True)
    groups = serializers.PrimaryKeyRelatedField(
        queryset=OtpGroup.objects.all(), many=True, required=False
    )
    group_names = serializers.SerializerMethodField()

    class Meta:
        model = OtpEntry
        fields = [
            "id",
            "name",
            "issuer",
            "account",
            "icon_url",
            "secret",
            "algorithm",
            "digits",
            "period",
            "groups",
            "group_names",
            "created_at",
            "updated_at",
        ]

    def get_group_names(self, obj):
        return [g.name for g in obj.groups.all()]

    def validate_secret(self, value):
        cleaned = value.replace(" ", "").upper()
        try:
            base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
        except (binascii.Error, ValueError):
            raise serializers.ValidationError("Secret must be valid base32.")
        return cleaned

    def validate_digits(self, value):
        if value not in (6, 7, 8):
            raise serializers.ValidationError("Digits must be 6, 7 or 8.")
        return value

    def validate_period(self, value):
        if not 10 <= value <= 300:
            raise serializers.ValidationError("Period must be between 10 and 300 seconds.")
        return value
