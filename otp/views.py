from django.contrib.auth import get_user_model
from django.db.models import Count, Exists, OuterRef
from django.shortcuts import get_object_or_404
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from .auth_migration import build_migration_export
from .models import GroupMembership, OtpEntry, OtpGroup
from .permissions import (
    CanManageGroupMembers,
    CanManageOtpEntry,
    CanManageOtpGroup,
    IsSuperUser,
    visible_entries,
)
from .serializers import MembershipSerializer, OtpEntrySerializer, OtpGroupSerializer
from .services import get_entry_code

User = get_user_model()


class OtpGroupViewSet(viewsets.ModelViewSet):
    """Groups. Read: superusers see all groups; everyone else sees the groups
    they belong to. Create/update/delete: staff, superuser, or group admin.
    Member management: superuser or group admin."""

    serializer_class = OtpGroupSerializer

    def get_permissions(self):
        # member management does its own object-level check (staff/group admin)
        if self.action in ("members", "remove_member"):
            return [permissions.IsAuthenticated()]
        return [CanManageOtpGroup()]

    def get_queryset(self):
        user = self.request.user
        # `is_member` is computed once here as an annotation instead of a
        # per-row query in the serializer (avoids N+1 across the group list).
        membership = GroupMembership.objects.filter(
            group=OuterRef("pk"), user=user
        )
        qs = OtpGroup.objects.annotate(is_member=Exists(membership))
        if user.is_superuser:
            return qs
        return qs.filter(memberships__user=user).distinct()

    def perform_create(self, serializer):
        group = serializer.save(created_by=self.request.user)
        # The creator joins as group admin right away (and stays until the
        # group is deleted — see remove_member).
        GroupMembership.objects.create(
            user=self.request.user,
            group=group,
            role=GroupMembership.ROLE_ADMIN,
            added_by=self.request.user,
        )

    def perform_destroy(self, instance):
        # Entries shared only with this group die with it; entries also
        # shared with other groups merely lose this one. Two-step query:
        # filtering by group and counting groups in one queryset would
        # reuse the same join and always count 1.
        entry_ids = list(instance.entries.values_list("id", flat=True))
        OtpEntry.objects.filter(id__in=entry_ids).annotate(
            group_total=Count("groups")
        ).filter(group_total=1).delete()
        instance.delete()

    @action(detail=True, methods=["post"], url_path="add_entries")
    def add_entries(self, request, pk=None):
        group = get_object_or_404(OtpGroup, pk=pk)
        if not CanManageOtpGroup().has_object_permission(request, self, group):
            return Response(status=status.HTTP_403_FORBIDDEN)
        
        entry_ids = request.data.get("entry_ids", [])
        if not isinstance(entry_ids, list):
            return Response({"detail": "ERRORS.ENTRY_IDS_MUST_BE_LIST"}, status=status.HTTP_400_BAD_REQUEST)
        
        entries = visible_entries(request.user, OtpEntry.objects.filter(id__in=entry_ids))
        for entry in entries:
            if CanManageOtpEntry().has_object_permission(request, self, entry):
                entry.groups.add(group)
        return Response(status=status.HTTP_200_OK)

    @action(detail=True, methods=["get", "post"], url_path="members")
    def members(self, request, pk=None):
        group = get_object_or_404(OtpGroup, pk=pk)
        if request.method == "GET":
            if not (
                request.user.is_superuser
                or request.user.is_staff
                or group.memberships.filter(user=request.user).exists()
            ):
                return Response(status=status.HTTP_403_FORBIDDEN)
            serializer = MembershipSerializer(group.memberships.all(), many=True)
            return Response(serializer.data)

        # POST — add a member (grants view access)
        if not CanManageGroupMembers().has_object_permission(request, self, group):
            return Response(status=status.HTTP_403_FORBIDDEN)

        # Accept either user_id or username. Resolving username here (rather
        # than in the client) lets group admins who can't list users add by
        # name.
        data = request.data
        if not data.get("user_id") and data.get("username"):
            try:
                resolved = User.objects.get(username=data["username"])
            except User.DoesNotExist:
                return Response(
                    {"detail": "ERRORS.USER_NOT_FOUND"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            data = {**data, "user_id": resolved.pk}

        serializer = MembershipSerializer(data=data)
        serializer.is_valid(raise_exception=True)

        target_user = serializer.validated_data["user"]

        if not request.user.is_superuser and target_user.is_superuser:
            return Response(
                {"detail": "ERRORS.ADMIN_CANNOT_ADD_SUPERUSER"},
                status=status.HTTP_403_FORBIDDEN,
            )

        if group.memberships.filter(user=target_user).exists():
            return Response(
                {"detail": "ERRORS.USER_ALREADY_MEMBER"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        serializer.save(group=group, added_by=request.user)
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @action(
        detail=True,
        methods=["delete"],
        url_path="members/(?P<membership_id>[0-9]+)",
    )
    def remove_member(self, request, pk=None, membership_id=None):
        group = get_object_or_404(OtpGroup, pk=pk)
        if not CanManageGroupMembers().has_object_permission(request, self, group):
            # Allow any authenticated member to leave the group themselves
            membership = group.memberships.filter(
                pk=membership_id, user=request.user
            ).first()
            if membership is None:
                return Response(status=status.HTTP_403_FORBIDDEN)
        else:
            membership = group.memberships.filter(pk=membership_id).first()
        if membership is None:
            return Response(status=status.HTTP_404_NOT_FOUND)
        # Only the group creator cannot remove themselves — they must delete the
        # whole group instead. Everyone else (including admins) may leave freely.
        if (
            group.created_by_id
            and membership.user_id == group.created_by_id
            and membership.user_id == request.user.id
        ):
            return Response(
                {"detail": "ERRORS.CREATOR_CANNOT_LEAVE"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        membership.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class OtpEntryViewSet(viewsets.ModelViewSet):
    """OTP entries. Read: entries the user created or shared with their groups.
    Create: staff or superuser. Update/delete: creator, or a group admin of a
    group the entry is shared with. Secrets are write-only."""

    serializer_class = OtpEntrySerializer
    permission_classes = [permissions.IsAuthenticated, CanManageOtpEntry]

    def get_queryset(self):
        return visible_entries(
            self.request.user,
            OtpEntry.objects.prefetch_related("groups").all(),
        )

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)

    @action(detail=True, methods=["get"])
    def code(self, request, pk=None):
        entry = get_object_or_404(self.get_queryset(), pk=pk)
        return Response(get_entry_code(entry))


class ExportEntriesView(APIView):
    """Bulk export as a Google-Authenticator-compatible migration QR link.

    Superuser-only (see IsSuperUser docstring), and still bounded by
    visible_entries — even a superuser can only export entries they
    created or that are shared with a group they belong to, matching every
    other entry-access rule in this app.
    """

    permission_classes = [IsSuperUser]

    def post(self, request):
        entry_ids = request.data.get("entry_ids")
        if not isinstance(entry_ids, list) or not entry_ids:
            return Response(
                {"detail": "ERRORS.EXPORT_NO_ENTRIES"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        entries = visible_entries(
            request.user, OtpEntry.objects.filter(id__in=entry_ids)
        )
        if not entries.exists():
            return Response(
                {"detail": "ERRORS.EXPORT_NO_ENTRIES"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        uri, exported_count, skipped_names = build_migration_export(entries)
        return Response(
            {
                "otpauth_migration_uri": uri,
                "exported_count": exported_count,
                "skipped_names": skipped_names,
            }
        )


class CodesView(APIView):
    """Bulk endpoint: current codes for every entry the user can view,
    sorted by the user's custom order. One request per period boundary
    keeps the UI in sync with the clock."""

    def get(self, request):
        entries = visible_entries(
            request.user, OtpEntry.objects.prefetch_related("groups").all()
        )
        payload = []
        for entry in entries:
            data = get_entry_code(entry)
            data.update(
                {
                    "name": entry.name,
                    "issuer": entry.issuer,
                    "account": entry.account,
                    "icon_url": entry.icon_url,
                    "group_names": [g.name for g in entry.groups.all()],
                    "group_ids": [g.id for g in entry.groups.all()],
                }
            )
            payload.append(data)
        rank = {
            entry_id: idx for idx, entry_id in enumerate(request.user.code_order or [])
        }
        # Unordered entries keep their default (issuer, name) order, after
        # the explicitly ordered ones.
        payload.sort(key=lambda d: rank.get(d["entry_id"], len(rank)))
        return Response({"codes": payload})


class CodeOrderView(APIView):
    """Save the user's custom display order for the codes dashboard."""

    def put(self, request):
        order = request.data.get("order")
        if not isinstance(order, list) or not all(
            isinstance(i, int) for i in order
        ):
            return Response(
                {"detail": "ERRORS.ORDER_MUST_BE_LIST"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        request.user.code_order = order
        request.user.save(update_fields=["code_order"])
        return Response({"order": order})
