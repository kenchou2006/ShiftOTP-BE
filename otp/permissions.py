from django.db.models import Q
from rest_framework import permissions

from .models import GroupMembership


class CanManageGroupMembers(permissions.BasePermission):
    """Superusers, or the group's own admins may manage members."""

    def has_object_permission(self, request, view, group):
        user = request.user
        if user.is_superuser:
            return True
        # Both staff and regular users require group admin role to manage members
        return GroupMembership.objects.filter(
            group=group, user=user, role=GroupMembership.ROLE_ADMIN
        ).exists()


class CanManageOtpGroup(permissions.BasePermission):
    """Create/Update/Delete group requires staff or superuser.
    Superusers can manage any group.
    Staff can manage groups they are an admin of."""

    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and (request.user.is_staff or request.user.is_superuser))

    def has_object_permission(self, request, view, group):
        if request.method in permissions.SAFE_METHODS:
            return True
        if request.user.is_superuser:
            return True
        return GroupMembership.objects.filter(
            group=group, user=request.user, role=GroupMembership.ROLE_ADMIN
        ).exists()


class CanManageOtpEntry(permissions.BasePermission):
    """Create requires staff or superuser.
    Update/Delete requires staff or superuser AND visibility/ownership."""

    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and (request.user.is_staff or request.user.is_superuser))

    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        if obj.created_by == request.user:
            return True
        return obj.groups.filter(memberships__user=request.user).exists()


class IsSuperUser(permissions.BasePermission):
    """Exporting reveals raw secrets in bulk — kept superuser-only even
    though staff can already create/edit entries. Extraction of many
    accounts at once is meaningfully more sensitive than managing one."""

    def has_permission(self, request, view):
        return bool(request.user and request.user.is_superuser)


def visible_entries(user, queryset):
    """Entries the user may view: entries created by the user OR
    shared with a group the user belongs to. Superusers are bound by the same rules."""
    return queryset.filter(
        Q(created_by=user) | Q(groups__memberships__user=user)
    ).distinct()
