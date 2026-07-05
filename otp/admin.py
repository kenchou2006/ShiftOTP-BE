from django.contrib import admin

from .models import GroupMembership, OtpEntry, OtpGroup


class MembershipInline(admin.TabularInline):
    model = GroupMembership
    extra = 0


@admin.register(OtpGroup)
class OtpGroupAdmin(admin.ModelAdmin):
    list_display = ("name", "created_at")
    inlines = [MembershipInline]


@admin.register(OtpEntry)
class OtpEntryAdmin(admin.ModelAdmin):
    list_display = ("name", "issuer", "algorithm", "digits", "period", "created_at")
    list_filter = ("algorithm",)
    search_fields = ("name", "issuer", "account")
