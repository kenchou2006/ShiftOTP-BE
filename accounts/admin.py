from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from .models import User, WebAuthnCredential

admin.site.register(User, UserAdmin)


@admin.register(WebAuthnCredential)
class WebAuthnCredentialAdmin(admin.ModelAdmin):
    list_display = ("user", "name", "created_at", "last_used_at")
    search_fields = ("user__username", "name")
