"""JWT helpers: prune expired tokens from the database.

simplejwt's token_blacklist app keeps every issued refresh token in
OutstandingToken (and rotated ones in BlacklistedToken). Without cleanup they
accumulate forever. We purge expired rows whenever a client obtains or
refreshes a token pair.
"""

from django.utils import timezone
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken


def purge_expired_tokens():
    """Delete expired OutstandingTokens (BlacklistedTokens cascade)."""
    return OutstandingToken.objects.filter(expires_at__lt=timezone.now()).delete()
