"""TOTP code generation with clock-aligned Redis caching.

Codes are cached per (entry, time-step) with a TTL that expires exactly at
the next period boundary of the system clock (e.g. :00 / :30 for a 30s
period), so every viewer within the same window hits the cache and the cache
rolls over in sync with the code itself.
"""

import hashlib
import time

import pyotp
from django.core.cache import cache

_DIGESTS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def get_entry_code(entry, now=None):
    now = int(now if now is not None else time.time())
    step = now // entry.period
    window_start = step * entry.period
    window_end = window_start + entry.period
    ttl = window_end - now

    cache_key = f"otp:code:{entry.pk}:{step}"
    code = cache.get(cache_key)
    if code is None:
        totp = pyotp.TOTP(
            entry.secret.replace(" ", "").upper(),
            digits=entry.digits,
            interval=entry.period,
            digest=_DIGESTS.get(entry.algorithm, hashlib.sha1),
        )
        code = totp.at(now)
        # TTL aligned to the system clock so the cached value dies exactly
        # when the code rotates (never longer than the remaining window).
        cache.set(cache_key, code, timeout=max(ttl, 1))

    return {
        "entry_id": entry.pk,
        "code": code,
        "period": entry.period,
        "valid_from": window_start,
        "expires_at": window_end,
        "remaining_seconds": ttl,
        "server_time": now,
    }
