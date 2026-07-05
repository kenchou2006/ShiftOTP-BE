"""Django settings for ShiftOTP."""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables from .env file
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.environ.get(
    "SECRET_KEY", "insecure-dev-key-change-me-in-production"
)

DEBUG = os.getenv("DEBUG", "False").strip().lower() in ("true", "1", "yes", "on")

DEFAULT_SUPERUSER_USERNAME = os.environ.get("DEFAULT_SUPERUSER_USERNAME", "ShiftOTP")
DEFAULT_SUPERUSER_EMAIL = os.environ.get("DEFAULT_SUPERUSER_EMAIL", "shiftotp@zhiu.dev")
DEFAULT_SUPERUSER_PASSWORD = os.environ.get("DEFAULT_SUPERUSER_PASSWORD", "ShiftOTP")

# Key(s) for encrypting OTP secrets at rest (otp.fields.EncryptedTextField).
# Deliberately separate from SECRET_KEY: a SECRET_KEY leak (e.g. a debug
# page, a session-signing bug) must not also unlock every stored TOTP
# secret. Comma-separated for rotation — the first key encrypts new/updated
# values, all keys are tried when decrypting, so rotating is: prepend a new
# key, redeploy, re-save existing rows, then drop the old key.
# Generate one with: python -c "from cryptography.fernet import Fernet;
# print(Fernet.generate_key().decode())"
FIELD_ENCRYPTION_KEYS = [
    k.strip()
    for k in os.environ.get(
        "FIELD_ENCRYPTION_KEYS",
        "VuYf2G6p0v4A2w_RZ8Jobk5jzmUZGykERIlobmwC-8c=",  # dev only
    ).split(",")
    if k.strip()
]

FRONTEND_URL = os.environ.get("FRONTEND_URL", "")

ALLOWED_HOSTS = [
    h.strip().rstrip("/").split("://")[-1]
    for h in FRONTEND_URL.split(",")
    if h.strip()
] + ["localhost", "127.0.0.1"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "rest_framework_simplejwt",
    "rest_framework_simplejwt.token_blacklist",
    "corsheaders",
    "accounts",
    "otp",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.locale.LocaleMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "shiftotp.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "shiftotp.wsgi.application"

# Database — fallback to sqlite for dev
if os.environ.get('POSTGRES_HOST'):
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.getenv('POSTGRES_DATABASE', 'neondb'),
            'USER': os.getenv('POSTGRES_USER', 'neondb_owner'),
            'PASSWORD': os.environ['POSTGRES_PASSWORD'],
            'HOST': os.environ['POSTGRES_HOST'],
            'PORT': os.getenv('DB_PORT', 5432),
            'OPTIONS': {
                'sslmode': os.getenv('DB_SSLMODE', 'require'),
            }
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }

# Cache — Redis when REDIS_URL is set (e.g. Upstash/Vercel KV), local memory otherwise
REDIS_URL = os.environ.get("REDIS_URL", "")
if REDIS_URL:
    CACHES = {
        "default": {
            "BACKEND": "django_redis.cache.RedisCache",
            "LOCATION": REDIS_URL,
            "OPTIONS": {
                "CLIENT_CLASS": "django_redis.client.DefaultClient",
            },
            "KEY_PREFIX": "shiftotp",
        }
    }
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "shiftotp",
        }
    }

AUTH_USER_MODEL = "accounts.User"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

AUTHENTICATION_BACKENDS = [
    'accounts.backends.EmailOrUsernameModelBackend',
    'django.contrib.auth.backends.ModelBackend',
]

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": (
        "rest_framework_simplejwt.authentication.JWTAuthentication",
    ),
    "DEFAULT_PERMISSION_CLASSES": (
        "rest_framework.permissions.IsAuthenticated",
    ),
}

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=15),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
}




def _domains_to_origins(raw):
    origins = []
    for item in raw.split(","):
        host = item.strip().rstrip("/")
        if not host:
            continue
        if "://" in host:
            origins.append(host)
        else:
            origins.extend(f"{scheme}://{host}" for scheme in ("https", "http"))
    return origins


CORS_ALLOWED_ORIGINS = _domains_to_origins(FRONTEND_URL) or [
    "http://localhost:4200",
    "http://127.0.0.1:4200",
    "http://localhost:4300",
    "http://127.0.0.1:4300",
]
CORS_ALLOW_CREDENTIALS = False

# WebAuthn / Passkey (pywebauthn)
_first_frontend_domain = next(
    (d.strip().rstrip("/").split("://")[-1] for d in FRONTEND_URL.split(",") if d.strip()), ""
)
WEBAUTHN_RP_ID = _first_frontend_domain or "localhost"
WEBAUTHN_RP_NAME = "ShiftOTP"
WEBAUTHN_ORIGINS = CORS_ALLOWED_ORIGINS

CSRF_TRUSTED_ORIGINS = CORS_ALLOWED_ORIGINS

LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Taipei"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles_build" / "static"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
