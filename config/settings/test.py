"""Fast, isolated settings for automated tests."""

from .base import *  # noqa: F403

DEBUG = False
SECRET_KEY = "test-only-not-for-deployment"
IAM_JWT_EPHEMERAL = True
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]
IAM_EMAIL_OUTBOX_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

IAM_GATEWAY_EVENT_SECRET = "fixture-only-event-secret"
IAM_GATEWAY_WEBHOOK_SECRET = "fixture-only-transport-secret"
