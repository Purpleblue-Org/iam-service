from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured


def notification_origin(value):
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise ImproperlyConfigured("Invalid Notification origin.") from exc
    if (
        parts.scheme not in {"https", "http"}
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or parts.path not in {"", "/"}
        or (port is not None and not 1 <= port <= 65535)
        or (parts.scheme == "http" and parts.hostname != "notification-service")
    ):
        raise ImproperlyConfigured("Use HTTPS or the private notification-service HTTP origin.")
    return parts


def validate_notification_configuration(*, origin, credential, encryption_key):
    notification_origin(origin)
    parts = credential.split(".")
    if (
        len(parts) != 2
        or len(parts[0]) < 12
        or len(parts[1]) < 40
        or any(char.isspace() for char in credential)
    ):
        raise ImproperlyConfigured("Configure an exclusive Notification service credential.")
    try:
        Fernet(encryption_key.encode())
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured("IAM_EMAIL_OUTBOX_KEY must be a valid Fernet key.") from exc
