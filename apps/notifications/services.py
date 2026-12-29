import hashlib
import secrets
from datetime import timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from django.db import transaction
from django.utils import timezone

from apps.common.email import normalize_email
from apps.notifications.models import EmailAction


def append_action_params(return_url, params):
    parts = urlsplit(return_url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.extend(params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


@transaction.atomic
def send_platform_email(
    *, platform, purpose, recipient, return_url, display_name="", tenant_name=""
):
    user = (
        platform.users.select_for_update()
        .filter(normalized_email=normalize_email(recipient))
        .first()
    )
    if user is None:
        return None
    token = secrets.token_urlsafe(32)
    now = timezone.now()
    EmailAction.objects.filter(
        platform=platform,
        purpose=purpose,
        user__normalized_email=normalize_email(recipient),
        consumed_at__isnull=True,
    ).update(consumed_at=now)
    action = EmailAction.objects.create(
        platform=platform,
        user=user,
        purpose=purpose,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        return_url=return_url,
        expires_at=now
        + timedelta(
            hours=1 if purpose == "verify_email" else 0,
            minutes=30 if purpose == "password_reset" else 0,
        ),
    )
    action_url = append_action_params(
        return_url, {"action": purpose, "platform": platform.slug, "token": token}
    )
    from apps.notifications.outbox import schedule_auth_email

    schedule_auth_email(
        platform=platform,
        purpose=purpose,
        recipient=recipient,
        action_url=action_url,
        source=action,
        display_name=display_name or user.display_name or user.email,
        tenant_name=tenant_name,
    )
    return True
