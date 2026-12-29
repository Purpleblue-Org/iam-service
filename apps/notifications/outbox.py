"""Durable IAM -> Notification transport. No sensitive payload is logged."""

import http.client
import json
import uuid
from datetime import timedelta
from urllib.parse import urlencode

from cryptography.fernet import Fernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.common.middleware import request_id_context
from apps.notifications.configuration import notification_origin
from apps.notifications.models import AuthEmailOutbox


def payload_cipher():
    if not settings.IAM_EMAIL_OUTBOX_KEY:
        raise ImproperlyConfigured("IAM_EMAIL_OUTBOX_KEY is required for Notification transport.")
    return Fernet(settings.IAM_EMAIL_OUTBOX_KEY.encode())


@transaction.atomic
def schedule_auth_email(
    *, platform, purpose, recipient, action_url, source, display_name="", tenant_name=""
):
    from apps.notifications.models import EmailAction

    operation_id = uuid.uuid4()
    expires_at = min(source.expires_at, timezone.now() + timedelta(hours=24))
    payload = {
        "schemaVersion": 1,
        "operationId": str(operation_id),
        "platformId": str(platform.pk),
        "tenantId": str(source.tenant_id) if hasattr(source, "tenant_id") else None,
        "purpose": "auth.invitation" if purpose == "invite" else f"auth.{purpose}",
        "recipient": recipient,
        "locale": settings.IAM_EMAIL_LOCALE,
        "variables": {
            "action_url": action_url,
            "display_name": display_name,
            "email": recipient,
            "platform_name": platform.name,
            "tenant_name": tenant_name,
        },
        "expiresAt": expires_at.isoformat(),
    }
    AuthEmailOutbox.objects.create(
        operation_id=operation_id,
        platform=platform,
        action=source if isinstance(source, EmailAction) else None,
        invitation=None if isinstance(source, EmailAction) else source,
        token_hash=source.token_hash,
        encrypted_payload=payload_cipher()
        .encrypt(json.dumps(payload, separators=(",", ":")).encode())
        .decode(),
        expires_at=expires_at,
        next_attempt_at=timezone.now(),
        request_id=request_id_context.get() if request_id_context.get() != "-" else "",
    )


def post_payload(body, request_id):
    ack = notification_response("POST", "/v1/internal/iam/auth-emails", 202, request_id, body)
    if ack.get("state") != "ACCEPTED":
        raise RuntimeError("notification_invalid_ack")
    return uuid.UUID(ack["id"])


def notification_response(method, target, expected_status, request_id, body=None):
    parts = notification_origin(settings.IAM_NOTIFICATION_BASE_URL)
    if not settings.IAM_NOTIFICATION_CREDENTIAL:
        raise ImproperlyConfigured("IAM_NOTIFICATION_CREDENTIAL is required.")
    connection_type = (
        http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_type(parts.hostname, parts.port, timeout=5)
    try:
        connection.request(
            method,
            target,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {settings.IAM_NOTIFICATION_CREDENTIAL}",
                "X-Request-ID": request_id,
            },
        )
        response = connection.getresponse()
        if response.status != expected_status:
            raise RuntimeError("notification_request_failed")
        ack = json.loads(response.read(4097))
        if not isinstance(ack, dict):
            raise RuntimeError("notification_invalid_response")
        return ack
    finally:
        connection.close()


def remote_status(row):
    query = urlencode({"platformId": str(row.platform_id)})
    ack = notification_response(
        "GET", f"/v1/internal/iam/auth-emails/{row.pk}/status?{query}", 200, row.request_id
    )
    # Return only documented state metadata; never echo arbitrary remote payloads.
    return {"id": str(uuid.UUID(ack["id"])), "state": str(ack["state"])[:32]}


def dispatch_batch(batch_size=50, *, stopping=lambda: False, beat=lambda: None):
    now, token = timezone.now(), uuid.uuid4()
    with transaction.atomic():
        rows = list(
            AuthEmailOutbox.objects.select_for_update(skip_locked=True)
            .filter(state="pending")
            .filter(Q(next_attempt_at__lte=now) | Q(expires_at__lte=now))
            .filter(Q(claimed_until__isnull=True) | Q(claimed_until__lt=now))
            .order_by("created_at")[:batch_size]
        )
        AuthEmailOutbox.objects.filter(pk__in=[row.pk for row in rows]).update(
            claim_token=token, claimed_until=now + timedelta(minutes=2)
        )
    for row in rows:
        beat()
        owned = AuthEmailOutbox.objects.filter(pk=row.pk, claim_token=token)
        if stopping():
            owned.update(claim_token=None, claimed_until=None)
            continue
        # Renew per delivery: a slow batch must never finish under an expired lease.
        if not owned.filter(claimed_until__gt=timezone.now()).update(
            claimed_until=timezone.now() + timedelta(minutes=2)
        ):
            continue
        try:
            source = row.action if row.action_id else row.invitation
            revoked = (
                source.consumed_at is not None if row.action_id else source.status != "pending"
            )
            if row.expires_at <= timezone.now() or revoked or source.token_hash != row.token_hash:
                owned.update(
                    state="expired",
                    encrypted_payload="",
                    claim_token=None,
                    claimed_until=None,
                    updated_at=timezone.now(),
                )
                continue
            body = payload_cipher().decrypt(row.encrypted_payload.encode())
            notification_id = post_payload(body, row.request_id)
            owned.update(
                state="accepted",
                notification_id=notification_id,
                encrypted_payload="",
                attempts=row.attempts + 1,
                claim_token=None,
                claimed_until=None,
                last_error_code="",
                updated_at=timezone.now(),
            )
        except Exception:
            # An ambiguous timeout is retried with the identical body and operation ID.
            owned.update(
                attempts=row.attempts + 1,
                last_error_code="notification_unavailable",
                claim_token=None,
                claimed_until=None,
                next_attempt_at=timezone.now()
                + timedelta(seconds=min(3600, 2 ** min(row.attempts + 1, 10))),
                updated_at=timezone.now(),
            )
    return len(rows)
