from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import logging
import signal
import socket
import ssl
import time
import uuid
from datetime import timedelta
from threading import Event

from cryptography.fernet import Fernet
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from apps.common.worker_health import heartbeat
from apps.platforms.webhooks import resolve_webhook_destination
from apps.roles.authz import signed_event
from apps.roles.models import AuthorizationInvalidationOutbox, WebhookDelivery

logger = logging.getLogger(__name__)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, port: int, destination_ip: str, timeout: float):
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self.destination_ip = destination_ip

    def connect(self):
        sock = socket.create_connection(
            (self.destination_ip, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Command(BaseCommand):
    help = "Deliver authorization invalidations to platform webhook subscriptions."

    def add_arguments(self, parser):
        parser.add_argument("--loop", action="store_true")
        parser.add_argument("--batch-size", type=int, default=50)
        parser.add_argument("--sleep-seconds", type=float, default=2.0)

    def handle(self, *args, **options):
        if not settings.IAM_OAUTH_ENCRYPTION_KEY:
            raise CommandError("Configure IAM_OAUTH_ENCRYPTION_KEY to decrypt webhook secrets.")
        if options["batch_size"] < 1 or options["batch_size"] > 500:
            raise CommandError("batch-size must be between 1 and 500.")
        stopped = Event()
        previous = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: stopped.set())
            while not stopped.is_set():
                heartbeat("authz")
                delivered, failed = self.dispatch_batch(
                    options["batch_size"], stopped.is_set, lambda: heartbeat("authz")
                )
                if delivered or failed:
                    self.stdout.write(
                        f"Delivered {delivered}; retry scheduled for {failed} webhook(s)."
                    )
                if not options["loop"]:
                    return
                if not delivered and not failed:
                    stopped.wait(max(0.2, options["sleep_seconds"]))
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)

    def dispatch_batch(
        self, batch_size: int, stopping=lambda: False, beat=lambda: None
    ) -> tuple[int, int]:
        now, token = timezone.now(), uuid.uuid4()
        # A newly provisioned destination can recover events created without one.
        from apps.platforms.models import WebhookSubscription

        orphans = (
            AuthorizationInvalidationOutbox.objects.filter(
                delivered_at__isnull=True,
                deliveries__isnull=True,
                platform__webhooks__is_active=True,
            )
            .distinct()
            .order_by("created_at")[:batch_size]
        )
        for event in orphans:
            for subscription in WebhookSubscription.objects.filter(
                platform_id=event.platform_id, is_active=True
            ):
                WebhookDelivery.objects.get_or_create(
                    event=event,
                    subscription=subscription,
                    defaults={"next_attempt_at": now},
                )
        with transaction.atomic():
            rows = list(
                WebhookDelivery.objects.select_for_update(skip_locked=True)
                .select_related("event", "subscription")
                .filter(delivered_at__isnull=True, next_attempt_at__lte=now)
                .filter(Q(claimed_until__isnull=True) | Q(claimed_until__lt=now))
                .order_by("created_at")[:batch_size]
            )
            WebhookDelivery.objects.filter(pk__in=[row.pk for row in rows]).update(
                claim_token=token, claimed_until=now + timedelta(minutes=2)
            )
        delivered = failed = 0
        for row in rows:
            beat()
            owned = WebhookDelivery.objects.filter(pk=row.pk, claim_token=token)
            if stopping():
                owned.update(claim_token=None, claimed_until=None)
                continue
            if not owned.filter(claimed_until__gt=timezone.now()).update(
                claimed_until=timezone.now() + timedelta(minutes=2)
            ):
                continue
            try:
                if not row.subscription.is_active:
                    raise RuntimeError("subscription_inactive")
                self._post_event(
                    row.subscription.url,
                    signed_event(row.event.event_payload),
                    row.subscription.encrypted_secret,
                )
                WebhookDelivery.objects.filter(pk=row.pk, claim_token=token).update(
                    attempts=row.attempts + 1,
                    delivered_at=timezone.now(),
                    claimed_until=None,
                    claim_token=None,
                    last_error_code="",
                    updated_at=timezone.now(),
                )
                delivered += 1
            except Exception as exc:
                failed += 1
                attempts = row.attempts + 1
                WebhookDelivery.objects.filter(pk=row.pk, claim_token=token).update(
                    attempts=attempts,
                    next_attempt_at=timezone.now()
                    + timedelta(seconds=min(3600, 2 ** min(attempts, 10))),
                    claimed_until=None,
                    claim_token=None,
                    last_error_code=str(getattr(exc, "code", "delivery_failed"))[:64],
                    updated_at=timezone.now(),
                )
                logger.warning(
                    "Webhook delivery pending id=%s error=%s", row.pk, type(exc).__name__
                )
        # Mark legacy event-level status for observability and reconciliation.
        AuthorizationInvalidationOutbox.objects.filter(
            delivered_at__isnull=True, deliveries__isnull=False
        ).exclude(deliveries__delivered_at__isnull=True).update(delivered_at=timezone.now())
        return delivered, failed

    @classmethod
    def _post_event(
        cls,
        url: str,
        event: dict,
        encrypted_secret: str,
        event_type: str = "authorization.invalidated",
    ) -> None:
        parts, addresses = resolve_webhook_destination(url)
        secret = Fernet(settings.IAM_OAUTH_ENCRYPTION_KEY.encode("utf-8")).decrypt(
            encrypted_secret.encode("ascii")
        )
        body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        timestamp = str(int(time.time()))
        signature = hmac.new(
            secret, timestamp.encode("ascii") + b"." + body, hashlib.sha256
        ).hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-IAM-Event": event_type,
            "X-IAM-Event-Id": event["operation_id"],
            "X-IAM-Timestamp": timestamp,
            "X-IAM-Signature": f"sha256={signature}",
        }
        path = parts.path or "/"
        last_error = None
        for address in addresses:
            connection = _PinnedHTTPSConnection(
                parts.hostname,
                parts.port or 443,
                address,
                settings.IAM_GATEWAY_EVENT_TIMEOUT_SECONDS,
            )
            try:
                connection.request("POST", path, body=body, headers=headers)
                response = connection.getresponse()
                if not 200 <= response.status < 300:
                    raise RuntimeError(f"webhook_http_{response.status}")
                acknowledgment = json.loads(response.read(4097))
                expected = "reconciled" if event_type == "authorization.snapshot" else "applied"
                if event_type == "authorization.reconciliation_started":
                    expected = "blocked"
                if (
                    acknowledgment.get("operation_id") != event["operation_id"]
                    or acknowledgment.get(expected) is not True
                ):
                    raise RuntimeError("webhook_invalid_acknowledgment")
                return
            except (OSError, http.client.HTTPException) as exc:
                last_error = exc
            finally:
                connection.close()
        raise RuntimeError("webhook_unreachable") from last_error
