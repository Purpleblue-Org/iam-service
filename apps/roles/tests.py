import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from apps.accounts.models import PlatformUser
from apps.platforms.models import Platform, WebhookSubscription
from apps.roles.authz import record_authorization_change, signed_event
from apps.roles.management.commands.dispatch_authz_outbox import Command as Dispatcher
from apps.roles.models import (
    AuthorizationInvalidationOutbox,
    AuthorizationVersion,
    PlatformRoleAssignment,
    Role,
    WebhookDelivery,
)
from apps.roles.services import replace_global_roles


@override_settings(IAM_GATEWAY_EVENT_SECRET="fixture-only-event-secret")
class AuthorizationContractTests(TestCase):
    def setUp(self):
        self.platform = Platform.objects.create(slug="authz", name="Authz")
        self.user = PlatformUser.objects.create_user(
            platform=self.platform, email="test@example.com", password="test"
        )

    def subscribe(self):
        return WebhookSubscription.objects.create(
            platform=self.platform,
            url="https://gateway.example.com/internal/authz/events",
            encrypted_secret="test-encrypted-secret",
        )

    def test_shared_gateway_fixture_is_emitted_by_producer(self):
        fixture = json.loads((Path(__file__).parent / "fixtures/iam-event.json").read_text())
        self.assertEqual(signed_event(fixture), fixture)

    def test_versions_and_outbox_rollback_together(self):
        with self.assertRaises(RuntimeError), transaction.atomic():
            record_authorization_change(platform_id=self.platform.pk, user_ids=[self.user.pk])
            raise RuntimeError("rollback")
        self.assertFalse(AuthorizationVersion.objects.exists())
        self.assertFalse(AuthorizationInvalidationOutbox.objects.exists())

    def test_role_service_updates_permissions_version_and_outbox_atomically(self):
        role = Role.objects.create(
            platform=self.platform, code="reader", name="Reader", permissions=["projects:read"]
        )
        with self.assertRaises(RuntimeError), transaction.atomic():
            replace_global_roles(platform=self.platform, user_id=self.user.pk, role_ids=[role.pk])
            raise RuntimeError("rollback")
        self.assertFalse(PlatformRoleAssignment.objects.exists())
        self.assertFalse(AuthorizationVersion.objects.exists())
        roles, events = replace_global_roles(
            platform=self.platform, user_id=self.user.pk, role_ids=[role.pk]
        )
        self.assertEqual(roles, [role])
        self.assertEqual(events[0]["changes"][0]["new_version"], 1)

    def test_postgres_trigger_rejects_cross_platform_bulk_assignment(self):
        if connection.vendor != "postgresql":
            self.skipTest("PostgreSQL trigger required; exercised in test_postgres CI")
        foreign = Platform.objects.create(slug="foreign", name="Foreign")
        role = Role.objects.create(platform=foreign, code="foreign", name="Foreign")
        with self.assertRaises(IntegrityError), transaction.atomic():
            PlatformRoleAssignment.objects.bulk_create(
                [PlatformRoleAssignment(platform=self.platform, user=self.user, role=role)]
            )

    def test_missing_destination_is_pending_and_can_be_recovered(self):
        event = record_authorization_change(platform_id=self.platform.pk, user_ids=[self.user.pk])[
            0
        ]
        outbox = AuthorizationInvalidationOutbox.objects.get()
        self.assertIsNone(outbox.delivered_at)
        self.assertEqual(outbox.last_error_code, "no_active_subscription")
        self.subscribe()
        with patch.object(Dispatcher, "_post_event") as post:
            self.assertEqual(Dispatcher().dispatch_batch(10), (1, 0))
        self.assertEqual(post.call_args.args[1], event)
        outbox.refresh_from_db()
        self.assertIsNotNone(outbox.delivered_at)

    def test_failed_delivery_and_expired_claim_are_retried_with_same_operation(self):
        self.subscribe()
        event = record_authorization_change(platform_id=self.platform.pk, user_ids=[self.user.pk])[
            0
        ]
        with patch.object(Dispatcher, "_post_event", side_effect=TimeoutError):
            self.assertEqual(Dispatcher().dispatch_batch(10), (0, 1))
        delivery = WebhookDelivery.objects.get()
        self.assertIsNone(delivery.delivered_at)
        WebhookDelivery.objects.update(
            claimed_until=timezone.now() - timedelta(seconds=1),
            next_attempt_at=timezone.now() - timedelta(seconds=1),
        )
        with patch.object(Dispatcher, "_post_event") as post:
            self.assertEqual(Dispatcher().dispatch_batch(10), (1, 0))
        self.assertEqual(post.call_args.args[1], event)

    def test_disabled_subscription_is_never_reported_as_delivered(self):
        subscription = self.subscribe()
        record_authorization_change(platform_id=self.platform.pk, user_ids=[self.user.pk])
        subscription.is_active = False
        subscription.save()
        self.assertEqual(Dispatcher().dispatch_batch(10), (0, 1))
        self.assertIsNone(WebhookDelivery.objects.get().delivered_at)

    @override_settings(IAM_OAUTH_ENCRYPTION_KEY=Fernet.generate_key().decode())
    def test_transport_requires_matching_durable_ack_and_preserves_signature(self):
        from django.conf import settings

        secret = Fernet(settings.IAM_OAUTH_ENCRYPTION_KEY.encode()).encrypt(b"transport-fixture")
        event = signed_event({"schema_version": 1, "operation_id": "fixture", "changes": []})
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b"{}"
        module = "apps.roles.management.commands.dispatch_authz_outbox"
        with (
            patch(
                f"{module}.resolve_webhook_destination",
                return_value=(
                    urlsplit("https://gateway.example.com/internal/authz/events"),
                    ["203.0.113.1"],
                ),
            ),
            patch(f"{module}._PinnedHTTPSConnection", return_value=connection),
        ):
            with self.assertRaises(RuntimeError):
                Dispatcher._post_event(
                    "https://gateway.example.com/internal/authz/events", event, secret.decode()
                )
            response.read.return_value = b'{"operation_id":"fixture","applied":true}'
            Dispatcher._post_event(
                "https://gateway.example.com/internal/authz/events", event, secret.decode()
            )
        sent = connection.request.call_args.kwargs
        self.assertEqual(json.loads(sent["body"]), event)
        self.assertIn("X-IAM-Signature", sent["headers"])

    @override_settings(IAM_OAUTH_ENCRYPTION_KEY=Fernet.generate_key().decode())
    def test_reconciliation_requires_destination_and_matches_gateway_schema(self):
        with self.assertRaises(CommandError):
            call_command("reconcile_gateway_authz", platform=self.platform.slug)
        self.subscribe()
        record_authorization_change(platform_id=self.platform.pk, user_ids=[self.user.pk])
        with patch.object(Dispatcher, "_post_event") as post:
            call_command("reconcile_gateway_authz", platform=self.platform.slug)
        payload = post.call_args.args[1]
        self.assertEqual(payload["platform_id"], str(self.platform.pk))
        self.assertTrue(payload["complete"])
        self.assertEqual(payload["versions"], [{"sub": str(self.user.pk), "new_version": 1}])


class ConcurrentAuthorizationTests(TransactionTestCase):
    def test_concurrent_emissions_do_not_lose_increments(self):
        if connection.vendor != "postgresql":
            self.skipTest("PostgreSQL row locks required; test_postgres CI runs this case")
        from concurrent.futures import ThreadPoolExecutor

        from django.db import close_old_connections, connections

        platform = Platform.objects.create(slug="concurrent", name="Concurrent")
        user = PlatformUser.objects.create_user(platform=platform, email="lock@example.com")

        def emit(_):
            close_old_connections()
            try:
                return record_authorization_change(platform_id=platform.pk, user_ids=[user.pk])
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(emit, range(8)))
        self.assertEqual(AuthorizationVersion.objects.get().version, 8)
        self.assertEqual(AuthorizationInvalidationOutbox.objects.count(), 8)
