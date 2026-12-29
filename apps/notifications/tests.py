import json
import uuid
from datetime import timedelta
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import PlatformUser
from apps.notifications.configuration import validate_notification_configuration
from apps.notifications.lifecycle import register_user, verify_email
from apps.notifications.models import AuthEmailOutbox, EmailAction
from apps.notifications.outbox import dispatch_batch, payload_cipher, post_payload, remote_status
from apps.notifications.services import send_platform_email
from apps.platforms.models import Platform, PlatformCredential
from apps.tenants.models import Tenant


@override_settings(IAM_EMAIL_OUTBOX_KEY=Fernet.generate_key().decode())
class AuthEmailOutboxTests(TestCase):
    def setUp(self):
        self.platform = Platform.objects.create(slug="email", name="Email")
        self.user = PlatformUser.objects.create_user(
            platform=self.platform, email="person@example.com"
        )

    def enqueue(self):
        send_platform_email(
            platform=self.platform,
            purpose="verify_email",
            recipient=self.user.email,
            return_url="https://app.example.com/verify",
        )
        return AuthEmailOutbox.objects.latest("created_at")

    def test_action_and_encrypted_payload_are_atomic(self):
        with self.assertRaises(RuntimeError), transaction.atomic():
            self.enqueue()
            raise RuntimeError("rollback")
        self.assertFalse(EmailAction.objects.exists())
        self.assertFalse(AuthEmailOutbox.objects.exists())
        row = self.enqueue()
        self.assertNotIn("action_url", row.encrypted_payload)
        payload = json.loads(payload_cipher().decrypt(row.encrypted_payload.encode()))
        self.assertEqual(payload["operationId"], str(row.pk))
        self.assertEqual(payload["purpose"], "auth.verify_email")
        self.assertLessEqual(row.expires_at, row.action.expires_at)

    def test_retry_uses_identical_bytes_then_erases_payload_on_acceptance(self):
        row = self.enqueue()
        with patch("apps.notifications.outbox.post_payload", side_effect=TimeoutError) as failed:
            dispatch_batch()
        row.refresh_from_db()
        self.assertEqual(row.state, "pending")
        self.assertTrue(row.encrypted_payload)
        AuthEmailOutbox.objects.update(next_attempt_at=timezone.now())
        accepted_id = uuid.uuid4()
        with patch("apps.notifications.outbox.post_payload", return_value=accepted_id) as accepted:
            dispatch_batch()
        self.assertEqual(failed.call_args.args[0], accepted.call_args.args[0])
        row.refresh_from_db()
        self.assertEqual(row.state, "accepted")
        self.assertEqual(row.notification_id, accepted_id)
        self.assertEqual(row.encrypted_payload, "")

    def test_expired_or_superseded_actions_are_purged_without_network(self):
        old = self.enqueue()
        current = self.enqueue()
        AuthEmailOutbox.objects.filter(pk=current.pk).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        with patch("apps.notifications.outbox.post_payload") as post:
            dispatch_batch()
        post.assert_not_called()
        for row in (old, current):
            row.refresh_from_db()
            self.assertEqual(row.state, "expired")
            self.assertEqual(row.encrypted_payload, "")

    def test_shutdown_releases_claims_without_delivery(self):
        row = self.enqueue()
        with patch("apps.notifications.outbox.post_payload") as post:
            dispatch_batch(stopping=lambda: True)
        post.assert_not_called()
        row.refresh_from_db()
        self.assertIsNone(row.claim_token)
        self.assertIsNone(row.claimed_until)

    def test_registration_verification_uses_only_durable_notification_payload(self):
        self.platform.settings = {
            "allowed_redirect_uris": ["https://app.example.com/verify"],
            "auth_action_redirect_uri": "https://app.example.com/verify",
        }
        self.platform.save()
        register_user(
            platform=self.platform,
            email="new@example.com",
            password="Strong-independent-password!17",
        )
        row = AuthEmailOutbox.objects.get()
        payload = json.loads(payload_cipher().decrypt(row.encrypted_payload.encode()))
        token = parse_qs(urlsplit(payload["variables"]["action_url"]).query)["token"][0]
        verify_email(platform=self.platform, raw_token=token)
        user = PlatformUser.objects.get(email="new@example.com")
        self.assertTrue(user.is_active)
        self.assertIsNotNone(user.email_verified_at)

    def test_invitation_and_resend_enqueue_with_tenant_and_expiry(self):
        self.platform.settings = {
            "allowed_redirect_uris": ["https://app.example.com/invite"],
            "auth_action_redirect_uri": "https://app.example.com/invite",
        }
        self.platform.save()
        _, credential = PlatformCredential.issue(
            platform=self.platform, scopes=["platform:users:write"]
        )
        tenant = Tenant.objects.create(platform=self.platform, slug="tenant", name="Tenant")
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {credential}")
        response = client.post(
            f"/api/v1/platform/tenants/{tenant.pk}/invitations",
            {"email": "invite@example.com"},
            format="json",
        )
        self.assertEqual(response.status_code, 201)
        old = AuthEmailOutbox.objects.get()
        payload = json.loads(payload_cipher().decrypt(old.encrypted_payload.encode()))
        self.assertEqual(payload["tenantId"], str(tenant.pk))
        self.assertEqual(payload["purpose"], "auth.invitation")
        self.assertLessEqual(old.expires_at, timezone.now() + timedelta(hours=24))
        response = client.post(f"/api/v1/platform/invitations/{old.invitation_id}/resends")
        self.assertEqual(response.status_code, 202)
        self.assertEqual(AuthEmailOutbox.objects.count(), 2)
        with patch("apps.notifications.outbox.post_payload", return_value=uuid.uuid4()) as post:
            dispatch_batch()
        self.assertEqual(post.call_count, 1)
        old.refresh_from_db()
        self.assertEqual(old.state, "expired")

    def test_template_api_and_legacy_models_are_removed(self):
        from django.apps import apps

        for name in ("EmailTemplate", "EmailDelivery"):
            with self.assertRaises(LookupError):
                apps.get_model("notifications", name)
        self.assertEqual(
            APIClient().get("/api/v1/platform/email-templates/verify_email").status_code, 404
        )


class NotificationConfigurationTests(SimpleTestCase):
    def test_production_configuration_requires_private_or_tls_origin_and_valid_key(self):
        valid = {
            "origin": "http://notification-service:8080",
            "credential": "fixture-principal." + "x" * 48,
            "encryption_key": Fernet.generate_key().decode(),
        }
        validate_notification_configuration(**valid)
        for changed in (
            {"origin": "http://arbitrary-host:8080"},
            {"origin": "https://user:password@example.com"},
            {"origin": "https://example.com/path"},
            {"credential": ""},
            {"credential": "injected\nheader"},
            {"encryption_key": "invalid-key"},
        ):
            with self.subTest(changed=next(iter(changed))):
                with self.assertRaises(ImproperlyConfigured):
                    validate_notification_configuration(**(valid | changed))


@override_settings(
    IAM_NOTIFICATION_BASE_URL="http://notification-service:8080",
    IAM_NOTIFICATION_CREDENTIAL="fixture-principal." + "x" * 48,
)
class NotificationClientTests(SimpleTestCase):
    def test_only_documented_durable_acceptance_acknowledges_delivery(self):
        connection = Mock()
        response = connection.getresponse.return_value
        notification_id = uuid.uuid4()
        response.status = 202
        response.read.return_value = json.dumps(
            {"id": str(notification_id), "state": "ACCEPTED"}
        ).encode()
        with patch("apps.notifications.outbox.http.client.HTTPConnection", return_value=connection):
            self.assertEqual(post_payload(b"{}", "trace-test"), notification_id)
            response.status = 200
            with self.assertRaises(RuntimeError):
                post_payload(b"{}", "trace-test")
            response.status = 202
            response.read.return_value = b'{"state":"QUEUED"}'
            with self.assertRaises(RuntimeError):
                post_payload(b"{}", "trace-test")

    def test_status_uses_operation_scope_and_does_not_return_sensitive_fields(self):
        row = Mock(pk=uuid.uuid4(), platform_id=uuid.uuid4(), request_id="trace-status")
        remote_id = uuid.uuid4()
        with patch(
            "apps.notifications.outbox.notification_response",
            return_value={
                "id": str(remote_id),
                "state": "PROCESSING",
                "recipient": "private@example.com",
                "action_url": "sensitive-link",
            },
        ) as request:
            result = remote_status(row)
        self.assertEqual(result, {"id": str(remote_id), "state": "PROCESSING"})
        self.assertIn(str(row.pk), request.call_args.args[1])
        self.assertIn(str(row.platform_id), request.call_args.args[1])
