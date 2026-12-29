from django.test import TestCase
from django.utils import timezone

from apps.accounts.models import PlatformUser
from apps.platforms.models import Platform
from apps.roles.authz import record_authorization_change
from apps.tokens.keys import decode_access_token
from apps.tokens.models import AuthSession
from apps.tokens.services import InvalidRefreshToken, create_session, rotate_refresh_token


class TokenVersionTests(TestCase):
    def setUp(self):
        platform = Platform.objects.create(slug="tokens", name="Tokens")
        self.user = PlatformUser.objects.create_user(
            platform=platform,
            email="tokens@example.com",
            email_verified_at=timezone.now(),
            is_active=True,
        )

    def test_refresh_emits_current_version_and_reuse_revokes_session(self):
        first = create_session(user=self.user)
        claims = decode_access_token(first["access_token"])
        self.assertIsNone(claims["tenant_id"])
        self.assertEqual(claims["aud"], f"urn:iam:platform:{self.user.platform_id}")
        self.assertEqual(claims["authz_version"], 0)
        record_authorization_change(platform_id=self.user.platform_id, user_ids=[self.user.pk])
        second = rotate_refresh_token(raw_token=first["refresh_token"])
        self.assertEqual(decode_access_token(second["access_token"])["authz_version"], 1)
        with self.assertRaises(InvalidRefreshToken):
            rotate_refresh_token(raw_token=first["refresh_token"])
        self.assertIsNotNone(AuthSession.objects.get().revoked_at)
