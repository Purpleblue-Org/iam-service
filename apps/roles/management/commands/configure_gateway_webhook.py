from cryptography.fernet import Fernet
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from apps.platforms.models import Platform, WebhookSubscription
from apps.platforms.webhooks import validate_webhook_url


class Command(BaseCommand):
    help = "Provision a Gateway subscription using its shared transport secret (never printed)."

    def add_arguments(self, parser):
        parser.add_argument("--platform", required=True, help="Platform slug.")
        parser.add_argument("--url", required=True, help="HTTPS /internal/authz/events URL.")

    def handle(self, *args, **options):
        secret = settings.IAM_GATEWAY_WEBHOOK_SECRET
        if not secret or not settings.IAM_OAUTH_ENCRYPTION_KEY:
            raise CommandError("Configure Gateway transport secret and IAM_OAUTH_ENCRYPTION_KEY.")
        try:
            platform = Platform.objects.get(slug=options["platform"])
            validate_webhook_url(options["url"])
            encrypted = Fernet(settings.IAM_OAUTH_ENCRYPTION_KEY.encode()).encrypt(secret.encode())
        except (Platform.DoesNotExist, ValueError) as exc:
            raise CommandError(
                "Invalid platform, destination or encryption configuration."
            ) from exc
        WebhookSubscription.objects.update_or_create(
            platform=platform,
            url=options["url"],
            defaults={"encrypted_secret": encrypted.decode(), "is_active": True},
        )
        self.stdout.write("Gateway subscription configured. Reconcile before enabling traffic.")
