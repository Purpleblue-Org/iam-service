import json
import uuid

from django.core.management.base import BaseCommand, CommandError

from apps.notifications.models import AuthEmailOutbox
from apps.notifications.outbox import remote_status


class Command(BaseCommand):
    help = (
        "Inspect local and Notification acceptance/delivery state without exposing email content."
    )

    def add_arguments(self, parser):
        parser.add_argument("--operation", type=uuid.UUID, required=True)

    def handle(self, *args, **options):
        try:
            row = AuthEmailOutbox.objects.get(pk=options["operation"])
        except AuthEmailOutbox.DoesNotExist as exc:
            raise CommandError("Operation not found.") from exc
        result = {"operation_id": str(row.pk), "local_state": row.state}
        if row.state != "expired":
            try:
                result["notification"] = remote_status(row)
            except Exception as exc:
                raise CommandError(
                    "Notification state is unavailable; no payload was disclosed."
                ) from exc
        self.stdout.write(json.dumps(result))
