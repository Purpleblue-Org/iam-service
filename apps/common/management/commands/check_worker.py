from django.core.management.base import BaseCommand, CommandError

from apps.common.worker_health import worker_is_live


class Command(BaseCommand):
    help = "Check a worker process heartbeat without calling web HTTP health."

    def add_arguments(self, parser):
        parser.add_argument("--worker", choices=["authz", "auth-email"], required=True)
        parser.add_argument("--max-age", type=float, default=180)

    def handle(self, *args, **options):
        if options["max_age"] <= 0 or not worker_is_live(options["worker"], options["max_age"]):
            raise CommandError("Worker heartbeat is missing, stale or process is absent.")
        self.stdout.write("Worker heartbeat is current.")
