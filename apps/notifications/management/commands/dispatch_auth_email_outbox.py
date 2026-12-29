import signal
from threading import Event

from django.core.management.base import BaseCommand, CommandError

from apps.common.worker_health import heartbeat
from apps.notifications.outbox import dispatch_batch, payload_cipher


class Command(BaseCommand):
    help = "Relay encrypted authentication email outbox to Notification."

    def add_arguments(self, parser):
        parser.add_argument("--loop", action="store_true")
        parser.add_argument("--batch-size", type=int, default=50)

    def handle(self, *args, **options):
        if not 1 <= options["batch_size"] <= 500:
            raise CommandError("batch-size must be between 1 and 500.")
        payload_cipher()
        stopped = Event()
        previous = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: stopped.set())
            while not stopped.is_set():
                heartbeat("auth-email")
                count = dispatch_batch(
                    options["batch_size"],
                    stopping=stopped.is_set,
                    beat=lambda: heartbeat("auth-email"),
                )
                if not options["loop"]:
                    return
                if not count:
                    stopped.wait(2)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
