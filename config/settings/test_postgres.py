"""Run the full suite, including database guards, against disposable PostgreSQL."""

from .base import DATABASES as POSTGRES_DATABASES
from .test import *  # noqa: F403

DATABASES = POSTGRES_DATABASES
