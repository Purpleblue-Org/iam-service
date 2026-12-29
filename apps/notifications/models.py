import uuid

from django.db import models
from django.db.models import Q


class EmailAction(models.Model):
    class Purpose(models.TextChoices):
        VERIFY_EMAIL = "verify_email", "Verify email"
        PASSWORD_RESET = "password_reset", "Password reset"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.ForeignKey("platforms.Platform", on_delete=models.PROTECT)
    user = models.ForeignKey("accounts.PlatformUser", on_delete=models.PROTECT)
    purpose = models.CharField(max_length=24, choices=Purpose.choices)
    token_hash = models.CharField(max_length=64, unique=True)
    return_url = models.URLField(max_length=2048)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "iam_email_actions"
        indexes = [
            models.Index(fields=["platform", "user", "purpose"], name="ix_iam_email_action_user")
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(purpose__in=["verify_email", "password_reset"]),
                name="ck_iam_email_action_purpose",
            )
        ]


class Invitation(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        ACCEPTED = "accepted", "Accepted"
        REVOKED = "revoked", "Revoked"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.ForeignKey("platforms.Platform", on_delete=models.PROTECT)
    tenant = models.ForeignKey("tenants.Tenant", on_delete=models.PROTECT)
    email = models.EmailField(max_length=254)
    normalized_email = models.CharField(max_length=254)
    role_ids = models.JSONField(default=list, blank=True)
    token_hash = models.CharField(max_length=64, unique=True)
    return_url = models.URLField(max_length=2048)
    expires_at = models.DateTimeField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    invited_by = models.CharField(max_length=64, blank=True)
    accepted_by = models.ForeignKey(
        "accounts.PlatformUser", null=True, blank=True, on_delete=models.PROTECT
    )
    accepted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "iam_invitations"
        indexes = [
            models.Index(
                fields=["tenant", "normalized_email", "status"], name="ix_iam_invite_scope"
            )
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(status__in=["pending", "accepted", "revoked"]),
                name="ck_iam_invitation_status",
            ),
        ]


class AuthEmailOutbox(models.Model):
    operation_id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.ForeignKey("platforms.Platform", on_delete=models.PROTECT)
    action = models.ForeignKey(EmailAction, null=True, on_delete=models.PROTECT)
    invitation = models.ForeignKey(Invitation, null=True, on_delete=models.PROTECT)
    token_hash = models.CharField(max_length=64)
    encrypted_payload = models.TextField()
    expires_at = models.DateTimeField()
    request_id = models.CharField(max_length=128, blank=True)
    state = models.CharField(max_length=16, default="pending")
    notification_id = models.UUIDField(null=True)
    attempts = models.PositiveIntegerField(default=0)
    next_attempt_at = models.DateTimeField()
    claim_token = models.UUIDField(null=True)
    claimed_until = models.DateTimeField(null=True)
    last_error_code = models.CharField(max_length=48, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "iam_auth_email_outbox"
        indexes = [models.Index(fields=["state", "next_attempt_at"], name="ix_iam_auth_email_due")]
        constraints = [
            models.CheckConstraint(
                condition=Q(state__in=["pending", "accepted", "expired"]),
                name="ck_iam_auth_email_state",
            ),
            models.CheckConstraint(
                condition=(
                    Q(action__isnull=False, invitation__isnull=True)
                    | Q(action__isnull=True, invitation__isnull=False)
                ),
                name="ck_iam_auth_email_source",
            ),
        ]
