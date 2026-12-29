from rest_framework import serializers

from apps.roles.models import Role


class InvitationCreateSerializer(serializers.Serializer):
    email = serializers.EmailField(max_length=254)
    role_ids = serializers.ListField(
        child=serializers.UUIDField(), required=False, allow_empty=True, max_length=20
    )

    def validate(self, attrs):
        tenant = self.context["tenant"]
        role_ids = attrs.get("role_ids", [])
        if len(set(role_ids)) != len(role_ids):
            raise serializers.ValidationError({"role_ids": "Role ids must be unique."})
        roles = list(Role.objects.filter(pk__in=role_ids, tenant=tenant, status="active"))
        if len(roles) != len(role_ids):
            raise serializers.ValidationError(
                {"role_ids": "One or more tenant roles are unavailable."}
            )
        if (
            not tenant.platform.settings.get("allow_multiple_tenant_roles", False)
            and len(roles) > 1
        ):
            raise serializers.ValidationError(
                {"role_ids": "This platform permits one tenant role per membership."}
            )
        attrs["roles"] = roles
        return attrs


class InvitationAcceptSerializer(serializers.Serializer):
    token = serializers.CharField(min_length=32, max_length=128, write_only=True)
