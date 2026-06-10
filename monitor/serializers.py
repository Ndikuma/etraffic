from rest_framework import serializers
from .models import TrafficLog


class TrafficLogIngestSerializer(serializers.Serializer):
    domain = serializers.CharField(max_length=500)
    protocol = serializers.ChoiceField(choices=["HTTP", "HTTPS", "UNKNOWN"], default="UNKNOWN")
    tls_version = serializers.ChoiceField(
        choices=["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "NONE", "UNKNOWN"], default="UNKNOWN"
    )
    source_ip = serializers.IPAddressField(required=False, allow_null=True)
    destination_ip = serializers.IPAddressField(required=False, allow_null=True)
    destination_port = serializers.IntegerField(required=False, allow_null=True)
    country = serializers.CharField(max_length=100, required=False, allow_blank=True)
    raw_metadata = serializers.DictField(required=False, default=dict)


class TrafficLogSerializer(serializers.ModelSerializer):
    server_name = serializers.CharField(source="server.name", read_only=True)

    class Meta:
        model = TrafficLog
        fields = [
            "id", "server_name", "domain", "protocol", "tls_version",
            "source_ip", "destination_ip", "destination_port",
            "alert", "alert_detail", "country", "timestamp",
        ]
