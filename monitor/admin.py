from django.contrib import admin
from django.utils.html import format_html
from .models import MonitoredServer, TrafficLog, AlertRule


@admin.register(MonitoredServer)
class MonitoredServerAdmin(admin.ModelAdmin):
    list_display = ["name", "hostname", "ip_address", "location", "is_active", "registered_at"]
    list_filter = ["is_active", "location"]
    search_fields = ["name", "hostname", "ip_address"]
    readonly_fields = ["api_key", "registered_at"]

    def save_model(self, request, obj, form, change):
        if not obj.api_key:
            import secrets
            obj.api_key = secrets.token_hex(32)
        super().save_model(request, obj, form, change)


@admin.register(TrafficLog)
class TrafficLogAdmin(admin.ModelAdmin):
    list_display = [
        "timestamp", "server", "domain", "protocol", "tls_version",
        "colored_alert", "source_ip", "country",
    ]
    list_filter = ["alert", "protocol", "tls_version", "server"]
    search_fields = ["domain", "source_ip", "destination_ip", "alert_detail"]
    readonly_fields = [
        "server", "domain", "protocol", "tls_version", "source_ip",
        "destination_ip", "destination_port", "alert", "alert_detail",
        "country", "raw_metadata", "timestamp",
    ]
    date_hierarchy = "timestamp"
    ordering = ["-timestamp"]

    def colored_alert(self, obj):
        colors = {
            "NONE": "green",
            "HTTP_DETECTED": "red",
            "WEAK_TLS": "orange",
            "UNKNOWN_DOMAIN": "purple",
            "CERT_ANOMALY": "darkred",
            "INSECURE_API": "red",
        }
        color = colors.get(obj.alert, "gray")
        return format_html(
            '<span style="color:{}; font-weight:bold;">{}</span>',
            color,
            obj.get_alert_display(),
        )

    colored_alert.short_description = "Alert"

    def has_add_permission(self, request):
        return False  # Logs are ingested via API only


@admin.register(AlertRule)
class AlertRuleAdmin(admin.ModelAdmin):
    list_display = ["rule_type", "value", "description", "is_active", "created_at"]
    list_filter = ["rule_type", "is_active"]
    search_fields = ["value", "description"]
