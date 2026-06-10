from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

GROUP      = "realtime_dashboard"
LOGS_GROUP = "realtime_logs"


def broadcast_event(event_type, severity, title, source="", detail="", raw=None):
    from .models import SecurityEvent
    ev = SecurityEvent.objects.create(
        event_type=event_type, severity=severity,
        title=title, detail=detail, source=source, raw=raw or {},
    )
    layer = get_channel_layer()
    async_to_sync(layer.group_send)(GROUP, {
        "type": "security_event", "event": "new_event",
        "id": ev.id, "event_type": event_type, "severity": severity,
        "title": title, "source": source, "timestamp": ev.timestamp.isoformat(),
    })
    return ev


def broadcast_log(log):
    """Push a new TrafficLog to all /logs/ WebSocket clients instantly."""
    layer = get_channel_layer()
    async_to_sync(layer.group_send)(LOGS_GROUP, {
        "type":             "new_log",
        "event":            "new_log",
        "id":               log.id,
        "domain":           log.domain,
        "protocol":         log.protocol,
        "tls_version":      log.tls_version,
        "source_ip":        log.source_ip or "",
        "destination_ip":   log.destination_ip or "",
        "destination_port": log.destination_port,
        "alert":            log.alert,
        "alert_display":    log.get_alert_display(),
        "country":          log.country or "",
        "server_name":      log.server.name,
        "server_id":        log.server.id,
        "timestamp":        log.timestamp.isoformat(),
    })


def broadcast_stats(stats):
    layer = get_channel_layer()
    async_to_sync(layer.group_send)(GROUP, {"type": "stats_update", "event": "stats", **stats})


def broadcast_ping(host, port, up, ms):
    layer = get_channel_layer()
    async_to_sync(layer.group_send)(GROUP, {
        "type": "ping_update", "event": "ping_update",
        "host": host, "port": port, "up": up, "ms": ms,
    })
