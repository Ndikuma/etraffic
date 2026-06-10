from django.urls import re_path
from .consumers import (
    DomainInspectorConsumer, RealtimeDashboardConsumer,
    PingMonitorConsumer, RealtimeLogsConsumer, ActiveMonitorConsumer,
)

websocket_urlpatterns = [
    re_path(r"^ws/inspect/$",   DomainInspectorConsumer.as_asgi()),
    re_path(r"^ws/dashboard/$", RealtimeDashboardConsumer.as_asgi()),
    re_path(r"^ws/ping/$",      PingMonitorConsumer.as_asgi()),
    re_path(r"^ws/logs/$",      RealtimeLogsConsumer.as_asgi()),
    re_path(r"^ws/monitor/$",   ActiveMonitorConsumer.as_asgi()),
]
