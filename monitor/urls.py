from django.urls import path
from django.contrib.auth import views as auth_views
from .views import (
    dashboard, logs_view, servers_view, server_detail, alerts_view,
    events_view, ack_event,
    scanner_view, start_scan,
    ssl_monitor_view, add_ssl_monitor, refresh_ssl,
    ping_monitor_view, add_ping_monitor, ping_history,
    monitor_view, add_target, delete_target, target_history,
    tools_view, probe_server,
    IngestTrafficView, TrafficLogsView, DashboardStatsView,
)

urlpatterns = [
    # Pages
    path("",                    dashboard,          name="dashboard"),
    path("logs/",               logs_view,          name="logs"),
    path("servers/",            servers_view,       name="servers"),
    path("servers/<int:pk>/",   server_detail,      name="server_detail"),
    path("alerts/",             alerts_view,        name="alerts"),
    path("events/",             events_view,        name="events"),
    path("scanner/",            scanner_view,       name="scanner"),
    path("ssl/",                ssl_monitor_view,   name="ssl_monitor"),
    path("ping/",               ping_monitor_view,  name="ping_monitor"),
    path("tools/",              tools_view,         name="tools"),

    # Active monitor
    path("monitor/",            monitor_view,       name="monitor"),
    path("monitor/add/",        add_target,         name="add_target"),
    path("monitor/<int:pk>/delete/", delete_target,  name="delete_target"),
    path("monitor/<int:pk>/history/", target_history, name="target_history"),

    # AJAX
    path("events/<int:pk>/ack/",    ack_event,          name="ack_event"),
    path("probe/",                  probe_server,       name="probe"),
    path("scanner/start/",          start_scan,         name="start_scan"),
    path("ssl/add/",                add_ssl_monitor,    name="add_ssl"),
    path("ssl/<int:pk>/refresh/",   refresh_ssl,        name="refresh_ssl"),
    path("ping/add/",               add_ping_monitor,   name="add_ping"),
    path("ping/<int:pk>/history/",  ping_history,       name="ping_history"),

    # Auth
    path("login/",  auth_views.LoginView.as_view(template_name="monitor/login.html"), name="login"),
    path("logout/", auth_views.LogoutView.as_view(next_page="/login/"),               name="logout"),

    # REST API
    path("api/ingest/", IngestTrafficView.as_view(),  name="ingest"),
    path("api/logs/",   TrafficLogsView.as_view(),    name="api_logs"),
    path("api/stats/",  DashboardStatsView.as_view(), name="stats"),
]
