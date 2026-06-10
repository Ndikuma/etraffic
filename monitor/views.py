import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import timedelta

from django.contrib.auth.decorators import login_required
from django.db.models import Avg, Count, Q
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from .alert_engine import evaluate_traffic
from .broadcaster import broadcast_event, broadcast_log, broadcast_stats
from .models import (AlertRule, MonitoredServer, MonitoredTarget, NetworkScan, PingHistory,
                     PingMonitor, SSLCertMonitor, SecurityEvent, TargetCheckResult, TrafficLog)
from .serializers import TrafficLogIngestSerializer, TrafficLogSerializer


# ── Dashboard ─────────────────────────────────────────────────────────────────

@login_required
def dashboard(request):
    hours = int(request.GET.get("hours", 24))
    since = timezone.now() - timedelta(hours=hours)
    qs    = TrafficLog.objects.filter(timestamp__gte=since)

    # Unacknowledged critical/high events
    open_events = SecurityEvent.objects.filter(acknowledged=False).exclude(severity="info")

    ctx = {
        "hours": hours,
        "total_logs":     qs.count(),
        "alerts_count":   qs.exclude(alert="NONE").count(),
        "http_detected":  qs.filter(alert="HTTP_DETECTED").count(),
        "weak_tls":       qs.filter(alert="WEAK_TLS").count(),
        "unknown_domain": qs.filter(alert="UNKNOWN_DOMAIN").count(),
        "servers_active": MonitoredServer.objects.filter(is_active=True).count(),
        "open_events":    open_events.count(),
        "hosts_down":     PingMonitor.objects.filter(status="down").count(),
        "certs_expiring": SSLCertMonitor.objects.filter(days_left__lte=30, days_left__gte=0).count(),
        "recent_alerts":  qs.exclude(alert="NONE").select_related("server")[:10],
        "top_domains":    qs.values("domain").annotate(c=Count("id")).order_by("-c")[:8],
        "tls_dist":       list(qs.values("tls_version").annotate(c=Count("id")).order_by("-c")),
        "protocol_dist":  list(qs.values("protocol").annotate(c=Count("id"))),
        "alerts_by_server": list(
            qs.exclude(alert="NONE").values("server__name").annotate(c=Count("id")).order_by("-c")[:6]
        ),
        "recent_events":  SecurityEvent.objects.all()[:8],
        "ping_monitors":  PingMonitor.objects.filter(is_active=True)[:8],
        "ssl_monitors":   SSLCertMonitor.objects.filter(is_active=True).order_by("days_left")[:6],
    }
    return render(request, "monitor/dashboard.html", ctx)


# ── Traffic Logs ──────────────────────────────────────────────────────────────

@login_required
def logs_view(request):
    return render(request, "monitor/logs.html", {
        "servers": MonitoredServer.objects.filter(is_active=True),
    })


# ── Servers ───────────────────────────────────────────────────────────────────

@login_required
def servers_view(request):
    since = timezone.now() - timedelta(hours=24)
    server_list = []
    for s in MonitoredServer.objects.all().order_by("-registered_at"):
        recent = TrafficLog.objects.filter(server=s, timestamp__gte=since)
        server_list.append({
            "obj": s,
            "total_logs": recent.count(),
            "alerts": recent.exclude(alert="NONE").count(),
            "last_seen": recent.order_by("-timestamp").values_list("timestamp",flat=True).first(),
        })
    return render(request, "monitor/servers.html", {"server_list": server_list})


@login_required
def server_detail(request, pk):
    server = get_object_or_404(MonitoredServer, pk=pk)
    hours  = int(request.GET.get("hours", 24))
    since  = timezone.now() - timedelta(hours=hours)
    qs     = TrafficLog.objects.filter(server=server, timestamp__gte=since)
    ctx = {
        "server": server, "hours": hours,
        "total": qs.count(),
        "alerts": qs.exclude(alert="NONE").count(),
        "http_count": qs.filter(protocol="HTTP").count(),
        "weak_tls_count": qs.filter(alert="WEAK_TLS").count(),
        "recent_logs": qs[:20],
        "top_domains": qs.values("domain").annotate(c=Count("id")).order_by("-c")[:10],
        "alert_breakdown": list(qs.exclude(alert="NONE").values("alert").annotate(c=Count("id"))),
    }
    return render(request, "monitor/server_detail.html", ctx)


# ── Alerts ────────────────────────────────────────────────────────────────────

@login_required
def alerts_view(request):
    qs         = TrafficLog.objects.exclude(alert="NONE").select_related("server")
    alert_type = request.GET.get("alert")
    server_id  = request.GET.get("server")
    hours      = int(request.GET.get("hours", 24))

    qs = qs.filter(timestamp__gte=timezone.now() - timedelta(hours=hours))
    if alert_type: qs = qs.filter(alert=alert_type)
    if server_id:  qs = qs.filter(server_id=server_id)

    page, size = max(1, int(request.GET.get("page",1))), 50
    total = qs.count()
    ctx = {
        "alerts": qs[(page-1)*size:page*size], "total": total, "page": page,
        "pages": range(1,(total//size)+2),
        "servers": MonitoredServer.objects.filter(is_active=True),
        "alert_choices": [c for c in TrafficLog.ALERT_CHOICES if c[0]!="NONE"],
        "filters": {"alert":alert_type,"server":server_id,"hours":hours},
    }
    return render(request, "monitor/alerts.html", ctx)


# ── Security Events ───────────────────────────────────────────────────────────

@login_required
def events_view(request):
    qs       = SecurityEvent.objects.all()
    severity = request.GET.get("severity")
    etype    = request.GET.get("type")
    acked    = request.GET.get("acked")

    if severity: qs = qs.filter(severity=severity)
    if etype:    qs = qs.filter(event_type=etype)
    if acked == "0": qs = qs.filter(acknowledged=False)
    if acked == "1": qs = qs.filter(acknowledged=True)

    page, size = max(1, int(request.GET.get("page",1))), 50
    total = qs.count()
    ctx = {
        "events": qs[(page-1)*size:page*size], "total": total, "page": page,
        "pages": range(1,(total//size)+2),
        "severity_choices": SecurityEvent.SEVERITY_CHOICES,
        "type_choices": SecurityEvent.TYPE_CHOICES,
        "filters": {"severity":severity,"type":etype,"acked":acked},
        "unacked": SecurityEvent.objects.filter(acknowledged=False).count(),
    }
    return render(request, "monitor/events.html", ctx)


@login_required
@require_POST
def ack_event(request, pk):
    ev = get_object_or_404(SecurityEvent, pk=pk)
    ev.acknowledged = True
    ev.save()
    return JsonResponse({"ok": True})


# ── Network Scanner ───────────────────────────────────────────────────────────

@login_required
def scanner_view(request):
    scans = NetworkScan.objects.select_related("initiated_by").all()[:30]
    return render(request, "monitor/scanner.html", {"scans": scans})


@login_required
@require_POST
def start_scan(request):
    body   = json.loads(request.body)
    target = body.get("target","").strip()
    if not target:
        return JsonResponse({"error":"No target"}, status=400)
    scan = NetworkScan.objects.create(
        target=target, status="running", initiated_by=request.user
    )
    return JsonResponse({"scan_id": scan.id, "target": target})


# ── SSL Certificate Monitor ───────────────────────────────────────────────────

@login_required
def ssl_monitor_view(request):
    monitors = SSLCertMonitor.objects.filter(is_active=True).order_by("days_left")
    return render(request, "monitor/ssl_monitor.html", {"monitors": monitors})


@login_required
@require_POST
def add_ssl_monitor(request):
    body   = json.loads(request.body)
    domain = body.get("domain","").strip().lower()
    domain = domain.replace("https://","").replace("http://","").split("/")[0]
    if not domain:
        return JsonResponse({"error":"No domain"}, status=400)

    monitor, _ = SSLCertMonitor.objects.get_or_create(
        domain=domain, defaults={"label": domain, "port": 443}
    )
    # Run check immediately
    result = _check_ssl(domain, monitor.port)
    _update_ssl_monitor(monitor, result)
    return JsonResponse({"ok": True, "id": monitor.id, **result})


@login_required
@require_POST
def refresh_ssl(request, pk):
    monitor = get_object_or_404(SSLCertMonitor, pk=pk)
    result  = _check_ssl(monitor.domain, monitor.port)
    _update_ssl_monitor(monitor, result)
    return JsonResponse({"ok": True, **result})


def _check_ssl(domain, port=443):
    from .consumers import _tls_inspect
    return _tls_inspect(domain, port)


def _update_ssl_monitor(monitor, result):
    from django.utils import timezone as tz
    monitor.last_checked = tz.now()
    monitor.is_valid     = result.get("valid", False)
    monitor.error        = result.get("error","")
    if result.get("valid"):
        monitor.tls_version = result.get("version","")
        monitor.cipher      = result.get("cipher","")
        monitor.subject_cn  = result.get("subject_cn","")
        monitor.issuer      = result.get("issuer_o","")
        monitor.days_left   = result.get("days_left")
        if result.get("not_after"):
            from datetime import datetime, timezone as tz_utc
            try:
                monitor.expires_at = datetime.strptime(
                    result["not_after"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=tz_utc.utc)
            except: pass
        if result.get("expired"):
            broadcast_event("cert_invalid","critical",
                f"Certificate EXPIRED: {monitor.domain}", source=monitor.domain)
        elif result.get("expiring_soon"):
            broadcast_event("cert_expiry","high",
                f"Certificate expiring in {monitor.days_left}d: {monitor.domain}",
                source=monitor.domain)
    else:
        broadcast_event("cert_invalid","high",
            f"Certificate invalid: {monitor.domain} — {monitor.error[:100]}",
            source=monitor.domain)
    monitor.save()


# ── Ping Monitor ──────────────────────────────────────────────────────────────

@login_required
def ping_monitor_view(request):
    monitors = PingMonitor.objects.filter(is_active=True).order_by("status","-check_count")
    return render(request, "monitor/ping_monitor.html", {"monitors": monitors})


@login_required
@require_POST
def add_ping_monitor(request):
    body  = json.loads(request.body)
    host  = body.get("host","").strip()
    port  = int(body.get("port", 443))
    label = body.get("label","").strip() or host
    if not host:
        return JsonResponse({"error":"No host"}, status=400)
    monitor, _ = PingMonitor.objects.get_or_create(
        target=host, port=port, defaults={"label":label,"is_active":True}
    )
    return JsonResponse({"ok":True,"id":monitor.id})


@login_required
def ping_history(request, pk):
    monitor = get_object_or_404(PingMonitor, pk=pk)
    history = PingHistory.objects.filter(monitor=monitor)[:100]
    data = [{"ts":h.timestamp.isoformat(),"status":h.status,"ms":h.response_ms} for h in history]
    return JsonResponse({"history": data})


# ── Active Target Monitor ────────────────────────────────────────────────────

@login_required
def monitor_view(request):
    targets = MonitoredTarget.objects.filter(is_active=True).order_by("-created_at")
    return render(request, "monitor/active_monitor.html", {"targets": targets})


@login_required
@require_POST
def add_target(request):
    body  = json.loads(request.body)
    url   = body.get("url", "").strip()
    label = body.get("label", "").strip()
    interval = int(body.get("interval", 60))
    if not url:
        return JsonResponse({"error": "No URL"}, status=400)
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    target, _ = MonitoredTarget.objects.get_or_create(
        url=url,
        defaults={"label": label or url, "check_interval": interval,
                  "added_by": request.user, "is_active": True}
    )
    return JsonResponse({"ok": True, "id": target.id, "url": target.url, "label": target.label, "interval": target.check_interval})


@login_required
@require_POST
def delete_target(request, pk):
    MonitoredTarget.objects.filter(pk=pk).update(is_active=False)
    return JsonResponse({"ok": True})


@login_required
def target_history(request, pk):
    target  = get_object_or_404(MonitoredTarget, pk=pk)
    checks  = TargetCheckResult.objects.filter(target=target)[:200]
    data = [{
        "ts":     c.timestamp.isoformat(),
        "is_up":  c.is_up,
        "ms":     c.response_ms,
        "status": c.status_code,
        "tls":    c.tls_version,
    } for c in checks]
    return JsonResponse({"target": target.label or target.url, "checks": data})


# ── Tools (Domain Inspector + Probe) ─────────────────────────────────────────

@login_required
def tools_view(request):
    return render(request, "monitor/tools.html", {
        "servers": MonitoredServer.objects.filter(is_active=True),
    })


@login_required
@require_POST
def probe_server(request):
    body = json.loads(request.body)
    url  = body.get("url","").strip()
    if not url:
        return JsonResponse({"error":"No URL"}, status=400)
    if not url.startswith(("http://","https://")):
        url = "https://" + url

    result = {"url":url,"final_url":url,"status_code":None,"elapsed_ms":None,
              "tls":None,"headers":{},"error":None}
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent":"eTraffic-Probe/2.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                result.update({"status_code":resp.status,"final_url":resp.url,"headers":dict(resp.headers)})
        except urllib.error.HTTPError as e:
            result["status_code"] = e.code

        result["elapsed_ms"] = int((time.time()-t0)*1000)
        parsed = urllib.parse.urlparse(result["final_url"])

        if parsed.scheme == "https" and parsed.hostname:
            try:
                ctx = ssl.create_default_context()
                with ctx.wrap_socket(
                    socket.create_connection((parsed.hostname, parsed.port or 443), timeout=5),
                    server_hostname=parsed.hostname
                ) as s:
                    cert = s.getpeercert()
                    result["tls"] = {
                        "version": s.version(), "cipher": s.cipher()[0] if s.cipher() else None,
                        "subject": dict(x[0] for x in cert.get("subject",[])).get("commonName"),
                        "issuer":  dict(x[0] for x in cert.get("issuer",[])).get("organizationName"),
                        "expires": cert.get("notAfter"),
                    }
            except Exception as e:
                result["tls"] = {"error": str(e)}

        # Log + broadcast
        server = MonitoredServer.objects.filter(is_active=True).first()
        if server:
            pf       = urllib.parse.urlparse(result["final_url"])
            protocol = "HTTPS" if pf.scheme=="https" else "HTTP"
            tls_map  = {"TLSv1":"TLS1.0","TLSv1.1":"TLS1.1","TLSv1.2":"TLS1.2","TLSv1.3":"TLS1.3"}
            raw_ver  = (result["tls"] or {}).get("version","")
            tls_ver  = tls_map.get(raw_ver,"UNKNOWN") if protocol=="HTTPS" else "NONE"
            domain   = pf.hostname or url
            alert, detail = evaluate_traffic(domain, protocol, tls_ver)
            tlog = TrafficLog.objects.create(
                server=server, domain=domain, protocol=protocol, tls_version=tls_ver,
                destination_port=pf.port or (443 if protocol=="HTTPS" else 80),
                alert=alert, alert_detail=detail,
                raw_metadata={"probe":True,"status_code":result.get("status_code"),"elapsed_ms":result.get("elapsed_ms")},
            )
            broadcast_log(tlog)
            if alert != "NONE":
                broadcast_event("probe", "medium" if alert=="WEAK_TLS" else "high",
                    f"Probe alert [{alert}]: {domain}", source=domain, detail=detail)

    except Exception as e:
        result["error"] = str(e)

    return JsonResponse(result)


# ── REST API ──────────────────────────────────────────────────────────────────

class IngestTrafficView(APIView):
    def post(self, request):
        api_key = request.headers.get("X-API-KEY")
        if not api_key:
            return Response({"error":"Missing X-API-KEY"}, status=status.HTTP_401_UNAUTHORIZED)
        try:
            server = MonitoredServer.objects.get(api_key=api_key, is_active=True)
        except MonitoredServer.DoesNotExist:
            return Response({"error":"Invalid API key"}, status=status.HTTP_403_FORBIDDEN)

        entries = request.data if isinstance(request.data, list) else [request.data]
        created, errors = [], []
        for i, entry in enumerate(entries):
            s = TrafficLogIngestSerializer(data=entry)
            if not s.is_valid():
                errors.append({"index":i,"errors":s.errors}); continue
            d = s.validated_data
            alert, detail = evaluate_traffic(d["domain"],d["protocol"],d["tls_version"],d.get("destination_port"))
            log = TrafficLog.objects.create(server=server, alert=alert, alert_detail=detail, **{
                k: d.get(k) for k in ["domain","protocol","tls_version","source_ip",
                                       "destination_ip","destination_port","country","raw_metadata"]
            })
            created.append(log.id)
            broadcast_log(log)
            if alert != "NONE":
                broadcast_event("traffic_alert",
                    "high" if alert in ("HTTP_DETECTED","CERT_ANOMALY") else "medium",
                    f"[{alert}] {d['domain']}", source=server.name, detail=detail)

        return Response({"created":len(created),"errors":errors},
                        status=status.HTTP_201_CREATED if created else status.HTTP_400_BAD_REQUEST)


class TrafficLogsView(APIView):
    def get(self, request):
        qs    = TrafficLog.objects.select_related("server")
        hours = int(request.query_params.get("hours",24))
        qs    = qs.filter(timestamp__gte=timezone.now()-timedelta(hours=hours))
        if v := request.query_params.get("server"): qs = qs.filter(server_id=v)
        if v := request.query_params.get("alert"):  qs = qs.filter(alert=v)
        if v := request.query_params.get("domain"): qs = qs.filter(domain__icontains=v)
        page, size = int(request.query_params.get("page",1)), 50
        total = qs.count()
        return Response({"total":total,"page":page,
                         "results":TrafficLogSerializer(qs[(page-1)*size:page*size],many=True).data})


class DashboardStatsView(APIView):
    def get(self, request):
        hours = int(request.query_params.get("hours",24))
        since = timezone.now()-timedelta(hours=hours)
        qs    = TrafficLog.objects.filter(timestamp__gte=since)
        return Response({
            "total_logs":       qs.count(),
            "alerts_count":     qs.exclude(alert="NONE").count(),
            "http_detected":    qs.filter(alert="HTTP_DETECTED").count(),
            "weak_tls":         qs.filter(alert="WEAK_TLS").count(),
            "unknown_domain":   qs.filter(alert="UNKNOWN_DOMAIN").count(),
            "servers_active":   MonitoredServer.objects.filter(is_active=True).count(),
            "open_events":      SecurityEvent.objects.filter(acknowledged=False).count(),
            "hosts_down":       PingMonitor.objects.filter(status="down").count(),
            "top_domains":      list(qs.values("domain").annotate(count=Count("id")).order_by("-count")[:10]),
            "tls_distribution": list(qs.values("tls_version").annotate(count=Count("id"))),
        })
