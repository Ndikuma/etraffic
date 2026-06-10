import asyncio
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from channels.generic.websocket import AsyncWebsocketConsumer
from channels.layers import get_channel_layer
from asgiref.sync import sync_to_async

COMMON_PORTS = [
    (21,"FTP"),(22,"SSH"),(23,"Telnet"),(25,"SMTP"),(53,"DNS"),
    (80,"HTTP"),(110,"POP3"),(143,"IMAP"),(443,"HTTPS"),(445,"SMB"),
    (3306,"MySQL"),(3389,"RDP"),(5432,"PostgreSQL"),(6379,"Redis"),
    (8080,"HTTP-Alt"),(8443,"HTTPS-Alt"),(27017,"MongoDB"),(9200,"Elasticsearch"),
    (11211,"Memcached"),(5900,"VNC"),(2375,"Docker"),(2376,"Docker-TLS"),
]

SECURITY_HEADERS = [
    "strict-transport-security","content-security-policy","x-frame-options",
    "x-content-type-options","referrer-policy","permissions-policy","x-xss-protection",
]

RISKY_PORTS = {21,23,445,3306,3389,5432,6379,27017,9200,11211,5900,2375,2376}


# ── Helpers shared across consumers ──────────────────────────────────────────

def _resolve_dns(domain):
    try:
        results = socket.getaddrinfo(domain, None)
        seen, ips = set(), []
        for r in results:
            ip = r[4][0]
            if ip not in seen:
                seen.add(ip); ips.append(ip)
        return ips
    except socket.gaierror:
        return []

def _reverse_dns(ip):
    try:    return socket.gethostbyaddr(ip)[0]
    except: return None

def _port_scan(ip, timeout=1):
    open_ports = []
    for port, service in COMMON_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                risk = "high" if port in RISKY_PORTS else "medium" if port in (80,8080) else "low"
                open_ports.append({"port": port, "service": service, "risk": risk})
        except: pass
    return open_ports

def _tls_inspect(domain, port=443):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.create_connection((domain, port), timeout=5), server_hostname=domain) as s:
            cert      = s.getpeercert()
            not_after = cert.get("notAfter","")
            subject   = dict(x[0] for x in cert.get("subject",[]))
            issuer    = dict(x[0] for x in cert.get("issuer",[]))
            san       = [v for t,v in cert.get("subjectAltName",[]) if t=="DNS"]
            days_left = None
            if not_after:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp - datetime.now(timezone.utc)).days
            return {
                "valid": True, "version": s.version(),
                "cipher": s.cipher()[0] if s.cipher() else None,
                "subject_cn": subject.get("commonName"),
                "issuer_o": issuer.get("organizationName"),
                "not_before": cert.get("notBefore",""),
                "not_after": not_after, "days_left": days_left,
                "san": san[:10],
                "expired": days_left is not None and days_left < 0,
                "expiring_soon": days_left is not None and 0 <= days_left <= 30,
            }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": f"Cert verification failed: {e}"}
    except Exception as e:
        return {"valid": False, "error": str(e)}

def _http_headers(domain):
    result = {"https_redirect": False, "headers": {}, "missing": [], "present": []}
    for scheme in ("https","http"):
        try:
            req = urllib.request.Request(f"{scheme}://{domain}",
                                         headers={"User-Agent":"eTraffic-Scanner/2.0"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                hdrs = {k.lower(): v for k,v in resp.headers.items()}
                result.update({
                    "status_code": resp.status,
                    "final_url": resp.url,
                    "https_redirect": resp.url.startswith("https://"),
                    "server": hdrs.get("server",""),
                    "x_powered_by": hdrs.get("x-powered-by",""),
                })
                for h in SECURITY_HEADERS:
                    if h in hdrs: result["present"].append({"header":h,"value":hdrs[h][:120]})
                    else:         result["missing"].append(h)
                break
        except urllib.error.HTTPError as e:
            result["status_code"] = e.code; break
        except: continue
    return result

def _security_score(open_ports, tls, headers):
    score, findings = 100, []
    if not tls.get("valid"):
        score -= 20
        findings.append({"severity":"high","text":"TLS certificate invalid or missing"})
    else:
        if tls.get("expired"):
            score -= 20; findings.append({"severity":"critical","text":"TLS certificate EXPIRED"})
        elif tls.get("expiring_soon"):
            score -= 10; findings.append({"severity":"medium","text":f"Certificate expires in {tls['days_left']} days"})
        if tls.get("version","") in ("TLSv1","TLSv1.1"):
            score -= 15; findings.append({"severity":"high","text":f"Weak TLS: {tls['version']}"})
    critical_hdrs = {"strict-transport-security","content-security-policy","x-frame-options","x-content-type-options"}
    for h in headers.get("missing",[]):
        if h in critical_hdrs: score -= 7; findings.append({"severity":"medium","text":f"Missing header: {h}"})
        else: score -= 2
    if not headers.get("https_redirect"):
        score -= 10; findings.append({"severity":"high","text":"No HTTP→HTTPS redirect"})
    if headers.get("server"):
        score -= 3; findings.append({"severity":"low","text":f"Server header leaks: {headers['server']}"})
    if headers.get("x_powered_by"):
        score -= 3; findings.append({"severity":"low","text":f"X-Powered-By leaks: {headers['x_powered_by']}"})
    for p in [p for p in open_ports if p["risk"]=="high"][:4]:
        score -= 5; findings.append({"severity":"high","text":f"Risky port open: {p['port']} ({p['service']})"})
    return max(0, score), findings

def _tcp_ping(host, port, timeout=3):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, int((time.time()-t0)*1000)
    except:
        return False, None


# ── 1. Domain Inspector ───────────────────────────────────────────────────────

class DomainInspectorConsumer(AsyncWebsocketConsumer):

    async def connect(self):
        if not self.scope["user"].is_authenticated:
            await self.close(); return
        await self.accept()

    async def receive(self, text_data):
        data   = json.loads(text_data)
        domain = data.get("domain","").strip().lower()
        domain = domain.replace("https://","").replace("http://","").split("/")[0]
        if not domain:
            await self._send("error",{"message":"No domain provided"}); return

        await self._send("status",{"message":f"Inspecting {domain}…"})

        ips = await asyncio.to_thread(_resolve_dns, domain)
        await self._send("dns",{"domain":domain,"ips":ips})
        if not ips:
            await self._send("error",{"message":f"Cannot resolve {domain}"}); return

        rdns = await asyncio.to_thread(_reverse_dns, ips[0])
        await self._send("rdns",{"ip":ips[0],"hostname":rdns})

        await self._send("status",{"message":"Scanning ports…"})
        ports = await asyncio.to_thread(_port_scan, ips[0])
        await self._send("ports",{"open":ports})

        await self._send("status",{"message":"Inspecting TLS…"})
        tls = await asyncio.to_thread(_tls_inspect, domain)
        await self._send("tls", tls)

        await self._send("status",{"message":"Checking HTTP headers…"})
        hdrs = await asyncio.to_thread(_http_headers, domain)
        await self._send("headers", hdrs)

        score, findings = _security_score(ports, tls, hdrs)
        await self._send("score",{"score":score,"max":100,"findings":findings})

        # Persist SecurityEvent
        await sync_to_async(self._save_event)(domain, score, findings, tls, ports)
        await self._send("done",{"message":"Inspection complete"})

    def _save_event(self, domain, score, findings, tls, ports):
        from .models import SecurityEvent, NetworkScan
        from django.utils import timezone as tz
        sev = "low" if score>=80 else "medium" if score>=50 else "high" if score>=30 else "critical"
        SecurityEvent.objects.create(
            event_type="scan_complete", severity=sev,
            title=f"Scan complete: {domain} — score {score}/100",
            detail="\n".join(f["text"] for f in findings),
            source=domain,
            raw={"score":score,"findings":findings,"tls":tls,"open_ports":ports},
        )
        NetworkScan.objects.filter(target=domain, status="running").update(
            status="done", score=score, findings_count=len(findings),
            result={"findings":findings,"tls":tls,"ports":ports},
            finished_at=tz.now(),
        )

    async def _send(self, event, data):
        await self.send(text_data=json.dumps({"event":event,**data}))


# ── 2. Realtime Dashboard Feed ────────────────────────────────────────────────

class RealtimeDashboardConsumer(AsyncWebsocketConsumer):
    GROUP = "realtime_dashboard"

    async def connect(self):
        if not self.scope["user"].is_authenticated:
            await self.close(); return
        await self.channel_layer.group_add(self.GROUP, self.channel_name)
        await self.accept()
        # Send last 20 events on connect
        events = await sync_to_async(self._recent_events)()
        await self.send(text_data=json.dumps({"event":"init","events":events}))

    async def disconnect(self, code):
        await self.channel_layer.group_discard(self.GROUP, self.channel_name)

    async def receive(self, text_data):
        pass  # read-only feed

    async def security_event(self, message):
        await self.send(text_data=json.dumps(message))

    async def stats_update(self, message):
        await self.send(text_data=json.dumps(message))

    async def ping_update(self, message):
        await self.send(text_data=json.dumps(message))

    def _recent_events(self):
        from .models import SecurityEvent
        return [
            {"id":e.id,"event_type":e.event_type,"severity":e.severity,
             "title":e.title,"source":e.source,
             "timestamp":e.timestamp.isoformat()}
            for e in SecurityEvent.objects.all()[:20]
        ]


# ── 3. Ping Monitor Consumer ──────────────────────────────────────────────────

class PingMonitorConsumer(AsyncWebsocketConsumer):

    async def connect(self):
        if not self.scope["user"].is_authenticated:
            await self.close(); return
        await self.accept()

    async def receive(self, text_data):
        data    = json.loads(text_data)
        action  = data.get("action")

        if action == "ping":
            host = data.get("host","").strip()
            port = int(data.get("port", 443))
            if not host:
                await self._send("error",{"message":"No host"}); return
            await self._send("status",{"message":f"Pinging {host}:{port}…"})
            up, ms = await asyncio.to_thread(_tcp_ping, host, port)
            await self._send("ping_result",{"host":host,"port":port,"up":up,"ms":ms})
            await sync_to_async(self._record_ping)(host, port, up, ms)

        elif action == "continuous":
            host  = data.get("host","").strip()
            port  = int(data.get("port", 443))
            count = min(int(data.get("count", 10)), 30)
            for i in range(count):
                up, ms = await asyncio.to_thread(_tcp_ping, host, port)
                await self._send("ping_result",{
                    "host":host,"port":port,"up":up,"ms":ms,"seq":i+1,"total":count
                })
                if i < count-1:
                    await asyncio.sleep(1)
            await self._send("done",{"message":f"Completed {count} pings"})

        elif action == "traceroute_sim":
            host = data.get("host","").strip()
            ips  = await asyncio.to_thread(_resolve_dns, host)
            hops = []
            for ttl in range(1, 6):
                up, ms = await asyncio.to_thread(_tcp_ping, host, 80, timeout=ttl)
                hops.append({"ttl":ttl,"ms":ms,"status":"ok" if up else "timeout"})
                await self._send("hop",{"ttl":ttl,"ms":ms,"host":host})
            await self._send("traceroute_done",{"hops":hops})

    def _record_ping(self, host, port, up, ms):
        from .models import PingMonitor, PingHistory, SecurityEvent
        from django.utils import timezone as tz
        monitor, _ = PingMonitor.objects.get_or_create(
            target=host, port=port,
            defaults={"label": host, "is_active": True}
        )
        monitor.check_count += 1
        monitor.last_checked = tz.now()
        monitor.response_ms  = ms
        if up:
            monitor.status  = "up"
            monitor.last_up = tz.now()
        else:
            monitor.fail_count += 1
            monitor.status = "down"
            SecurityEvent.objects.create(
                event_type="host_down", severity="high",
                title=f"Host unreachable: {host}:{port}",
                source=host,
            )
        monitor.uptime_pct = round(
            ((monitor.check_count - monitor.fail_count) / monitor.check_count) * 100, 1
        )
        monitor.save()
        PingHistory.objects.create(monitor=monitor, status=monitor.status, response_ms=ms)

    async def _send(self, event, data):
        await self.send(text_data=json.dumps({"event":event,**data}))


# ── 4. Realtime Logs Consumer ─────────────────────────────────────────────────

class RealtimeLogsConsumer(AsyncWebsocketConsumer):
    GROUP = "realtime_logs"

    async def connect(self):
        if not self.scope["user"].is_authenticated:
            await self.close(); return
        await self.channel_layer.group_add(self.GROUP, self.channel_name)
        await self.accept()
        # Send last 50 logs on connect
        logs = await sync_to_async(self._recent_logs)()
        await self.send(text_data=json.dumps({"event": "init", "logs": logs}))

    async def disconnect(self, code):
        await self.channel_layer.group_discard(self.GROUP, self.channel_name)

    async def receive(self, text_data):
        """Client can request endpoint discovery for a domain."""
        data   = json.loads(text_data)
        action = data.get("action")
        if action == "discover":
            domain = data.get("domain", "").strip()
            if domain:
                await self._discover_endpoint(domain)

    async def new_log(self, message):
        """Called by channel layer when broadcast_log() fires."""
        await self.send(text_data=json.dumps(message))

    # ── Endpoint discovery ────────────────────────────────────────────────────

    async def _discover_endpoint(self, domain):
        """Resolve IPs, quick-scan key ports, grab geo info — stream results."""
        await self._send("discover_start", {"domain": domain})

        ips = await asyncio.to_thread(_resolve_dns, domain)
        if not ips:
            await self._send("discover_done", {"domain": domain, "error": "Cannot resolve"}); return

        rdns = await asyncio.to_thread(_reverse_dns, ips[0])

        # Quick port scan — only most common, 0.5s timeout for speed
        ports = await asyncio.to_thread(self._quick_ports, ips[0])

        # Geo lookup via free API (ip-api.com)
        geo = await asyncio.to_thread(self._geo_lookup, ips[0])

        # TLS quick check
        tls = await asyncio.to_thread(_tls_inspect, domain)

        await self._send("discover_done", {
            "domain":  domain,
            "ips":     ips,
            "rdns":    rdns,
            "ports":   ports,
            "geo":     geo,
            "tls":     {
                "valid":      tls.get("valid"),
                "version":    tls.get("version"),
                "subject_cn": tls.get("subject_cn"),
                "days_left":  tls.get("days_left"),
                "expired":    tls.get("expired"),
            },
        })

    def _quick_ports(self, ip):
        key_ports = [(80,"HTTP"),(443,"HTTPS"),(22,"SSH"),(21,"FTP"),
                     (8080,"HTTP-Alt"),(8443,"HTTPS-Alt"),(3306,"MySQL"),(3389,"RDP")]
        open_ports = []
        for port, service in key_ports:
            try:
                with socket.create_connection((ip, port), timeout=0.5):
                    risk = "high" if port in RISKY_PORTS else "medium" if port in (80,8080) else "low"
                    open_ports.append({"port": port, "service": service, "risk": risk})
            except: pass
        return open_ports

    def _geo_lookup(self, ip):
        # Skip private IPs
        try:
            import ipaddress
            if ipaddress.ip_address(ip).is_private:
                return {"country": "Private", "city": "LAN", "org": "Internal", "lat": None, "lon": None}
        except: pass
        try:
            req = urllib.request.Request(
                f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,org,lat,lon",
                headers={"User-Agent": "eTraffic/2.0"}
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read())
                if data.get("status") == "success":
                    return {
                        "country":     data.get("country",""),
                        "country_code":data.get("countryCode",""),
                        "city":        data.get("city",""),
                        "org":         data.get("org",""),
                        "lat":         data.get("lat"),
                        "lon":         data.get("lon"),
                    }
        except: pass
        return {}

    def _recent_logs(self):
        from .models import TrafficLog
        logs = TrafficLog.objects.select_related("server").all()[:50]
        return [self._serialize_log(l) for l in logs]

    def _serialize_log(self, log):
        return {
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
        }

    async def _send(self, event, data):
        await self.send(text_data=json.dumps({"event": event, **data}))


# ── 5. Active Target Monitor Consumer ────────────────────────────────────────
# Connects directly to any domain/IP/URL and monitors it continuously,
# streaming every check result live over WebSocket.

class ActiveMonitorConsumer(AsyncWebsocketConsumer):

    async def connect(self):
        if not self.scope["user"].is_authenticated:
            await self.close(); return
        await self.accept()
        self._running = False
        self._task    = None

    async def disconnect(self, code):
        self._running = False
        if self._task:
            self._task.cancel()

    async def receive(self, text_data):
        data   = json.loads(text_data)
        action = data.get("action")

        if action == "start":
            target_id = data.get("target_id")
            if target_id:
                # Stop any existing loop first
                self._running = False
                if self._task:
                    self._task.cancel()
                target = await sync_to_async(self._get_target)(target_id)
                if target:
                    self._running = True
                    self._task = asyncio.ensure_future(self._monitor_loop(target))
                else:
                    await self._send("error", {"message": f"Target {target_id} not found"})

        elif action == "stop":
            self._running = False
            await self._send("stopped", {"message": "Monitoring stopped"})

    def _get_target(self, target_id):
        from .models import MonitoredTarget
        try:
            return MonitoredTarget.objects.get(pk=target_id, is_active=True)
        except MonitoredTarget.DoesNotExist:
            return None

    async def _monitor_loop(self, target):
        await self._send("started", {
            "target_id": target.id,
            "url":       target.url,
            "label":     target.label or target.url,
            "interval":  target.check_interval,
        })

        check_num = 0
        while self._running:
            check_num += 1
            result = await asyncio.to_thread(self._run_check, target.url)
            result["check_num"] = check_num

            # Save to DB
            saved = await sync_to_async(self._save_check)(target, result)
            result["id"] = saved.id

            await self._send("check_result", result)

            # Broadcast alert if down or cert issue
            if not result["is_up"]:
                await sync_to_async(self._maybe_alert)(target, result)

            if self._running:
                await asyncio.sleep(target.check_interval)

    def _run_check(self, url):
        """Directly connect to the target URL and collect all security metadata."""
        import urllib.parse, time as _time

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        result = {
            "url":          url,
            "is_up":        False,
            "status_code":  None,
            "response_ms":  None,
            "final_url":    url,
            "tls_version":  None,
            "tls_days_left":None,
            "cert_cn":      None,
            "cert_issuer":  None,
            "cert_expired": False,
            "redirect_url": None,
            "server_header":"",
            "headers_snap": {},
            "error":        None,
            "timestamp":    datetime.now(timezone.utc).isoformat(),
        }

        t0 = _time.time()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "eTraffic-Monitor/2.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                result["is_up"]       = True
                result["status_code"] = resp.status
                result["final_url"]   = resp.url
                result["response_ms"] = int((_time.time() - t0) * 1000)

                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                result["server_header"] = hdrs.get("server", "")
                result["headers_snap"]  = {
                    h: hdrs.get(h, "") for h in [
                        "strict-transport-security", "content-security-policy",
                        "x-frame-options", "x-content-type-options",
                        "referrer-policy", "x-xss-protection",
                    ]
                }
                if resp.url != url:
                    result["redirect_url"] = resp.url

        except urllib.error.HTTPError as e:
            result["is_up"]       = True   # server responded, just error code
            result["status_code"] = e.code
            result["response_ms"] = int((_time.time() - t0) * 1000)
        except Exception as e:
            result["error"]       = str(e)
            result["response_ms"] = int((_time.time() - t0) * 1000)

        # TLS inspection (always attempt for https targets)
        parsed = urllib.parse.urlparse(result["final_url"])
        if parsed.scheme == "https" and parsed.hostname:
            tls = _tls_inspect(parsed.hostname, parsed.port or 443)
            if tls.get("valid"):
                result["tls_version"]   = tls["version"]
                result["tls_days_left"] = tls["days_left"]
                result["cert_cn"]       = tls["subject_cn"]
                result["cert_issuer"]   = tls["issuer_o"]
                result["cert_expired"]  = tls.get("expired", False)
            else:
                result["tls_error"] = tls.get("error", "TLS failed")

        return result

    def _save_check(self, target, result):
        from .models import MonitoredTarget, TargetCheckResult
        from django.utils import timezone as tz

        check = TargetCheckResult.objects.create(
            target       = target,
            is_up        = result["is_up"],
            status_code  = result.get("status_code"),
            response_ms  = result.get("response_ms"),
            tls_version  = result.get("tls_version") or "",
            tls_days_left= result.get("tls_days_left"),
            cert_cn      = result.get("cert_cn") or "",
            redirect_url = result.get("redirect_url") or "",
            error        = result.get("error") or "",
            headers_snap = result.get("headers_snap", {}),
        )
        # Update target snapshot
        MonitoredTarget.objects.filter(pk=target.pk).update(
            last_status  = result.get("status_code"),
            last_ms      = result.get("response_ms"),
            last_tls     = result.get("tls_version") or "",
            last_checked = tz.now(),
            is_up        = result["is_up"],
        )
        return check

    def _maybe_alert(self, target, result):
        from .broadcaster import broadcast_event
        label = target.label or target.url
        if not result["is_up"]:
            broadcast_event(
                "host_down", "high",
                f"Target DOWN: {label}",
                source=target.url,
                detail=result.get("error", "No response"),
            )
        elif result.get("cert_expired"):
            broadcast_event(
                "cert_invalid", "critical",
                f"Certificate EXPIRED: {label}",
                source=target.url,
            )

    async def _send(self, event, data):
        await self.send(text_data=json.dumps({"event": event, **data}))
