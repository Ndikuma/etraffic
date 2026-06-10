from django.db import models


class MonitoredServer(models.Model):
    name         = models.CharField(max_length=200)
    hostname     = models.CharField(max_length=255)
    ip_address   = models.GenericIPAddressField()
    api_key      = models.CharField(max_length=64, unique=True)
    location     = models.CharField(max_length=200, blank=True)
    registered_at= models.DateTimeField(auto_now_add=True)
    is_active    = models.BooleanField(default=True)

    def __str__(self):
        return f"{self.name} ({self.ip_address})"


class TrafficLog(models.Model):
    PROTOCOL_CHOICES = [("HTTP","HTTP"),("HTTPS","HTTPS"),("UNKNOWN","Unknown")]
    TLS_CHOICES = [
        ("TLS1.0","TLS 1.0"),("TLS1.1","TLS 1.1"),
        ("TLS1.2","TLS 1.2"),("TLS1.3","TLS 1.3"),
        ("NONE","None"),("UNKNOWN","Unknown"),
    ]
    ALERT_CHOICES = [
        ("NONE","None"),
        ("HTTP_DETECTED","HTTP Traffic Detected"),
        ("WEAK_TLS","Weak TLS Version"),
        ("UNKNOWN_DOMAIN","Unknown/Suspicious Domain"),
        ("CERT_ANOMALY","Certificate Anomaly"),
        ("INSECURE_API","Insecure API Communication"),
    ]

    server          = models.ForeignKey(MonitoredServer, on_delete=models.CASCADE, related_name="logs")
    domain          = models.CharField(max_length=500)
    protocol        = models.CharField(max_length=10, choices=PROTOCOL_CHOICES, default="UNKNOWN")
    tls_version     = models.CharField(max_length=10, choices=TLS_CHOICES, default="UNKNOWN")
    source_ip       = models.GenericIPAddressField(null=True, blank=True)
    destination_ip  = models.GenericIPAddressField(null=True, blank=True)
    destination_port= models.IntegerField(null=True, blank=True)
    alert           = models.CharField(max_length=30, choices=ALERT_CHOICES, default="NONE")
    alert_detail    = models.TextField(blank=True)
    country         = models.CharField(max_length=100, blank=True)
    raw_metadata    = models.JSONField(default=dict, blank=True)
    timestamp       = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes  = [
            models.Index(fields=["domain"]),
            models.Index(fields=["alert"]),
            models.Index(fields=["server","timestamp"]),
        ]

    def __str__(self):
        return f"[{self.alert}] {self.domain} via {self.protocol} @ {self.timestamp:%Y-%m-%d %H:%M}"


class AlertRule(models.Model):
    RULE_TYPES = [
        ("BLOCK_HTTP","Block HTTP Traffic"),
        ("BLOCK_WEAK_TLS","Block Weak TLS"),
        ("BLOCK_DOMAIN","Block Specific Domain"),
        ("ALLOW_DOMAIN","Allowlist Domain"),
    ]
    rule_type  = models.CharField(max_length=20, choices=RULE_TYPES)
    value      = models.CharField(max_length=500, blank=True)
    description= models.TextField(blank=True)
    is_active  = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.get_rule_type_display()}: {self.value or 'global'}"


# ── New models ────────────────────────────────────────────────────────────────

class NetworkScan(models.Model):
    STATUS_CHOICES = [("pending","Pending"),("running","Running"),("done","Done"),("failed","Failed")]

    target      = models.CharField(max_length=255)          # domain or IP
    scan_type   = models.CharField(max_length=30, default="full")  # full | ports | tls | headers
    status      = models.CharField(max_length=10, choices=STATUS_CHOICES, default="pending")
    initiated_by= models.ForeignKey("auth.User", on_delete=models.SET_NULL, null=True)
    result      = models.JSONField(default=dict, blank=True)
    score       = models.IntegerField(null=True, blank=True)
    findings_count = models.IntegerField(default=0)
    started_at  = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"Scan {self.target} [{self.status}]"


class PingMonitor(models.Model):
    STATUS_CHOICES = [("up","Up"),("down","Down"),("unknown","Unknown")]

    target      = models.CharField(max_length=255)
    label       = models.CharField(max_length=200, blank=True)
    port        = models.IntegerField(default=443)
    status      = models.CharField(max_length=10, choices=STATUS_CHOICES, default="unknown")
    last_checked= models.DateTimeField(null=True, blank=True)
    last_up     = models.DateTimeField(null=True, blank=True)
    response_ms = models.IntegerField(null=True, blank=True)
    uptime_pct  = models.FloatField(default=100.0)
    check_count = models.IntegerField(default=0)
    fail_count  = models.IntegerField(default=0)
    is_active   = models.BooleanField(default=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["label","target"]

    def __str__(self):
        return f"{self.label or self.target}:{self.port} [{self.status}]"


class SSLCertMonitor(models.Model):
    domain      = models.CharField(max_length=255, unique=True)
    label       = models.CharField(max_length=200, blank=True)
    port        = models.IntegerField(default=443)
    is_valid    = models.BooleanField(null=True)
    tls_version = models.CharField(max_length=20, blank=True)
    cipher      = models.CharField(max_length=100, blank=True)
    subject_cn  = models.CharField(max_length=255, blank=True)
    issuer      = models.CharField(max_length=255, blank=True)
    expires_at  = models.DateTimeField(null=True, blank=True)
    days_left   = models.IntegerField(null=True, blank=True)
    last_checked= models.DateTimeField(null=True, blank=True)
    error       = models.TextField(blank=True)
    is_active   = models.BooleanField(default=True)
    created_at  = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["days_left"]

    def __str__(self):
        return f"{self.domain} ({self.days_left}d left)"


class SecurityEvent(models.Model):
    SEVERITY_CHOICES = [
        ("info","Info"),("low","Low"),("medium","Medium"),
        ("high","High"),("critical","Critical"),
    ]
    TYPE_CHOICES = [
        ("traffic_alert","Traffic Alert"),
        ("port_open","Risky Port Open"),
        ("cert_expiry","Certificate Expiry"),
        ("cert_invalid","Certificate Invalid"),
        ("host_down","Host Down"),
        ("tls_weak","Weak TLS"),
        ("http_plain","Plain HTTP"),
        ("scan_complete","Scan Complete"),
        ("probe","Probe Result"),
    ]

    event_type  = models.CharField(max_length=30, choices=TYPE_CHOICES)
    severity    = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default="info")
    title       = models.CharField(max_length=300)
    detail      = models.TextField(blank=True)
    source      = models.CharField(max_length=255, blank=True)   # domain/IP/server name
    raw         = models.JSONField(default=dict, blank=True)
    acknowledged= models.BooleanField(default=False)
    timestamp   = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes  = [models.Index(fields=["severity","timestamp"])]

    def __str__(self):
        return f"[{self.severity.upper()}] {self.title}"


class PingHistory(models.Model):
    monitor     = models.ForeignKey(PingMonitor, on_delete=models.CASCADE, related_name="history")
    status      = models.CharField(max_length=10)
    response_ms = models.IntegerField(null=True, blank=True)
    timestamp   = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes  = [models.Index(fields=["monitor","timestamp"])]


# ── Active Target Monitor ─────────────────────────────────────────────────────

class MonitoredTarget(models.Model):
    """Any domain, IP, or URL that eTraffic connects to and monitors directly."""
    INTERVAL_CHOICES = [
        (10,  "Every 10s"),
        (30,  "Every 30s"),
        (60,  "Every 1 min"),
        (300, "Every 5 min"),
    ]
    url          = models.CharField(max_length=500)          # e.g. https://example.com or 10.0.1.1
    label        = models.CharField(max_length=200, blank=True)
    check_interval = models.IntegerField(default=60, choices=INTERVAL_CHOICES)
    is_active    = models.BooleanField(default=True)
    added_by     = models.ForeignKey("auth.User", on_delete=models.SET_NULL, null=True)
    created_at   = models.DateTimeField(auto_now_add=True)
    # Latest snapshot
    last_status  = models.IntegerField(null=True, blank=True)   # HTTP status code
    last_ms      = models.IntegerField(null=True, blank=True)   # response time ms
    last_tls     = models.CharField(max_length=20, blank=True)
    last_checked = models.DateTimeField(null=True, blank=True)
    is_up        = models.BooleanField(null=True)

    class Meta:
        ordering = ["label", "url"]

    def __str__(self):
        return self.label or self.url


class TargetCheckResult(models.Model):
    """One check result for a MonitoredTarget."""
    target       = models.ForeignKey(MonitoredTarget, on_delete=models.CASCADE, related_name="checks")
    is_up        = models.BooleanField()
    status_code  = models.IntegerField(null=True, blank=True)
    response_ms  = models.IntegerField(null=True, blank=True)
    tls_version  = models.CharField(max_length=20, blank=True)
    tls_days_left= models.IntegerField(null=True, blank=True)
    cert_cn      = models.CharField(max_length=255, blank=True)
    redirect_url = models.CharField(max_length=500, blank=True)
    error        = models.TextField(blank=True)
    headers_snap = models.JSONField(default=dict, blank=True)  # key security headers
    timestamp    = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes  = [models.Index(fields=["target", "timestamp"])]
