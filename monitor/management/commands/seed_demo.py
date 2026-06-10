import random
import secrets
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from monitor.alert_engine import evaluate_traffic
from monitor.models import AlertRule, MonitoredServer, TrafficLog

# ── Real-world popular domains by category ────────────────────────────────────
DOMAIN_POOL = [
    # Search & portals
    ("google.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("bing.com",            "HTTPS", "TLS1.2", 443, "United States"),
    ("yahoo.com",           "HTTPS", "TLS1.2", 443, "United States"),
    ("duckduckgo.com",      "HTTPS", "TLS1.3", 443, "United States"),
    ("baidu.com",           "HTTPS", "TLS1.2", 443, "China"),
    # Social media
    ("facebook.com",        "HTTPS", "TLS1.3", 443, "United States"),
    ("instagram.com",       "HTTPS", "TLS1.3", 443, "United States"),
    ("twitter.com",         "HTTPS", "TLS1.3", 443, "United States"),
    ("linkedin.com",        "HTTPS", "TLS1.3", 443, "United States"),
    ("tiktok.com",          "HTTPS", "TLS1.3", 443, "China"),
    ("reddit.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("pinterest.com",       "HTTPS", "TLS1.2", 443, "United States"),
    ("snapchat.com",        "HTTPS", "TLS1.3", 443, "United States"),
    # Video & streaming
    ("youtube.com",         "HTTPS", "TLS1.3", 443, "United States"),
    ("netflix.com",         "HTTPS", "TLS1.3", 443, "United States"),
    ("twitch.tv",           "HTTPS", "TLS1.3", 443, "United States"),
    ("vimeo.com",           "HTTPS", "TLS1.2", 443, "United States"),
    ("dailymotion.com",     "HTTPS", "TLS1.2", 443, "France"),
    # Cloud & tech
    ("aws.amazon.com",      "HTTPS", "TLS1.3", 443, "United States"),
    ("azure.microsoft.com", "HTTPS", "TLS1.3", 443, "United States"),
    ("cloud.google.com",    "HTTPS", "TLS1.3", 443, "United States"),
    ("github.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("gitlab.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("stackoverflow.com",   "HTTPS", "TLS1.3", 443, "United States"),
    ("cloudflare.com",      "HTTPS", "TLS1.3", 443, "United States"),
    ("digitalocean.com",    "HTTPS", "TLS1.2", 443, "United States"),
    # E-commerce
    ("amazon.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("ebay.com",            "HTTPS", "TLS1.2", 443, "United States"),
    ("shopify.com",         "HTTPS", "TLS1.3", 443, "Canada"),
    ("aliexpress.com",      "HTTPS", "TLS1.2", 443, "China"),
    ("etsy.com",            "HTTPS", "TLS1.2", 443, "United States"),
    # News & media
    ("bbc.com",             "HTTPS", "TLS1.3", 443, "United Kingdom"),
    ("cnn.com",             "HTTPS", "TLS1.2", 443, "United States"),
    ("reuters.com",         "HTTPS", "TLS1.3", 443, "United Kingdom"),
    ("nytimes.com",         "HTTPS", "TLS1.2", 443, "United States"),
    ("theguardian.com",     "HTTPS", "TLS1.3", 443, "United Kingdom"),
    ("aljazeera.com",       "HTTPS", "TLS1.2", 443, "Qatar"),
    # Finance & banking
    ("paypal.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("stripe.com",          "HTTPS", "TLS1.3", 443, "United States"),
    ("wise.com",            "HTTPS", "TLS1.3", 443, "United Kingdom"),
    ("coinbase.com",        "HTTPS", "TLS1.3", 443, "United States"),
    # Health & gov
    ("who.int",             "HTTPS", "TLS1.2", 443, "Switzerland"),
    ("cdc.gov",             "HTTPS", "TLS1.2", 443, "United States"),
    ("nih.gov",             "HTTPS", "TLS1.2", 443, "United States"),
    # CDN & APIs
    ("cdn.jsdelivr.net",    "HTTPS", "TLS1.3", 443, "United States"),
    ("fonts.googleapis.com","HTTPS", "TLS1.3", 443, "United States"),
    ("api.openai.com",      "HTTPS", "TLS1.3", 443, "United States"),
    ("api.stripe.com",      "HTTPS", "TLS1.3", 443, "United States"),
    ("maps.googleapis.com", "HTTPS", "TLS1.3", 443, "United States"),
    # ── Intentionally insecure / suspicious (for alert demo) ─────────────────
    ("legacy-api.hospital.bi",  "HTTP",  "NONE",   80,  "Burundi"),
    ("old-portal.snis.gov.bi",  "HTTP",  "NONE",   80,  "Burundi"),
    ("update-server.local",     "HTTP",  "NONE",   80,  ""),
    ("internal-report.local",   "HTTP",  "NONE",   80,  ""),
    ("dhis2-staging.moh.bi",    "HTTPS", "TLS1.1", 443, "Burundi"),
    ("erp-integration.bi",      "HTTPS", "TLS1.0", 443, "Burundi"),
    ("backup-ftp.internal",     "HTTP",  "NONE",   80,  ""),
    ("analytics-old.corp",      "HTTPS", "TLS1.1", 443, ""),
    # Suspicious TLDs
    ("cdn-assets.xyz",          "HTTPS", "TLS1.2", 443, "Unknown"),
    ("update-patch.top",        "HTTP",  "NONE",   80,  "Unknown"),
    ("telemetry-hub.cc",        "HTTPS", "TLS1.2", 443, "Unknown"),
    ("data-sync.ru",            "HTTPS", "TLS1.2", 443, "Russia"),
    ("metrics-collector.cn",    "HTTPS", "TLS1.2", 443, "China"),
]

SERVERS = [
    {"name": "Production Web Server",   "hostname": "web-prod-01",    "ip": "10.0.1.10", "location": "Bujumbura, Burundi"},
    {"name": "API Gateway",             "hostname": "api-gateway-01", "ip": "10.0.1.20", "location": "Bujumbura, Burundi"},
    {"name": "DHIS2 Node",              "hostname": "dhis2-node-01",  "ip": "10.0.2.10", "location": "Gitega, Burundi"},
    {"name": "Database Gateway",        "hostname": "db-gateway-01",  "ip": "10.0.2.20", "location": "Bujumbura, Burundi"},
    {"name": "Integration Server",      "hostname": "integration-01", "ip": "10.0.3.10", "location": "Ngozi, Burundi"},
]

SOURCE_IPS = [
    "10.0.1.5", "10.0.1.6", "10.0.1.7",
    "10.0.2.5", "10.0.2.6",
    "10.0.3.5", "10.0.3.6",
    "192.168.1.100", "192.168.1.101",
]

DEST_IPS = [
    "142.250.80.46",  # google
    "31.13.92.36",    # facebook
    "151.101.1.140",  # reddit
    "52.94.236.248",  # aws
    "140.82.121.4",   # github
    "104.16.132.229", # cloudflare
    "185.60.216.35",  # instagram
    "13.107.42.14",   # microsoft
    "54.239.28.85",   # amazon
    "216.58.215.110", # youtube
]


class Command(BaseCommand):
    help = "Seed the database with realistic demo traffic data from popular global websites"

    def add_arguments(self, parser):
        parser.add_argument("--logs", type=int, default=800, help="Number of traffic logs to create (default: 800)")
        parser.add_argument("--hours", type=int, default=48,  help="Spread logs over N hours (default: 48)")
        parser.add_argument("--clear", action="store_true",   help="Clear existing data before seeding")

    def handle(self, *args, **options):
        if options["clear"]:
            TrafficLog.objects.all().delete()
            MonitoredServer.objects.all().delete()
            AlertRule.objects.all().delete()
            self.stdout.write(self.style.WARNING("Cleared existing data."))

        # ── Alert rules ───────────────────────────────────────────────────────
        rules = [
            ("BLOCK_HTTP",    "",                    "Flag all unencrypted HTTP traffic"),
            ("BLOCK_WEAK_TLS","",                    "Flag TLS 1.0 and TLS 1.1 usage"),
            ("BLOCK_DOMAIN",  "*.ru",                "Block Russian TLD domains"),
            ("BLOCK_DOMAIN",  "*.cn",                "Block Chinese TLD domains"),
            ("BLOCK_DOMAIN",  "*.xyz",               "Block suspicious .xyz domains"),
            ("BLOCK_DOMAIN",  "*.top",               "Block suspicious .top domains"),
            ("BLOCK_DOMAIN",  "*.cc",                "Block suspicious .cc domains"),
            ("ALLOW_DOMAIN",  "google.com",          "Trusted search engine"),
            ("ALLOW_DOMAIN",  "*.googleapis.com",    "Google APIs allowlist"),
            ("ALLOW_DOMAIN",  "github.com",          "Trusted dev platform"),
            ("ALLOW_DOMAIN",  "aws.amazon.com",      "AWS cloud services"),
        ]
        for rule_type, value, desc in rules:
            AlertRule.objects.get_or_create(
                rule_type=rule_type, value=value,
                defaults={"description": desc, "is_active": True}
            )
        self.stdout.write(f"  ✓ {len(rules)} alert rules ready")

        # ── Servers ───────────────────────────────────────────────────────────
        server_objs = []
        for s in SERVERS:
            obj, created = MonitoredServer.objects.get_or_create(
                hostname=s["hostname"],
                defaults={
                    "name": s["name"],
                    "ip_address": s["ip"],
                    "location": s["location"],
                    "api_key": secrets.token_hex(32),
                    "is_active": True,
                }
            )
            server_objs.append(obj)
            if created:
                self.stdout.write(f"  ✓ Server: {obj.name}")

        # ── Traffic logs ──────────────────────────────────────────────────────
        total    = options["logs"]
        hours    = options["hours"]
        now      = timezone.now()
        batch    = []

        # Weight distribution: 70% popular sites, 30% insecure/suspicious
        safe_domains      = [d for d in DOMAIN_POOL if d[1] == "HTTPS" and d[2] in ("TLS1.2", "TLS1.3") and not any(d[0].endswith(t) for t in (".ru",".cn",".xyz",".top",".cc"))]
        insecure_domains  = [d for d in DOMAIN_POOL if d[1] == "HTTP" or d[2] in ("TLS1.0","TLS1.1") or any(d[0].endswith(t) for t in (".ru",".cn",".xyz",".top",".cc"))]

        self.stdout.write(f"  Generating {total} logs over {hours}h...")

        for i in range(total):
            server = random.choice(server_objs)

            # 70/30 split
            if random.random() < 0.70:
                domain, protocol, tls, port, country = random.choice(safe_domains)
            else:
                domain, protocol, tls, port, country = random.choice(insecure_domains)

            alert, detail = evaluate_traffic(domain, protocol, tls, port)

            # Spread timestamps realistically — more traffic during business hours
            minutes_ago = random.randint(0, hours * 60)
            # Bias toward recent
            minutes_ago = int(minutes_ago * random.random())
            ts = now - timedelta(minutes=minutes_ago)

            batch.append(TrafficLog(
                server=server,
                domain=domain,
                protocol=protocol,
                tls_version=tls,
                source_ip=random.choice(SOURCE_IPS),
                destination_ip=random.choice(DEST_IPS),
                destination_port=port,
                country=country,
                alert=alert,
                alert_detail=detail,
                raw_metadata={"seed": True, "batch_index": i},
                timestamp=ts,
            ))

            if len(batch) >= 200:
                TrafficLog.objects.bulk_create(batch)
                batch.clear()

        if batch:
            TrafficLog.objects.bulk_create(batch)

        created_count = TrafficLog.objects.count()
        alert_count   = TrafficLog.objects.exclude(alert="NONE").count()

        self.stdout.write(self.style.SUCCESS(
            f"\n✓ Demo seed complete!\n"
            f"  Servers  : {len(server_objs)}\n"
            f"  Logs     : {created_count}\n"
            f"  Alerts   : {alert_count}\n"
            f"  Rules    : {AlertRule.objects.count()}\n\n"
            f"  Login → http://127.0.0.1:8000  (admin / admin123)"
        ))
