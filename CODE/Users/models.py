from django.db import models
import json


# =======================
# USER REGISTER MODEL
# =======================
class Register(models.Model):
    username   = models.CharField(max_length=150, unique=True)
    email      = models.EmailField(unique=True)
    password   = models.CharField(max_length=255)
    mobile     = models.CharField(max_length=15)
    address    = models.TextField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    status     = models.CharField(max_length=20, default='waiting')

    def __str__(self):
        return self.username


# =======================
# SCAN RESULT MODEL
# =======================
class ScanResult(models.Model):

    # 🔥 LINK SCAN TO USER (FIXED)
    user = models.ForeignKey(
        Register,
        on_delete=models.CASCADE,
        related_name='scans',
        null=True,
        blank=True
    )

    RISK_LEVELS = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]

    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('scanning', 'Scanning'),
        ('completed', 'Completed'),
        ('failed', 'Failed'),
    ]

    target_url = models.URLField(max_length=500)
    target_domain = models.CharField(max_length=255)

    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    risk_score = models.IntegerField(default=0)
    risk_level = models.CharField(max_length=10, choices=RISK_LEVELS, default='LOW')

    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Raw scan data (JSON stored as text)
    open_ports = models.TextField(default='[]')
    services = models.TextField(default='{}')
    headers = models.TextField(default='{}')
    technologies = models.TextField(default='[]')
    endpoints = models.TextField(default='[]')

    # LLM outputs
    attack_path = models.TextField(blank=True)
    executive_summary = models.TextField(blank=True)
    error_message = models.TextField(blank=True)

    # Performance tracking
    scan_duration = models.FloatField(default=0.0)
    fingerprint_duration = models.FloatField(default=0.0)
    rag_duration = models.FloatField(default=0.0)
    llm_duration = models.FloatField(default=0.0)

    # Attack graph JSON
    attack_graph = models.TextField(default='{}')

    # =======================
    # JSON HELPERS
    # =======================
    def get_open_ports(self):
        try:
            return json.loads(self.open_ports)
        except:
            return []

    def get_services(self):
        try:
            return json.loads(self.services)
        except:
            return {}

    def get_headers(self):
        try:
            return json.loads(self.headers)
        except:
            return {}

    def get_technologies(self):
        try:
            return json.loads(self.technologies)
        except:
            return []

    def get_endpoints(self):
        try:
            return json.loads(self.endpoints)
        except:
            return []

    def get_attack_graph(self):
        try:
            return json.loads(self.attack_graph)
        except:
            return {}

    # =======================
    # VULNERABILITY COUNTS
    # =======================
    def vulnerability_count(self):
        return self.vulnerabilities.count()

    def high_count(self):
        return self.vulnerabilities.filter(severity='HIGH').count()

    def medium_count(self):
        return self.vulnerabilities.filter(severity='MEDIUM').count()

    def low_count(self):
        return self.vulnerabilities.filter(severity='LOW').count()

    # =======================
    # STRING REPRESENTATION
    # =======================
    def __str__(self):
        if self.user:
            return f"{self.user.username} | {self.target_domain} | {self.status}"
        return f"Unknown User | {self.target_domain} | {self.status}"

    class Meta:
        ordering = ['-created_at']


# =======================
# VULNERABILITY MODEL
# =======================
class Vulnerability(models.Model):

    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]

    OWASP_CATEGORIES = [
        ('A01', 'A01 - Broken Access Control'),
        ('A02', 'A02 - Cryptographic Failures'),
        ('A03', 'A03 - Injection'),
        ('A04', 'A04 - Insecure Design'),
        ('A05', 'A05 - Security Misconfiguration'),
        ('A06', 'A06 - Vulnerable Components'),
        ('A07', 'A07 - Identification & Auth Failures'),
        ('A08', 'A08 - Software & Data Integrity Failures'),
        ('A09', 'A09 - Security Logging Failures'),
        ('A10', 'A10 - SSRF'),
        ('UNKNOWN', 'Unknown'),
    ]

    scan = models.ForeignKey(
        ScanResult,
        on_delete=models.CASCADE,
        related_name='vulnerabilities'
    )

    name = models.CharField(max_length=255)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    owasp_category = models.CharField(max_length=10, choices=OWASP_CATEGORIES, default='UNKNOWN')

    description = models.TextField()
    evidence = models.TextField(blank=True)
    fix_suggestion = models.TextField()

    cvss_score = models.FloatField(default=0.0)
    affected_component = models.CharField(max_length=255, blank=True)

    def __str__(self):
        return f"{self.name} [{self.severity}]"

    class Meta:
        ordering = ['-cvss_score']

