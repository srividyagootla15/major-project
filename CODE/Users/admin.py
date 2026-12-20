from django.contrib import admin

# Register your models here.
from django.contrib import admin
from .models import ScanResult, Vulnerability


class VulnerabilityInline(admin.TabularInline):
    model = Vulnerability
    extra = 0
    readonly_fields = ['name', 'severity', 'owasp_category', 'cvss_score', 'affected_component']


@admin.register(ScanResult)
class ScanResultAdmin(admin.ModelAdmin):
    list_display = ['target_domain', 'status', 'risk_level', 'risk_score', 'vulnerability_count', 'created_at']
    list_filter = ['status', 'risk_level']
    search_fields = ['target_domain', 'target_url']
    inlines = [VulnerabilityInline]


@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = ['name', 'severity', 'owasp_category', 'cvss_score', 'scan']
    list_filter = ['severity', 'owasp_category']
    search_fields = ['name', 'scan__target_domain']


