"""
Main scan orchestrator — runs all 12 steps in sequence.
Adds: per-step timing (for Fig-4 charts) and attack graph generation.
"""
import json
import time
from datetime import datetime, timezone

from .fingerprint import fingerprint_website
from .rules import run_rule_checks, calculate_risk_score
from .rag_module import rag_matcher
from .llm_analysis import analyze_with_gemini
from .models import ScanResult, Vulnerability


SEV_COLOUR = {
    'CRITICAL': '#ff4757',
    'HIGH':     '#ff7043',
    'MEDIUM':   '#ffd600',
    'LOW':      '#00d4aa',
}


def _build_attack_graph(vulnerabilities, scan_data):
    """Build attack graph nodes + edges for D3 force-layout."""
    nodes, edges = [], []
    nodes.append({"id":"attacker","label":"Attacker","type":"actor","colour":"#8b949e"})
    nodes.append({"id":"recon","label":"Reconnaissance","type":"phase","colour":"#4fc3f7"})
    nodes.append({"id":"exploit","label":"Exploitation","type":"phase","colour":"#ff7043"})
    nodes.append({"id":"impact","label":"Impact","type":"impact","colour":"#ff4757"})
    edges.append({"source":"attacker","target":"recon","label":"scans target"})
    edges.append({"source":"exploit","target":"impact","label":"achieves"})

    for t in scan_data.get("technologies", [])[:4]:
        nid = f"tech_{t.lower().replace(' ','_')}"
        nodes.append({"id":nid,"label":t,"type":"tech","colour":"#534AB7"})
        edges.append({"source":"recon","target":nid,"label":"identifies"})

    for p in scan_data.get("open_ports", [])[:4]:
        nid = f"port_{p['port']}"
        nodes.append({"id":nid,"label":f"Port {p['port']}","type":"port","colour":"#0F6E56"})
        edges.append({"source":"recon","target":nid,"label":"probes"})

    for v in vulnerabilities:
        vid = f"vuln_{v['name'].replace(' ','_').lower()[:20]}"
        nodes.append({"id":vid,"label":v['name'],"type":"vulnerability",
                      "colour":SEV_COLOUR.get(v['severity'],'#8b949e'),
                      "severity":v['severity'],"cvss":v.get('cvss',0),"owasp":v.get('owasp','')})
        edges.append({"source":"recon","target":vid,"label":"discovers"})
        edges.append({"source":vid,"target":"exploit","label":"enables"})

    sevs = [v['severity'] for v in vulnerabilities]
    if 'CRITICAL' in sevs: impact_label = "Full System Compromise"
    elif 'HIGH' in sevs:   impact_label = "Data Breach / Privilege Escalation"
    elif 'MEDIUM' in sevs: impact_label = "Information Disclosure"
    else:                  impact_label = "Minor Information Leakage"
    nodes[3]["label"] = impact_label
    return {"nodes":nodes,"edges":edges}


def run_full_scan(scan_id):
    try:
        scan = ScanResult.objects.get(id=scan_id)
    except ScanResult.DoesNotExist:
        return

    scan.status = 'scanning'
    scan.save(update_fields=['status'])
    scan_start = time.time()

    try:
        fp_start = time.time()
        scan_data, page_content = fingerprint_website(scan.target_url)
        scan.fingerprint_duration = round(time.time() - fp_start, 3)
        scan.open_ports   = json.dumps(scan_data.get('open_ports', []))
        scan.services     = json.dumps(scan_data.get('services', {}))
        scan.headers      = json.dumps(scan_data.get('headers', {}))
        scan.technologies = json.dumps(scan_data.get('technologies', []))
        scan.endpoints    = json.dumps(scan_data.get('endpoints', [])[:15])
        scan.save(update_fields=['open_ports','services','headers','technologies','endpoints','fingerprint_duration'])

        rule_vulns = run_rule_checks(scan_data, page_content)

        rag_start = time.time()
        rag_matcher.initialize()
        rag_matches = rag_matcher.find_similar_vulnerabilities(scan_data, rule_vulns)
        scan.rag_duration = round(time.time() - rag_start, 3)
        scan.save(update_fields=['rag_duration'])

        llm_start = time.time()
        llm_result = analyze_with_gemini(scan_data, rule_vulns, rag_matches)
        scan.llm_duration = round(time.time() - llm_start, 3)
        scan.attack_path = llm_result.get('attack_path', '')
        scan.executive_summary = llm_result.get('executive_summary', '')
        scan.save(update_fields=['attack_path','executive_summary','llm_duration'])

        risk_score, risk_level = calculate_risk_score(rule_vulns)
        scan.risk_score = risk_score
        scan.risk_level = risk_level

        ag = _build_attack_graph(rule_vulns, scan_data)
        scan.attack_graph = json.dumps(ag)

        Vulnerability.objects.filter(scan=scan).delete()
        for v in rule_vulns:
            Vulnerability.objects.create(
                scan=scan, name=v['name'], severity=v['severity'],
                owasp_category=v['owasp'], description=v['description'],
                evidence=v.get('evidence',''), fix_suggestion=v['fix'],
                cvss_score=v.get('cvss',0.0), affected_component=v.get('affected_component',''),
            )

        scan.scan_duration = round(time.time() - scan_start, 3)
        scan.status = 'completed'
        scan.completed_at = datetime.now(timezone.utc)
        scan.save()

    except Exception as e:
        scan.status = 'failed'
        scan.error_message = str(e)[:1000]
        scan.save(update_fields=['status','error_message'])
        raise


