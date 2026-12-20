"""
Steps 6 & 7: LLM Analysis via Google Gemini
Generates vulnerability explanations, attack paths, and fix suggestions.
"""
import json
from django.conf import settings

try:
    import google.generativeai as genai
    HAS_GEMINI = True
except ImportError:
    HAS_GEMINI = False


OWASP_MAP = {
    'A01': 'Broken Access Control',
    'A02': 'Cryptographic Failures',
    'A03': 'Injection',
    'A04': 'Insecure Design',
    'A05': 'Security Misconfiguration',
    'A06': 'Vulnerable and Outdated Components',
    'A07': 'Identification and Authentication Failures',
    'A08': 'Software and Data Integrity Failures',
    'A09': 'Security Logging and Monitoring Failures',
    'A10': 'Server-Side Request Forgery (SSRF)',
}


def get_gemini_client():
    """Initialize Gemini client."""
    if not HAS_GEMINI:
        return None
    api_key = getattr(settings, 'GEMINI_API_KEY', None)
    if not api_key or api_key == 'YOUR_GEMINI_API_KEY_HERE':
        return None
    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-1.5-flash')
        return model
    except Exception:
        return None


def build_analysis_prompt(scan_data, vulnerabilities, rag_matches):
    """Build the prompt for Gemini."""
    vuln_list = '\n'.join([
        f"- [{v['severity']}] {v['name']} (OWASP {v['owasp']}): {v['description']}"
        for v in vulnerabilities
    ])

    rag_context = '\n'.join([
        f"- {m['title']} (similarity: {m['similarity_score']:.2f}): {m['description']}"
        for m in rag_matches[:5]
    ]) or "No additional RAG context found."

    technologies = ', '.join(scan_data.get('technologies', [])) or 'Unknown'
    open_ports = ', '.join(str(p['port']) for p in scan_data.get('open_ports', [])) or 'None detected'

    prompt = f"""You are a senior cybersecurity expert analyzing a web application vulnerability scan report.

SCAN TARGET: {scan_data.get('domain', 'Unknown')}
TECHNOLOGIES: {technologies}
OPEN PORTS: {open_ports}
SERVER: {scan_data.get('server_info', {}).get('server', 'Unknown')}

DETECTED VULNERABILITIES:
{vuln_list}

ADDITIONAL CONTEXT FROM RAG KNOWLEDGE BASE:
{rag_context}

Provide a JSON response with EXACTLY this structure (no markdown, just raw JSON):
{{
  "executive_summary": "3-4 sentence executive summary of the security posture for non-technical stakeholders",
  "attack_path": "Step-by-step most likely attack chain, e.g.: Attacker discovers exposed admin → Tests default credentials → Gains admin access → Exploits SQL injection → Extracts full database",
  "critical_findings": ["finding1", "finding2"],
  "immediate_actions": ["action1", "action2", "action3"],
  "overall_assessment": "One of: CRITICAL / HIGH / MEDIUM / LOW risk"
}}

Be specific, actionable, and focus on the actual findings above."""

    return prompt


def analyze_with_gemini(scan_data, vulnerabilities, rag_matches):
    """
    Call Gemini API and get structured analysis.
    Returns dict with executive_summary, attack_path, etc.
    """
    client = get_gemini_client()

    if not client:
        return _generate_fallback_analysis(scan_data, vulnerabilities)

    prompt = build_analysis_prompt(scan_data, vulnerabilities, rag_matches)

    try:
        response = client.generate_content(
            prompt,
            generation_config={
                'temperature': 0.3,
                'max_output_tokens': 1024,
            }
        )
        text = response.text.strip()

        # Clean up potential markdown wrapping
        if text.startswith('```'):
            lines = text.split('\n')
            text = '\n'.join(lines[1:-1] if lines[-1] == '```' else lines[1:])

        result = json.loads(text)
        return result

    except json.JSONDecodeError:
        # Try to extract JSON from response
        try:
            import re
            json_match = re.search(r'\{.*\}', text, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())
        except Exception:
            pass
        return _generate_fallback_analysis(scan_data, vulnerabilities)
    except Exception:
        return _generate_fallback_analysis(scan_data, vulnerabilities)


def _generate_fallback_analysis(scan_data, vulnerabilities):
    """Fallback analysis when Gemini is unavailable."""
    domain = scan_data.get('domain', 'the target')
    critical = [v for v in vulnerabilities if v['severity'] == 'CRITICAL']
    high = [v for v in vulnerabilities if v['severity'] == 'HIGH']

    vuln_names = [v['name'] for v in vulnerabilities[:3]]
    names_str = ', '.join(vuln_names) if vuln_names else 'several issues'

    # Build attack path from severity order
    path_steps = []
    for v in sorted(vulnerabilities, key=lambda x: {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}.get(x['severity'], 4)):
        path_steps.append(v['name'])
        if len(path_steps) >= 4:
            break

    if path_steps:
        attack_path = ' → '.join(path_steps) + ' → Full System Compromise'
    else:
        attack_path = 'No significant attack path identified with current findings.'

    if critical:
        overall = 'CRITICAL'
    elif high:
        overall = 'HIGH'
    elif vulnerabilities:
        overall = 'MEDIUM'
    else:
        overall = 'LOW'

    return {
        'executive_summary': (
            f"Security scan of {domain} identified {len(vulnerabilities)} vulnerabilities including {names_str}. "
            f"The overall risk level is {overall}. "
            f"{'Immediate remediation required for critical findings.' if critical else 'Prompt attention recommended.'} "
            f"A comprehensive security review and penetration test is advised."
        ),
        'attack_path': attack_path,
        'critical_findings': [v['name'] for v in (critical + high)[:4]],
        'immediate_actions': [v['fix'][:100] + '...' for v in vulnerabilities[:3]],
        'overall_assessment': overall,
    }


def generate_vuln_detail(vuln_name, context=''):
    """Generate detailed explanation for a single vulnerability."""
    client = get_gemini_client()
    if not client:
        return None

    prompt = f"""Explain the security vulnerability "{vuln_name}" in 2-3 sentences.
Context: {context}
Be technical but concise. Focus on real-world impact."""

    try:
        response = client.generate_content(prompt)
        return response.text.strip()
    except Exception:
        return None


