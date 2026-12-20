"""
Step 4: Rule-based Vulnerability Detection
Checks for common vulnerabilities using heuristics and patterns.
"""

VULNERABILITY_RULES = [
    # --- Injection ---
    {
        'name': 'SQL Injection Risk',
        'severity': 'HIGH',
        'owasp': 'A03',
        'cvss': 8.5,
        'check': 'sql_injection',
        'description': 'Input fields detected that may be vulnerable to SQL injection attacks.',
        'fix': 'Use parameterized queries and prepared statements. Never concatenate user input into SQL strings. Use an ORM like Django ORM which handles this automatically.',
        'evidence_keys': ['has_forms', 'technologies'],
    },
    # --- Weak Auth ---
    {
        'name': 'Weak Authentication Endpoint',
        'severity': 'HIGH',
        'owasp': 'A07',
        'cvss': 7.8,
        'check': 'weak_auth',
        'description': 'Login page found without evidence of brute-force protection, CAPTCHA, or rate limiting.',
        'fix': 'Implement account lockout after failed attempts, add CAPTCHA, enforce strong password policies, and use MFA.',
        'evidence_keys': ['has_login'],
    },
    # --- Missing Security Headers ---
    {
        'name': 'Missing Security Headers',
        'severity': 'MEDIUM',
        'owasp': 'A05',
        'cvss': 5.3,
        'check': 'missing_headers',
        'description': 'Critical HTTP security headers are absent, leaving the application exposed to XSS, clickjacking, and MIME-sniffing attacks.',
        'fix': 'Add Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.',
        'evidence_keys': ['missing_headers'],
    },
    # --- Open Sensitive Ports ---
    {
        'name': 'Sensitive Ports Exposed',
        'severity': 'HIGH',
        'owasp': 'A05',
        'cvss': 7.5,
        'check': 'open_sensitive_ports',
        'description': 'Database or administrative ports are publicly accessible from the internet.',
        'fix': 'Close or firewall ports 3306 (MySQL), 5432 (PostgreSQL), 6379 (Redis), 27017 (MongoDB), 22 (SSH) from public access.',
        'evidence_keys': ['open_ports'],
    },
    # --- HTTP (no HTTPS) ---
    {
        'name': 'Unencrypted HTTP Traffic',
        'severity': 'HIGH',
        'owasp': 'A02',
        'cvss': 7.4,
        'check': 'no_https',
        'description': 'Website is accessible over unencrypted HTTP, exposing user data to interception.',
        'fix': 'Force HTTPS using a valid SSL/TLS certificate. Redirect all HTTP traffic to HTTPS. Set HSTS header.',
        'evidence_keys': ['url', 'open_ports'],
    },
    # --- Admin panel exposed ---
    {
        'name': 'Admin Panel Publicly Exposed',
        'severity': 'CRITICAL',
        'owasp': 'A01',
        'cvss': 9.1,
        'check': 'exposed_admin',
        'description': 'Administrative interface is accessible without IP restriction.',
        'fix': 'Restrict admin panel access by IP whitelist, use VPN, or move admin to a non-standard path.',
        'evidence_keys': ['endpoints'],
    },
    # --- Directory listing ---
    {
        'name': 'Directory Listing Enabled',
        'severity': 'MEDIUM',
        'owasp': 'A05',
        'cvss': 5.0,
        'check': 'directory_listing',
        'description': 'Web server may expose directory contents, revealing file structure and sensitive files.',
        'fix': 'Disable directory listing in server configuration (Options -Indexes in Apache, autoindex off in Nginx).',
        'evidence_keys': ['page_content'],
    },
    # --- Outdated server ---
    {
        'name': 'Server Version Disclosure',
        'severity': 'LOW',
        'owasp': 'A05',
        'cvss': 3.1,
        'check': 'server_disclosure',
        'description': 'Server is disclosing its version in HTTP headers, aiding attackers in identifying vulnerabilities.',
        'fix': 'Configure server to suppress version information (ServerTokens Prod in Apache, server_tokens off in Nginx).',
        'evidence_keys': ['server_info'],
    },
    # --- XSS risk ---
    {
        'name': 'Cross-Site Scripting (XSS) Risk',
        'severity': 'HIGH',
        'owasp': 'A03',
        'cvss': 7.2,
        'check': 'xss_risk',
        'description': 'Input fields without CSP headers create XSS attack surface.',
        'fix': 'Implement strict Content-Security-Policy, use template auto-escaping, sanitize all user input.',
        'evidence_keys': ['has_forms', 'missing_headers'],
    },
    # --- Insecure cookies ---
    {
        'name': 'Insecure Cookie Configuration',
        'severity': 'MEDIUM',
        'owasp': 'A02',
        'cvss': 5.8,
        'check': 'insecure_cookies',
        'description': 'Session cookies detected without Secure or HttpOnly flags.',
        'fix': 'Set Secure, HttpOnly, and SameSite=Strict flags on all sensitive cookies. Use HTTPS-only sessions.',
        'evidence_keys': ['cookies'],
    },
    # --- Env/config files ---
    {
        'name': 'Sensitive Files Accessible',
        'severity': 'CRITICAL',
        'owasp': 'A05',
        'cvss': 9.8,
        'check': 'sensitive_files',
        'description': '.env, backup, or config files may be publicly accessible.',
        'fix': 'Block access to .env, .git, .htaccess, and backup files via server configuration. Never deploy config files to public directories.',
        'evidence_keys': ['endpoints'],
    },
]

SENSITIVE_PORTS = {22, 23, 3306, 5432, 6379, 27017, 1433, 9200}
ADMIN_PATHS = ['/admin', '/wp-admin', '/administrator', '/phpmyadmin', '/cpanel', '/dashboard']
SENSITIVE_FILE_PATHS = ['/.env', '/.git', '/config.php', '/backup', '/db.sql', '/wp-config.php']


def run_rule_checks(scan_data, page_content=''):
    """
    Run all rule-based checks on scan data.
    Returns list of detected vulnerability dicts.
    """
    detected = []
    open_port_numbers = {p['port'] for p in scan_data.get('open_ports', [])}
    headers = scan_data.get('headers', {})
    technologies = scan_data.get('technologies', [])
    endpoints = scan_data.get('endpoints', [])
    cookies = scan_data.get('cookies', {})
    server_info = scan_data.get('server_info', {})
    missing_headers = scan_data.get('security_headers', {}).get('missing', [])
    url = scan_data.get('url', '')

    content_lower = page_content.lower()

    # Derived flags
    has_forms = '<form' in content_lower or 'input type' in content_lower
    has_login = any(k in content_lower for k in ['login', 'sign in', 'password', 'username', 'email'])
    has_admin = any(any(p in ep for p in ADMIN_PATHS) for ep in endpoints)
    has_sensitive_files = any(any(sf in ep for sf in SENSITIVE_FILE_PATHS) for ep in endpoints)
    has_directory_listing = 'index of /' in content_lower or 'parent directory' in content_lower
    uses_http = url.startswith('http://') and 80 in open_port_numbers and 443 not in open_port_numbers

    for rule in VULNERABILITY_RULES:
        check = rule['check']
        evidence = ''
        triggered = False

        if check == 'sql_injection' and has_forms:
            triggered = True
            evidence = f"Forms detected on page. Technologies: {', '.join(technologies) or 'Unknown'}"

        elif check == 'weak_auth' and has_login:
            triggered = True
            evidence = "Login/authentication form detected without visible CAPTCHA or rate limiting indicators."

        elif check == 'missing_headers' and len(missing_headers) >= 3:
            triggered = True
            evidence = f"Missing headers: {', '.join(missing_headers[:5])}"

        elif check == 'open_sensitive_ports':
            exposed = open_port_numbers & SENSITIVE_PORTS
            if exposed:
                triggered = True
                evidence = f"Sensitive ports open: {', '.join(str(p) for p in exposed)}"

        elif check == 'no_https' and uses_http:
            triggered = True
            evidence = f"Site accessible on HTTP port 80, HTTPS (443) not detected in scan."

        elif check == 'exposed_admin' and has_admin:
            triggered = True
            matching = [ep for ep in endpoints if any(p in ep for p in ADMIN_PATHS)]
            evidence = f"Admin paths found: {', '.join(matching[:3])}"

        elif check == 'directory_listing' and has_directory_listing:
            triggered = True
            evidence = "Page content contains 'Index of /' or 'Parent Directory' patterns."

        elif check == 'server_disclosure' and server_info:
            triggered = True
            evidence = f"Server header value: {server_info.get('server', '')} {server_info.get('powered_by', '')}"

        elif check == 'xss_risk' and has_forms and 'Content-Security-Policy' in missing_headers:
            triggered = True
            evidence = "Input forms present and Content-Security-Policy header is missing."

        elif check == 'insecure_cookies' and cookies:
            triggered = True
            evidence = f"Cookies without security flags: {', '.join(list(cookies.keys())[:5])}"

        elif check == 'sensitive_files' and has_sensitive_files:
            triggered = True
            matching = [ep for ep in endpoints if any(sf in ep for sf in SENSITIVE_FILE_PATHS)]
            evidence = f"Sensitive paths in scope: {', '.join(matching[:3])}"

        if triggered:
            detected.append({
                'name': rule['name'],
                'severity': rule['severity'],
                'owasp': rule['owasp'],
                'cvss': rule['cvss'],
                'description': rule['description'],
                'fix': rule['fix'],
                'evidence': evidence,
                'affected_component': _get_affected_component(check, scan_data),
            })

    return detected


def _get_affected_component(check, scan_data):
    mapping = {
        'sql_injection': 'Web Forms / Input Fields',
        'weak_auth': 'Authentication System',
        'missing_headers': 'HTTP Server Configuration',
        'open_sensitive_ports': f"Ports: {', '.join(str(p['port']) for p in scan_data.get('open_ports', []))}",
        'no_https': 'Transport Layer',
        'exposed_admin': 'Admin Interface',
        'directory_listing': 'Web Server',
        'server_disclosure': f"Server: {scan_data.get('server_info', {}).get('server', 'Unknown')}",
        'xss_risk': 'Client-Side Scripts / Forms',
        'insecure_cookies': 'Session Management',
        'sensitive_files': 'File System / Web Root',
    }
    return mapping.get(check, 'Web Application')


def calculate_risk_score(vulnerabilities):
    """Calculate overall risk score 0-100."""
    if not vulnerabilities:
        return 0, 'LOW'

    severity_weights = {'CRITICAL': 25, 'HIGH': 15, 'MEDIUM': 8, 'LOW': 3}
    raw_score = sum(severity_weights.get(v['severity'], 0) for v in vulnerabilities)
    score = min(100, raw_score)

    if score >= 75:
        level = 'CRITICAL'
    elif score >= 50:
        level = 'HIGH'
    elif score >= 25:
        level = 'MEDIUM'
    else:
        level = 'LOW'

    return score, level


