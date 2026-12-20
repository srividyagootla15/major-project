"""
Step 2 & 3: Website Fingerprinting + Preprocessing
Collects ports, services, headers, technologies, endpoints
"""
import socket
import json
import re
import urllib.parse
from urllib.parse import urljoin, urlparse

try:
    import requests
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
except ImportError:
    requests = None

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 8888, 9200, 27017]

TECH_SIGNATURES = {
    'WordPress': ['wp-content', 'wp-includes', 'wordpress'],
    'Drupal': ['drupal', 'sites/default'],
    'Joomla': ['joomla', 'components/com_'],
    'Django': ['csrfmiddlewaretoken', 'django'],
    'Laravel': ['laravel_session', 'XSRF-TOKEN'],
    'React': ['react', '__react'],
    'Angular': ['ng-version', 'angular'],
    'Vue.js': ['vue', '__vue'],
    'jQuery': ['jquery'],
    'Bootstrap': ['bootstrap'],
    'Apache': ['Apache'],
    'Nginx': ['nginx'],
    'PHP': ['php', 'PHPSESSID', 'X-Powered-By: PHP'],
    'ASP.NET': ['ASP.NET', '__VIEWSTATE', '__RequestVerificationToken'],
    'Node.js': ['X-Powered-By: Express'],
    'Cloudflare': ['cf-ray', 'cloudflare'],
}

SECURITY_HEADERS = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
    'X-XSS-Protection',
]


def resolve_domain(url):
    """Extract and resolve domain from URL."""
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    domain = domain.split(':')[0]
    try:
        ip = socket.gethostbyname(domain)
        return domain, ip
    except Exception:
        return domain, None


def scan_ports(host, ports=None, timeout=1.0):
    """Fast TCP port scanner."""
    if ports is None:
        ports = COMMON_PORTS
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            if result == 0:
                try:
                    service = socket.getservbyport(port)
                except Exception:
                    service = 'unknown'
                open_ports.append({'port': port, 'service': service, 'state': 'open'})
            sock.close()
        except Exception:
            pass
    return open_ports


def fetch_http_info(url, timeout=10):
    """Fetch HTTP headers, page content, technologies."""
    if requests is None:
        return {}, '', {}

    headers_data = {}
    page_content = ''
    cookies_data = {}

    for scheme in ['https', 'http']:
        try:
            if not url.startswith('http'):
                target = f"{scheme}://{url}"
            else:
                target = url

            resp = requests.get(
                target,
                timeout=timeout,
                verify=False,
                allow_redirects=True,
                headers={'User-Agent': 'Mozilla/5.0 (compatible; VulnScanPro/1.0)'}
            )
            headers_data = dict(resp.headers)
            page_content = resp.text[:50000]
            cookies_data = {k: v for k, v in resp.cookies.items()}
            break
        except Exception:
            continue

    return headers_data, page_content, cookies_data


def detect_technologies(headers, page_content, cookies):
    """Detect web technologies from headers and page content."""
    detected = []
    combined = page_content.lower() + ' '.join(f"{k}: {v}" for k, v in headers.items()).lower()
    combined += ' '.join(cookies.keys()).lower()

    for tech, signatures in TECH_SIGNATURES.items():
        for sig in signatures:
            if sig.lower() in combined:
                if tech not in detected:
                    detected.append(tech)
                break

    return detected


def check_security_headers(headers):
    """Check which security headers are present/missing."""
    present = []
    missing = []
    for header in SECURITY_HEADERS:
        if header.lower() in {k.lower() for k in headers.keys()}:
            present.append(header)
        else:
            missing.append(header)
    return {'present': present, 'missing': missing}


def discover_endpoints(url, page_content, max_endpoints=20):
    """Discover URLs/endpoints from page content."""
    if BeautifulSoup is None:
        return []

    endpoints = set()
    base_parsed = urlparse(url if url.startswith('http') else f'http://{url}')
    base = f"{base_parsed.scheme}://{base_parsed.netloc}"

    try:
        soup = BeautifulSoup(page_content, 'html.parser')

        # Links
        for tag in soup.find_all(['a', 'form', 'script', 'link'], href=True):
            href = tag.get('href', '') or tag.get('src', '') or tag.get('action', '')
            if href and not href.startswith(('javascript:', 'mailto:', '#', 'tel:')):
                full = urljoin(base, href)
                if base_parsed.netloc in full:
                    endpoints.add(full)

        for tag in soup.find_all('form'):
            action = tag.get('action', '')
            if action:
                endpoints.add(urljoin(base, action))

    except Exception:
        pass

    # Common paths
    common_paths = ['/admin', '/login', '/wp-admin', '/api', '/api/v1',
                    '/dashboard', '/user', '/register', '/phpmyadmin',
                    '/config', '/.env', '/backup', '/test']
    for path in common_paths:
        endpoints.add(base + path)

    return list(endpoints)[:max_endpoints]


def fingerprint_website(url):
    """
    Main fingerprinting function — runs all Steps 2 & 3.
    Returns structured scan data dict.
    """
    # Normalize URL
    if not url.startswith('http'):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path.split('/')[0]
    ip = None

    try:
        ip = socket.gethostbyname(domain.split(':')[0])
    except Exception:
        pass

    result = {
        'url': url,
        'domain': domain,
        'ip': ip,
        'open_ports': [],
        'services': {},
        'headers': {},
        'technologies': [],
        'endpoints': [],
        'security_headers': {'present': [], 'missing': []},
        'cookies': {},
        'server_info': {},
    }

    # Port scan
    host = ip or domain.split(':')[0]
    result['open_ports'] = scan_ports(host, timeout=0.8)

    # Services from ports
    for p in result['open_ports']:
        result['services'][str(p['port'])] = p['service']

    # HTTP info
    headers, page_content, cookies = fetch_http_info(url)
    result['headers'] = headers
    result['cookies'] = cookies

    # Server info
    if 'Server' in headers:
        result['server_info']['server'] = headers['Server']
    if 'X-Powered-By' in headers:
        result['server_info']['powered_by'] = headers['X-Powered-By']

    # Technologies
    result['technologies'] = detect_technologies(headers, page_content, cookies)

    # Security headers
    result['security_headers'] = check_security_headers(headers)

    # Endpoints
    result['endpoints'] = discover_endpoints(url, page_content)

    return result, page_content


