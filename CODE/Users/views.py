import json
import threading
import urllib.request
from urllib.parse import urlparse

from django.shortcuts import render, redirect, get_object_or_404
from django.http import JsonResponse
from django.views.decorators.http import require_POST, require_GET
from django.views.decorators.csrf import csrf_exempt
from django.utils import timezone

from .models import ScanResult, Vulnerability
from .scanner import run_full_scan


def index(request):
    user_id = request.session.get('user_id')
    if user_id:
        recent_scans = ScanResult.objects.filter(user_id=user_id)[:10]
        stats = {
            'total_scans': ScanResult.objects.filter(user_id=user_id).count(),
            'completed': ScanResult.objects.filter(user_id=user_id, status='completed').count(),
            'high_risk': ScanResult.objects.filter(user_id=user_id, risk_level__in=['HIGH', 'CRITICAL']).count(),
            'total_vulns': Vulnerability.objects.filter(scan__user_id=user_id).count(),
        }
    else:
        recent_scans = ScanResult.objects.none()
        stats = {'total_scans': 0, 'completed': 0, 'high_risk': 0, 'total_vulns': 0}
    return render(request, 'users/index.html', {'recent_scans': recent_scans, 'stats': stats})

@require_POST
def start_scan(request):

    # 🔥 GET USER FROM SESSION
    user_id = request.session.get('user_id')

    if not user_id:
        return JsonResponse({'error': 'User not logged in'}, status=401)

    url = request.POST.get('url', '').strip()

    if not url:
        return JsonResponse({'error': 'URL is required'}, status=400)

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path.split('/')[0]

    if not domain:
        return JsonResponse({'error': 'Invalid URL'}, status=400)

    # 🔥 FIX: attach user_id here
    scan = ScanResult.objects.create(
        user_id=user_id,   # ✅ THIS FIXES EVERYTHING
        target_url=url,
        target_domain=domain,
        status='pending'
    )

    thread = threading.Thread(
        target=run_full_scan,
        args=(scan.id,),
        daemon=True
    )
    thread.start()

    return JsonResponse({'scan_id': scan.id, 'status': 'pending'})


@require_GET
def scan_status(request, scan_id):
    scan = get_object_or_404(ScanResult, id=scan_id)
    return JsonResponse({
        'status': scan.status,
        'risk_score': scan.risk_score,
        'risk_level': scan.risk_level,
        'vuln_count': scan.vulnerability_count(),
        'error': scan.error_message if scan.status == 'failed' else '',
    })


def scan_report(request, scan_id):
    scan = get_object_or_404(ScanResult, id=scan_id)
    vulnerabilities = scan.vulnerabilities.all()

    severity_counts = {
        'CRITICAL': vulnerabilities.filter(severity='CRITICAL').count(),
        'HIGH': vulnerabilities.filter(severity='HIGH').count(),
        'MEDIUM': vulnerabilities.filter(severity='MEDIUM').count(),
        'LOW': vulnerabilities.filter(severity='LOW').count(),
    }

    owasp_counts = {}
    for v in vulnerabilities:
        owasp_counts[v.owasp_category] = owasp_counts.get(v.owasp_category, 0) + 1

    owasp_display = {
        'A01': 'Broken Access Control', 'A02': 'Cryptographic Failures',
        'A03': 'Injection', 'A04': 'Insecure Design',
        'A05': 'Security Misconfiguration', 'A06': 'Vulnerable Components',
        'A07': 'Auth Failures', 'A08': 'Data Integrity Failures',
        'A09': 'Logging Failures', 'A10': 'SSRF', 'UNKNOWN': 'Other',
    }

    # Heatmap data: vuln name → count (for Fig-5 equivalent)
    heatmap_data = {}
    for v in vulnerabilities:
        heatmap_data[v.name] = heatmap_data.get(v.name, 0) + 1

    # Timing data for Fig-4 equivalent
    timing_data = {
        'fingerprint': scan.fingerprint_duration,
        'rag': scan.rag_duration,
        'llm': scan.llm_duration,
        'total': scan.scan_duration,
    }

    return render(request, 'users/report.html', {
        'scan': scan,
        'vulnerabilities': vulnerabilities,
        'severity_counts': json.dumps(severity_counts),
        'owasp_counts': json.dumps({owasp_display.get(k, k): v for k, v in owasp_counts.items()}),
        'heatmap_data': json.dumps(heatmap_data),
        'timing_data': json.dumps(timing_data),
        'attack_graph_data': scan.attack_graph or '{}',
        'technologies': scan.get_technologies(),
        'open_ports': scan.get_open_ports(),
        'endpoints': scan.get_endpoints()[:10],
        'missing_headers': json.loads(scan.headers or '{}'),
    })


def user_history(request):
    user_id = request.session.get('user_id')

    if not user_id:
        return redirect('user_login')

    scans = ScanResult.objects.filter(user_id=user_id).order_by('-created_at')

    # Pre-compute stats (can't filter querysets in templates)
    stats = {
        'total':     scans.count(),
        'completed': scans.filter(status='completed').count(),
        'critical':  scans.filter(risk_level='CRITICAL').count(),
        'high':      scans.filter(risk_level='HIGH').count(),
        'latest':    scans.first(),
    }

    return render(request, 'users/user_history.html', {'scans': scans, 'stats': stats})


def delete_scan(request, scan_id):
    scan = get_object_or_404(ScanResult, id=scan_id)
    scan.delete()
    return redirect('user_history')


# ── Evaluation Module ─────────────────────────────────────────────────────────
def evaluation_page(request):
    """Render the evaluation dashboard page."""
    return render(request, 'users/evaluation.html')


def run_evaluation_api(request):
    """Run the 90-sample evaluation and return JSON results."""
    from .evaluation import run_evaluation
    try:
        results = run_evaluation()
        return JsonResponse({'status': 'ok', 'data': results})
    except Exception as e:
        return JsonResponse({'status': 'error', 'message': str(e)}, status=500)


def uhome(request):
    return render(request, 'users/home.html')


from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages


# ═══════════════════════════════════════════════════════════
#  VIEW 1 — HOME
# ═══════════════════════════════════════════════════════════
def home(request):
    return render(request, 'home.html')


# ═══════════════════════════════════════════════════════════
#  VIEW 2 — USER LOGIN
# ═══════════════════════════════════════════════════════════
def user_login(request):
    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '').strip()

        print("Entered:", username, password)

        user = Register.objects.filter(username=username, password=password).first()

        if user:
            if user.status == "activated":

                request.session['user_id'] = user.id
                request.session['username'] = user.username

                return redirect('uhome')

            else:
                messages.error(request, 'Your account is not activated.')
        else:
            messages.error(request, 'Invalid username or password.')

    return render(request, 'userlogin.html')



# ═══════════════════════════════════════════════════════════
#  VIEW 4 — REGISTER
# ═══════════════════════════════════════════════════════════
from django.shortcuts import render, redirect
from django.contrib import messages
from .models import Register


def register(request):
    if request.method == 'POST':
        username  = request.POST.get('username', '').strip()
        email     = request.POST.get('email', '').strip()
        password1 = request.POST.get('password1', '')
        password2 = request.POST.get('password2', '')
        mobile    = request.POST.get('mobile', '').strip()
        address   = request.POST.get('address', '').strip()

        # ── Validation ───────────────────────────────────
        if not all([username, email, password1, password2, mobile]):
            messages.error(request, 'Please fill in all required fields.')
            return render(request, 'registration.html', {'form_data': request.POST})

        if password1 != password2:
            messages.error(request, 'Passwords do not match.')
            return render(request, 'registration.html', {'form_data': request.POST})

        if len(password1) < 6:
            messages.error(request, 'Password must be at least 6 characters.')
            return render(request, 'registration.html', {'form_data': request.POST})

        if Register.objects.filter(username=username).exists():
            messages.error(request, 'Username already taken.')
            return render(request, 'registration.html', {'form_data': request.POST})

        if Register.objects.filter(email=email).exists():
            messages.error(request, 'Email already registered.')
            return render(request, 'registration.html', {'form_data': request.POST})

        # ── Save ─────────────────────────────────────────
        Register.objects.create(
            username  = username,
            email     = email,
            password  = password1,   # plain text — hash if needed
            mobile    = mobile,
            address   = address,
        )

        messages.success(request, 'Account created successfully! Please log in.')
        return redirect('user_login')

    return render(request, 'registration.html')


# ═══════════════════════════════════════════════════════════
#  VIEW 5 — LOGOUT
# ═══════════════════════════════════════════════════════════
def user_logout(request):
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('user_login')

def admin_login(request):
    return render(request, 'adminLogin.html', {})


# ═══════════════════════════════════════════════════════════
#  CHATBOT API  — Gemini AI  (secure: key stays on server)
# ═══════════════════════════════════════════════════════════
@csrf_exempt
@require_POST
def chatbot_api(request):
    from django.conf import settings

    api_key = getattr(settings, 'GEMINI_API_KEY', '')
    if api_key == 'YOUR_API_KEY_HERE':
        return JsonResponse({'error': 'Gemini API key not configured in settings.py'}, status=500)

    try:
        body      = json.loads(request.body)
        question  = body.get('question', '').strip()
        scan_id   = body.get('scan_id')
    except Exception:
        return JsonResponse({'error': 'Invalid request body'}, status=400)

    if not question:
        return JsonResponse({'error': 'Question is empty'}, status=400)

    # Build context from the scan
    context_lines = []
    if scan_id:
        try:
            scan  = ScanResult.objects.get(id=scan_id)
            vulns = scan.vulnerabilities.all()[:10]
            context_lines.append(f"Target: {scan.target_url}")
            context_lines.append(f"Risk Level: {scan.risk_level} (Score: {scan.risk_score}/100)")
            context_lines.append(f"Total Vulnerabilities: {scan.vulnerability_count()}")
            context_lines.append(f"Executive Summary: {scan.executive_summary[:400] if scan.executive_summary else 'N/A'}")
            if vulns:
                context_lines.append("\nTop Vulnerabilities Found:")
                for v in vulns:
                    context_lines.append(f"  - [{v.severity}] {v.name} (OWASP {v.owasp_category}, CVSS {v.cvss_score}): {v.description[:150]}")
        except ScanResult.DoesNotExist:
            pass

    scan_context = '\n'.join(context_lines) if context_lines else 'No scan context available.'

    system_prompt = (
        "You are CyberBot 🤖, an expert cybersecurity assistant integrated into a Network Intrusion Detection System. "
        "You help users understand their vulnerability scan results, explain security concepts, "
        "suggest remediation steps, and answer cybersecurity questions clearly and concisely. "
        "Be friendly, use plain language, and keep answers short (3-5 sentences max unless asked for detail)."
    )

    full_prompt = (
        f"{system_prompt}\n\n"
        f"=== CURRENT SCAN CONTEXT ===\n{scan_context}\n\n"
        f"=== USER QUESTION ===\n{question}"
    )

    # Call Gemini REST API
    gemini_url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.5-flash:generateContent?key={api_key}"
    )
    payload = json.dumps({
        "contents": [{"parts": [{"text": full_prompt}]}],
        "generationConfig": {"temperature": 0.7, "maxOutputTokens": 512}
    }).encode('utf-8')

    try:
        req = urllib.request.Request(
            gemini_url,
            data=payload,
            headers={'Content-Type': 'application/json'},
            method='POST'
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode('utf-8'))
        answer = data['candidates'][0]['content']['parts'][0]['text']
        return JsonResponse({'answer': answer})
    except Exception as e:
        return JsonResponse({'error': f'Gemini API error: {str(e)}'}, status=500)


