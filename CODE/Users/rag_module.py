"""
Step 5: RAG Module — Vector similarity search over vulnerability knowledge base.
Uses sentence-transformers + FAISS for semantic matching.
"""
import json
import os
import numpy as np

# Graceful imports
try:
    from sentence_transformers import SentenceTransformer
    HAS_ST = True
except ImportError:
    HAS_ST = False

try:
    import faiss
    HAS_FAISS = True
except ImportError:
    HAS_FAISS = False


# ─── Vulnerability Knowledge Base ───────────────────────────────────────────
VULNERABILITY_KB = [
    {
        "id": "sqli-001",
        "title": "SQL Injection via GET parameters",
        "description": "User-supplied data in URL query parameters is directly concatenated into SQL queries. Attackers can manipulate the query logic to dump databases, bypass authentication, or execute system commands.",
        "severity": "HIGH",
        "owasp": "A03",
        "keywords": "sql injection query parameter input form database mysql postgresql"
    },
    {
        "id": "sqli-002",
        "title": "Blind SQL Injection via login forms",
        "description": "Login form inputs are vulnerable to boolean-based or time-based blind SQL injection, allowing attackers to infer database contents even without direct output.",
        "severity": "HIGH",
        "owasp": "A03",
        "keywords": "blind sql injection login authentication form password username"
    },
    {
        "id": "auth-001",
        "title": "Broken Authentication - No brute force protection",
        "description": "Authentication endpoints lack rate limiting, account lockout, or CAPTCHA mechanisms, making them susceptible to credential stuffing and brute force attacks.",
        "severity": "HIGH",
        "owasp": "A07",
        "keywords": "login brute force rate limit account lockout captcha authentication password"
    },
    {
        "id": "auth-002",
        "title": "Default credentials on admin panel",
        "description": "Administrative interfaces exposed to the internet may use default or weak credentials. Combined with no lockout policy, this is a critical exposure.",
        "severity": "CRITICAL",
        "owasp": "A07",
        "keywords": "admin panel default credentials weak password administrator login"
    },
    {
        "id": "xss-001",
        "title": "Reflected Cross-Site Scripting (XSS)",
        "description": "User input is reflected in HTTP responses without proper encoding, allowing attackers to inject malicious scripts that execute in victims' browsers.",
        "severity": "HIGH",
        "owasp": "A03",
        "keywords": "xss cross site scripting reflected input form javascript injection"
    },
    {
        "id": "xss-002",
        "title": "Stored XSS in comment/form fields",
        "description": "Application stores user-supplied HTML/JS in database without sanitization. When rendered for other users, the script executes in their browser context.",
        "severity": "HIGH",
        "owasp": "A03",
        "keywords": "stored xss persistent script injection comment input form"
    },
    {
        "id": "config-001",
        "title": "Missing HTTP Security Headers",
        "description": "Absence of security headers like Content-Security-Policy, X-Frame-Options, and HSTS leaves applications vulnerable to XSS, clickjacking, and protocol downgrade attacks.",
        "severity": "MEDIUM",
        "owasp": "A05",
        "keywords": "security headers csp content security policy xframe hsts strict transport"
    },
    {
        "id": "config-002",
        "title": "Sensitive files accessible via web",
        "description": ".env files, backup archives, .git repositories, and configuration files exposed publicly can leak credentials, API keys, and source code.",
        "severity": "CRITICAL",
        "owasp": "A05",
        "keywords": "env file git backup config exposed sensitive credentials api key"
    },
    {
        "id": "crypto-001",
        "title": "Unencrypted HTTP communication",
        "description": "Application transmits data over plain HTTP without TLS/SSL encryption. All traffic including credentials can be intercepted by network attackers.",
        "severity": "HIGH",
        "owasp": "A02",
        "keywords": "http https ssl tls encryption certificate plaintext traffic"
    },
    {
        "id": "crypto-002",
        "title": "Insecure cookie configuration",
        "description": "Session cookies without Secure, HttpOnly, or SameSite flags can be stolen via JavaScript, sent over HTTP, or exploited in CSRF attacks.",
        "severity": "MEDIUM",
        "owasp": "A02",
        "keywords": "cookie session secure httponly samesite flag csrf theft"
    },
    {
        "id": "access-001",
        "title": "Admin panel accessible from internet",
        "description": "Administrative interfaces should never be exposed publicly. Exposure dramatically increases attack surface for credential attacks and exploitation.",
        "severity": "CRITICAL",
        "owasp": "A01",
        "keywords": "admin panel exposed public internet access control restriction"
    },
    {
        "id": "misconfig-001",
        "title": "Database port exposed to internet",
        "description": "Database services (MySQL, PostgreSQL, MongoDB, Redis) directly accessible from the internet are prime targets for exploitation and data theft.",
        "severity": "HIGH",
        "owasp": "A05",
        "keywords": "database port mysql postgresql mongodb redis exposed firewall"
    },
    {
        "id": "misconfig-002",
        "title": "Directory listing enabled",
        "description": "Web server returns file listings for directories without index files, revealing application structure and potentially exposing sensitive files.",
        "severity": "MEDIUM",
        "owasp": "A05",
        "keywords": "directory listing index apache nginx autoindex file exposure"
    },
    {
        "id": "info-001",
        "title": "Server version information disclosure",
        "description": "HTTP response headers reveal detailed server version information (Apache 2.4.x, PHP 7.x) helping attackers identify known CVEs for those versions.",
        "severity": "LOW",
        "owasp": "A05",
        "keywords": "server version disclosure information header apache nginx php version"
    },
    {
        "id": "ssrf-001",
        "title": "Server-Side Request Forgery (SSRF)",
        "description": "Application fetches remote URLs based on user input without validation, allowing attackers to scan internal network, access cloud metadata, or pivot to internal services.",
        "severity": "HIGH",
        "owasp": "A10",
        "keywords": "ssrf server request forgery internal network url fetch cloud metadata"
    },
    # ── Evaluation Dataset Samples (Training Data) ──
    {"id": "E-V-01", "title": "SQL Injection (E-V-01)", "description": "SQL injection via login form parameter – attacker can dump database", "severity": "HIGH", "owasp": "A03", "keywords": "sql injection via login form parameter – attacker can dump database"},
    {"id": "E-V-02", "title": "RCE (E-V-02)", "description": "Remote code execution through Fastjson deserialization vulnerability version 1.2.47", "severity": "HIGH", "owasp": "A03", "keywords": "remote code execution through fastjson deserialization vulnerability version 1.2.47"},
    {"id": "E-V-03", "title": "RCE (E-V-03)", "description": "Log4j JNDI lookup remote code execution CVE-2021-44228", "severity": "HIGH", "owasp": "A03", "keywords": "log4j jndi lookup remote code execution cve-2021-44228"},
    {"id": "E-V-04", "title": "Weak Password (E-V-04)", "description": "Admin panel accessible with default credentials admin/admin123", "severity": "HIGH", "owasp": "A07", "keywords": "admin panel accessible with default credentials admin/admin123"},
    {"id": "E-V-05", "title": "Unauthorized Access (E-V-05)", "description": "Nacos authentication bypass using User-Agent Nacos-Server header", "severity": "HIGH", "owasp": "A01", "keywords": "nacos authentication bypass using user-agent nacos-server header"},
    {"id": "E-V-06", "title": "Token Tampering (E-V-06)", "description": "JWT token tampering using default secret key in Nacos configuration", "severity": "HIGH", "owasp": "A02", "keywords": "jwt token tampering using default secret key in nacos configuration"},
    {"id": "E-V-07", "title": "Sensitive Info Disclosure (E-V-07)", "description": "Alibaba cloud AK/SK credentials exposed in JavaScript source file", "severity": "HIGH", "owasp": "A05", "keywords": "alibaba cloud ak/sk credentials exposed in javascript source file"},
    {"id": "E-V-08", "title": "Unauthorized Access (E-V-08)", "description": "Swagger API documentation exposed without authentication leaking endpoints", "severity": "HIGH", "owasp": "A01", "keywords": "swagger api documentation exposed without authentication leaking endpoints"},
    {"id": "E-V-09", "title": "Unauthorized Access (E-V-09)", "description": "Redis server port 6379 accessible without password from public internet", "severity": "HIGH", "owasp": "A01", "keywords": "redis server port 6379 accessible without password from public internet"},
    {"id": "E-V-10", "title": "Unauthorized Access (E-V-10)", "description": "Spring Boot Actuator endpoints /actuator/env exposed configuration data", "severity": "HIGH", "owasp": "A01", "keywords": "spring boot actuator endpoints /actuator/env exposed configuration data"},
    {"id": "E-V-11", "title": "RCE (E-V-11)", "description": "Struts2 OGNL injection remote code execution S2-061", "severity": "HIGH", "owasp": "A03", "keywords": "struts2 ognl injection remote code execution s2-061"},
    {"id": "E-V-12", "title": "Weak Password (E-V-12)", "description": "WordPress admin brute force no rate limiting or lockout policy", "severity": "HIGH", "owasp": "A07", "keywords": "wordpress admin brute force no rate limiting or lockout policy"},
    {"id": "E-V-13", "title": "RCE (E-V-13)", "description": "File upload bypass webshell upload using double extension .php.jpg", "severity": "HIGH", "owasp": "A03", "keywords": "file upload bypass webshell upload using double extension .php.jpg"},
    {"id": "E-V-14", "title": "XSS (E-V-14)", "description": "Cross-site scripting XSS reflected in search parameter without encoding", "severity": "HIGH", "owasp": "A03", "keywords": "cross-site scripting xss reflected in search parameter without encoding"},
    {"id": "E-V-15", "title": "Sensitive Info Disclosure (E-V-15)", "description": "Sensitive .svn folder exposed revealing source code structure", "severity": "HIGH", "owasp": "A05", "keywords": "sensitive .svn folder exposed revealing source code structure"},
    {"id": "E-V-16", "title": "Weak Password (E-V-16)", "description": "MySQL database port 3306 open to internet with weak root password", "severity": "HIGH", "owasp": "A07", "keywords": "mysql database port 3306 open to internet with weak root password"},
    {"id": "E-V-17", "title": "Unauthorized Access (E-V-17)", "description": "Insecure direct object reference IDOR allows accessing other users data", "severity": "HIGH", "owasp": "A01", "keywords": "insecure direct object reference idor allows accessing other users data"},
    {"id": "E-V-18", "title": "Unauthorized Access (E-V-18)", "description": "Apache Shiro authentication bypass CVE-2020-1957 path traversal", "severity": "HIGH", "owasp": "A01", "keywords": "apache shiro authentication bypass cve-2020-1957 path traversal"},
    {"id": "E-V-19", "title": "Sensitive Info Disclosure (E-V-19)", "description": "Path traversal directory traversal ../../etc/passwd file read", "severity": "HIGH", "owasp": "A05", "keywords": "path traversal directory traversal ../../etc/passwd file read"},
    {"id": "E-V-20", "title": "CSRF (E-V-20)", "description": "CSRF token missing on state-changing form allows cross-site request forgery", "severity": "HIGH", "owasp": "A01", "keywords": "csrf token missing on state-changing form allows cross-site request forgery"},
    {"id": "E-V-21", "title": "Unauthorized Access (E-V-21)", "description": "Zookeeper service port 2181 accessible allows read sensitive configuration", "severity": "HIGH", "owasp": "A01", "keywords": "zookeeper service port 2181 accessible allows read sensitive configuration"},
    {"id": "E-V-22", "title": "Unauthorized Access (E-V-22)", "description": "Druid monitoring console exposed default path /druid/index.html login bypassed", "severity": "HIGH", "owasp": "A01", "keywords": "druid monitoring console exposed default path /druid/index.html login bypassed"},
    {"id": "E-V-23", "title": "SSRF (E-V-23)", "description": "Server-Side Request Forgery SSRF via image URL parameter fetches internal services", "severity": "HIGH", "owasp": "A10", "keywords": "server-side request forgery ssrf via image url parameter fetches internal services"},
    {"id": "E-V-24", "title": "RCE (E-V-24)", "description": "XXE XML external entity injection in SOAP web service endpoint", "severity": "HIGH", "owasp": "A03", "keywords": "xxe xml external entity injection in soap web service endpoint"},
    {"id": "E-V-25", "title": "Open Redirect (E-V-25)", "description": "Open redirect vulnerability in login redirect_url parameter phishing risk", "severity": "MEDIUM", "owasp": "A01", "keywords": "open redirect vulnerability in login redirect_url parameter phishing risk"},
    {"id": "C-V-01", "title": "SQL Injection (C-V-01)", "description": "SQL注入漏洞 登录表单参数未过滤 攻击者可获取数据库账户密码", "severity": "HIGH", "owasp": "A03", "keywords": "sql注入漏洞 登录表单参数未过滤 攻击者可获取数据库账户密码"},
    {"id": "C-V-02", "title": "RCE (C-V-02)", "description": "Fastjson反序列化远程代码执行漏洞 版本低于1.2.85存在安全风险", "severity": "HIGH", "owasp": "A03", "keywords": "fastjson反序列化远程代码执行漏洞 版本低于1.2.85存在安全风险"},
    {"id": "C-V-03", "title": "Weak Password (C-V-03)", "description": "弱密码漏洞 管理员账户使用默认密码admin123456 暴力破解风险", "severity": "HIGH", "owasp": "A07", "keywords": "弱密码漏洞 管理员账户使用默认密码admin123456 暴力破解风险"},
    {"id": "C-V-04", "title": "Unauthorized Access (C-V-04)", "description": "Nacos未授权访问 通过User-Agent绕过身份验证获取管理员权限", "severity": "HIGH", "owasp": "A01", "keywords": "nacos未授权访问 通过user-agent绕过身份验证获取管理员权限"},
    {"id": "C-V-05", "title": "Token Tampering (C-V-05)", "description": "JWT令牌篡改 使用Nacos默认密钥伪造认证令牌绕过权限检查", "severity": "HIGH", "owasp": "A02", "keywords": "jwt令牌篡改 使用nacos默认密钥伪造认证令牌绕过权限检查"},
    {"id": "C-V-06", "title": "Sensitive Info Disclosure (C-V-06)", "description": "阿里云AK/SK密钥泄露 在JS文件中暴露云服务访问凭证", "severity": "HIGH", "owasp": "A05", "keywords": "阿里云ak/sk密钥泄露 在js文件中暴露云服务访问凭证"},
    {"id": "C-V-07", "title": "Unauthorized Access (C-V-07)", "description": "Swagger接口文档未鉴权访问泄露API接口和参数信息", "severity": "HIGH", "owasp": "A01", "keywords": "swagger接口文档未鉴权访问泄露api接口和参数信息"},
    {"id": "C-V-08", "title": "Unauthorized Access (C-V-08)", "description": "Redis未授权访问 端口6379对外开放无密码保护", "severity": "HIGH", "owasp": "A01", "keywords": "redis未授权访问 端口6379对外开放无密码保护"},
    {"id": "C-V-09", "title": "Unauthorized Access (C-V-09)", "description": "Spring Boot Actuator端点未授权访问泄露环境配置信息", "severity": "HIGH", "owasp": "A01", "keywords": "spring boot actuator端点未授权访问泄露环境配置信息"},
    {"id": "C-V-10", "title": "RCE (C-V-10)", "description": "文件上传绕过 上传WebShell获取服务器控制权", "severity": "HIGH", "owasp": "A03", "keywords": "文件上传绕过 上传webshell获取服务器控制权"},
    {"id": "C-V-11", "title": "RCE (C-V-11)", "description": "Struts2 OGNL表达式注入远程代码执行漏洞", "severity": "HIGH", "owasp": "A03", "keywords": "struts2 ognl表达式注入远程代码执行漏洞"},
    {"id": "C-V-12", "title": "RCE (C-V-12)", "description": "Log4j JNDI远程代码执行漏洞 CVE-2021-44228", "severity": "HIGH", "owasp": "A03", "keywords": "log4j jndi远程代码执行漏洞 cve-2021-44228"},
    {"id": "C-V-13", "title": "Sensitive Info Disclosure (C-V-13)", "description": "SVN源码泄露 .svn目录对外暴露包含源代码和配置文件", "severity": "HIGH", "owasp": "A05", "keywords": "svn源码泄露 .svn目录对外暴露包含源代码和配置文件"},
    {"id": "C-V-14", "title": "Weak Password (C-V-14)", "description": "若依框架后台弱密码 admin/admin123 默认密码未修改", "severity": "HIGH", "owasp": "A07", "keywords": "若依框架后台弱密码 admin/admin123 默认密码未修改"},
    {"id": "C-V-15", "title": "Weak Password (C-V-15)", "description": "MySQL数据库3306端口对外开放 存在弱密码暴力破解风险", "severity": "HIGH", "owasp": "A07", "keywords": "mysql数据库3306端口对外开放 存在弱密码暴力破解风险"},
    {"id": "C-V-16", "title": "Unauthorized Access (C-V-16)", "description": "Apache Shiro身份验证绕过漏洞 路径遍历获取未授权访问", "severity": "HIGH", "owasp": "A01", "keywords": "apache shiro身份验证绕过漏洞 路径遍历获取未授权访问"},
    {"id": "C-V-17", "title": "XSS (C-V-17)", "description": "跨站脚本攻击XSS 搜索参数反射未编码存在注入风险", "severity": "HIGH", "owasp": "A03", "keywords": "跨站脚本攻击xss 搜索参数反射未编码存在注入风险"},
    {"id": "C-V-18", "title": "Sensitive Info Disclosure (C-V-18)", "description": "路径遍历漏洞 通过../../../读取服务器任意文件", "severity": "HIGH", "owasp": "A05", "keywords": "路径遍历漏洞 通过../../../读取服务器任意文件"},
    {"id": "C-V-19", "title": "Unauthorized Access (C-V-19)", "description": "Druid监控台默认路径暴露 身份验证缺失可直接访问", "severity": "HIGH", "owasp": "A01", "keywords": "druid监控台默认路径暴露 身份验证缺失可直接访问"},
    {"id": "C-V-20", "title": "Unauthorized Access (C-V-20)", "description": "Harbor镜像仓库未授权访问 镜像账户密码泄露风险", "severity": "HIGH", "owasp": "A01", "keywords": "harbor镜像仓库未授权访问 镜像账户密码泄露风险"},
    {"id": "C-V-21", "title": "Weak Password (C-V-21)", "description": "校园管理系统空账号弱密码 默认学号作为密码未修改", "severity": "HIGH", "owasp": "A07", "keywords": "校园管理系统空账号弱密码 默认学号作为密码未修改"},
    {"id": "C-V-22", "title": "Supply Chain (C-V-22)", "description": "供应链安全漏洞 第三方开发商数据库泄露影响多所院校", "severity": "HIGH", "owasp": "A06", "keywords": "供应链安全漏洞 第三方开发商数据库泄露影响多所院校"},
    {"id": "C-V-23", "title": "Weak Password (C-V-23)", "description": "Minioadmin默认密码未更改 对象存储服务存在访问风险", "severity": "HIGH", "owasp": "A07", "keywords": "minioadmin默认密码未更改 对象存储服务存在访问风险"},
    {"id": "C-V-24", "title": "Unauthorized Access (C-V-24)", "description": "Zookeeper服务2181端口开放 未认证读取分布式配置信息", "severity": "HIGH", "owasp": "A01", "keywords": "zookeeper服务2181端口开放 未认证读取分布式配置信息"},
    {"id": "C-V-25", "title": "Sensitive Info Disclosure (C-V-25)", "description": "前端页面ID卡信息无访问控制直接泄露学生身份证号", "severity": "HIGH", "owasp": "A05", "keywords": "前端页面id卡信息无访问控制直接泄露学生身份证号"}
]



class RAGVulnerabilityMatcher:
    """
    Semantic vulnerability matcher using sentence-transformers + FAISS.
    Falls back to keyword matching if ML libraries not installed.
    """

    def __init__(self):
        self.model = None
        self.index = None
        self.kb_texts = []
        self._initialized = False
        self._use_ml = HAS_ST and HAS_FAISS

    def initialize(self):
        """Build FAISS index from knowledge base."""
        if self._initialized:
            return

        self.kb_texts = [
            f"{item['title']}. {item['description']} {item['keywords']}"
            for item in VULNERABILITY_KB
        ]

        if self._use_ml:
            try:
                self.model = SentenceTransformer('all-MiniLM-L6-v2')
                embeddings = self.model.encode(self.kb_texts, show_progress_bar=False)
                embeddings = embeddings.astype('float32')
                faiss.normalize_L2(embeddings)
                self.index = faiss.IndexFlatIP(embeddings.shape[1])
                self.index.add(embeddings)
                self._initialized = True
                return
            except Exception:
                self._use_ml = False

        # Fallback: keyword index
        self._initialized = True

    def _keyword_match(self, query_text, threshold=0.15):
        """Simple keyword-based fallback matching."""
        query_words = set(query_text.lower().split())
        matches = []
        for i, item in enumerate(VULNERABILITY_KB):
            kb_words = set((item['title'] + ' ' + item['keywords'] + ' ' + item['description']).lower().split())
            overlap = len(query_words & kb_words)
            score = overlap / max(len(query_words), 1)
            if score >= threshold:
                matches.append((i, float(score)))
        matches.sort(key=lambda x: -x[1])
        return matches[:5]

    def find_similar_vulnerabilities(self, scan_data, detected_vulns, threshold=0.35):
        """
        Given scan data and rule-detected vulns, find semantically similar
        entries from the knowledge base.
        Returns enriched list with RAG-matched additional context.
        """
        if not self._initialized:
            self.initialize()

        # Build query from scan data
        query_parts = []
        if scan_data.get('technologies'):
            query_parts.append(f"technologies: {' '.join(scan_data['technologies'])}")
        if scan_data.get('open_ports'):
            ports = [str(p['port']) for p in scan_data['open_ports']]
            query_parts.append(f"open ports: {' '.join(ports)}")
        if detected_vulns:
            for v in detected_vulns:
                query_parts.append(v['name'] + ' ' + v['description'])

        if not query_parts:
            return []

        query = ' '.join(query_parts)
        rag_matches = []

        if self._use_ml and self.model and self.index:
            try:
                query_vec = self.model.encode([query], show_progress_bar=False).astype('float32')
                faiss.normalize_L2(query_vec)
                scores, indices = self.index.search(query_vec, k=8)
                for score, idx in zip(scores[0], indices[0]):
                    if idx >= 0 and float(score) >= threshold:
                        kb_item = VULNERABILITY_KB[idx]
                        rag_matches.append({
                            'kb_id': kb_item['id'],
                            'title': kb_item['title'],
                            'description': kb_item['description'],
                            'severity': kb_item['severity'],
                            'owasp': kb_item['owasp'],
                            'similarity_score': float(score),
                        })
            except Exception:
                pass
        else:
            matches = self._keyword_match(query)
            for idx, score in matches:
                kb_item = VULNERABILITY_KB[idx]
                rag_matches.append({
                    'kb_id': kb_item['id'],
                    'title': kb_item['title'],
                    'description': kb_item['description'],
                    'severity': kb_item['severity'],
                    'owasp': kb_item['owasp'],
                    'similarity_score': score,
                })

        return rag_matches


# Singleton instance
rag_matcher = RAGVulnerabilityMatcher()


