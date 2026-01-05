# -*- coding: utf-8 -*-
"""
JS Analyzer Engine - Standalone analysis without Burp dependencies
"""

import re
from typing import Dict, List, Set, Any


# ==================== ENDPOINT PATTERNS ====================
ENDPOINT_PATTERNS = [
    # API endpoints
    re.compile(r'["\']((?:https?:)?//[^"\']+/api/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/api/v?\d*/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/v\d+/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/rest/[a-zA-Z0-9/_-]{2,})["\']', re.IGNORECASE),
    re.compile(r'["\'](/graphql[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),

    # OAuth/Auth endpoints
    re.compile(r'["\'](/oauth[0-9]*/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/auth[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/login[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/logout[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/token[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),

    # Sensitive paths
    re.compile(r'["\'](/admin[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/dashboard[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/internal[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/debug[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/config[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/backup[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/private[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/upload[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),
    re.compile(r'["\'](/download[a-zA-Z0-9/_-]*)["\']', re.IGNORECASE),

    # Well-known paths
    re.compile(r'["\'](/\.well-known/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
    re.compile(r'["\'](/idp/[a-zA-Z0-9/_-]+)["\']', re.IGNORECASE),
]

# URL patterns
URL_PATTERNS = [
    re.compile(r'["\'](https?://[^\s"\'<>]{10,})["\']'),
    re.compile(r'["\'](wss?://[^\s"\'<>]{10,})["\']'),
    re.compile(r'["\'](sftp://[^\s"\'<>]{10,})["\']'),
    # Cloud storage
    re.compile(r'(https?://[a-zA-Z0-9.-]+\.s3[a-zA-Z0-9.-]*\.amazonaws\.com[^\s"\'<>]*)'),
    re.compile(r'(https?://[a-zA-Z0-9.-]+\.blob\.core\.windows\.net[^\s"\'<>]*)'),
    re.compile(r'(https?://storage\.googleapis\.com/[^\s"\'<>]*)'),
]

# Secret patterns with types
SECRET_PATTERNS = [
    (re.compile(r'(AKIA[0-9A-Z]{16})'), "AWS Access Key"),
    (re.compile(r'(AIza[0-9A-Za-z\-_]{35})'), "Google API Key"),
    (re.compile(r'(sk_live_[0-9a-zA-Z]{24,})'), "Stripe Live Key"),
    (re.compile(r'(sk_test_[0-9a-zA-Z]{24,})'), "Stripe Test Key"),
    (re.compile(r'(ghp_[0-9a-zA-Z]{36})'), "GitHub PAT"),
    (re.compile(r'(gho_[0-9a-zA-Z]{36})'), "GitHub OAuth"),
    (re.compile(r'(ghu_[0-9a-zA-Z]{36})'), "GitHub User Token"),
    (re.compile(r'(ghs_[0-9a-zA-Z]{36})'), "GitHub Server Token"),
    (re.compile(r'(xox[baprs]-[0-9a-zA-Z\-]{10,48})'), "Slack Token"),
    (re.compile(r'(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)'), "JWT"),
    (re.compile(r'(-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)'), "Private Key"),
    (re.compile(r'(-----BEGIN CERTIFICATE-----)'), "Certificate"),
    (re.compile(r'(mongodb(?:\+srv)?://[^\s"\'<>]+)'), "MongoDB URI"),
    (re.compile(r'(postgres(?:ql)?://[^\s"\'<>]+)'), "PostgreSQL URI"),
    (re.compile(r'(mysql://[^\s"\'<>]+)'), "MySQL URI"),
    (re.compile(r'(redis://[^\s"\'<>]+)'), "Redis URI"),
    (re.compile(r'(amqp://[^\s"\'<>]+)'), "AMQP URI"),
    (re.compile(r'(sq0csp-[0-9A-Za-z\-_]{43})'), "Square Access Token"),
    (re.compile(r'(sk-[a-zA-Z0-9]{48})'), "OpenAI API Key"),
    (re.compile(r'(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})'), "SendGrid API Key"),
    (re.compile(r'(key-[a-zA-Z0-9]{32})'), "Mailgun API Key"),
    (re.compile(r'\b(AC[a-f0-9]{32})\b'), "Twilio Account SID"),
]

# Email pattern
EMAIL_PATTERN = re.compile(r'([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,6})')

# File patterns
FILE_PATTERNS = re.compile(
    r'["\']([a-zA-Z0-9_/.-]+\.(?:'
    r'sql|csv|xlsx|xls|json|xml|yaml|yml|'
    r'txt|log|conf|config|cfg|ini|env|'
    r'bak|backup|old|orig|copy|'
    r'key|pem|crt|cer|p12|pfx|'
    r'doc|docx|pdf|'
    r'zip|tar|gz|rar|7z|'
    r'sh|bat|ps1|py|rb|pl'
    r'))["\']',
    re.IGNORECASE
)

# ==================== NOISE FILTERS ====================
NOISE_DOMAINS = {
    'www.w3.org', 'schemas.openxmlformats.org', 'schemas.microsoft.com',
    'purl.org', 'purl.oclc.org', 'openoffice.org', 'docs.oasis-open.org',
    'sheetjs.openxmlformats.org', 'ns.adobe.com', 'www.xml.org',
    'example.com', 'test.com', 'localhost', '127.0.0.1',
    'fusioncharts.com', 'jspdf.default.namespaceuri',
    'npmjs.org', 'registry.npmjs.org',
    'github.com/indutny', 'github.com/crypto-browserify',
    'jqwidgets.com', 'ag-grid.com',
}

NOISE_PATTERNS = [
    re.compile(r'^\.\.?/'),
    re.compile(r'^[a-z]{2}(-[a-z]{2})?\.js$'),
    re.compile(r'^[a-z]{2}(-[a-z]{2})?$'),
    re.compile(r'-xform$'),
    re.compile(r'^sha\d*$'),
    re.compile(r'^aes$|^des$|^md5$'),
    re.compile(r'^/[A-Z][a-z]+\s'),
    re.compile(r'^/[A-Z][a-z]+$'),
    re.compile(r'^\d+ \d+ R$'),
    re.compile(r'^xl/'),
    re.compile(r'^docProps/'),
    re.compile(r'^_rels/'),
    re.compile(r'^META-INF/'),
    re.compile(r'\.xml$'),
    re.compile(r'^worksheets/'),
    re.compile(r'^theme/'),
    re.compile(r'^webpack'),
    re.compile(r'^zone\.js$'),
    re.compile(r'^readable-stream/'),
    re.compile(r'^process/'),
    re.compile(r'^stream/'),
    re.compile(r'^buffer$'),
    re.compile(r'^events$'),
    re.compile(r'^util$'),
    re.compile(r'^path$'),
    re.compile(r'^\+'),
    re.compile(r'^\$\{'),
    re.compile(r'^#'),
    re.compile(r'^\?\ref='),
    re.compile(r'^/[a-z]$'),
    re.compile(r'^/[A-Z]$'),
    re.compile(r'^http://$'),
    re.compile(r'_ngcontent'),
]

NOISE_STRINGS = {
    'http://', 'https://', '/a', '/P', '/R', '/V', '/W',
    'zone.js', 'bn.js', 'hash.js', 'md5.js', 'sha.js', 'des.js',
    'asn1.js', 'declare.js', 'elliptic.js',
}


class JSAnalyzerEngine:
    """Standalone JavaScript analysis engine."""

    def __init__(self):
        self.seen_values: Set[str] = set()

    def analyze(self, content: str, source: str = "input") -> Dict[str, List[Any]]:
        """
        Analyze JavaScript content and extract findings.

        Args:
            content: JavaScript source code
            source: Source identifier for tracking

        Returns:
            Dictionary with findings by category
        """
        if not content or len(content) < 50:
            return self._empty_results()

        results = {
            "endpoints": [],
            "urls": [],
            "secrets": [],
            "emails": [],
            "files": [],
        }

        # Extract endpoints
        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(1).strip()
                if self._is_valid_endpoint(value):
                    if self._add_unique("endpoint", value):
                        results["endpoints"].append({
                            "value": value,
                            "source": source,
                        })

        # Extract URLs
        for pattern in URL_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(1).strip() if match.lastindex else match.group(0).strip()
                if self._is_valid_url(value):
                    if self._add_unique("url", value):
                        results["urls"].append({
                            "value": value,
                            "source": source,
                        })

        # Extract secrets
        for pattern, secret_type in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(1).strip()
                if self._is_valid_secret(value):
                    if self._add_unique("secret", value):
                        masked = self._mask_secret(value)
                        results["secrets"].append({
                            "value": value,
                            "masked": masked,
                            "type": secret_type,
                            "source": source,
                        })

        # Extract emails
        for match in EMAIL_PATTERN.finditer(content):
            value = match.group(1).strip()
            if self._is_valid_email(value):
                if self._add_unique("email", value):
                    results["emails"].append({
                        "value": value,
                        "source": source,
                    })

        # Extract file references
        for match in FILE_PATTERNS.finditer(content):
            value = match.group(1).strip()
            if self._is_valid_file(value):
                if self._add_unique("file", value):
                    results["files"].append({
                        "value": value,
                        "source": source,
                    })

        return results

    def _empty_results(self) -> Dict[str, List]:
        return {
            "endpoints": [],
            "urls": [],
            "secrets": [],
            "emails": [],
            "files": [],
        }

    def _add_unique(self, category: str, value: str) -> bool:
        """Track unique values to avoid duplicates."""
        key = f"{category}:{value}"
        if key in self.seen_values:
            return False
        self.seen_values.add(key)
        return True

    def _mask_secret(self, value: str) -> str:
        """Mask secret for safe display."""
        if len(value) > 20:
            return value[:10] + "..." + value[-4:]
        elif len(value) > 10:
            return value[:4] + "..." + value[-4:]
        return value[:3] + "***"

    def _is_valid_endpoint(self, value: str) -> bool:
        """Validate endpoint - reject noise."""
        if not value or len(value) < 3:
            return False

        if value in NOISE_STRINGS:
            return False

        for pattern in NOISE_PATTERNS:
            if pattern.search(value):
                return False

        if not value.startswith('/'):
            return False

        parts = value.split('/')
        if len(parts) < 2 or all(len(p) < 2 for p in parts if p):
            return False

        return True

    def _is_valid_url(self, value: str) -> bool:
        """Validate URL."""
        if not value or len(value) < 15:
            return False

        val_lower = value.lower()

        for domain in NOISE_DOMAINS:
            if domain in val_lower:
                return False

        if '{' in value or 'undefined' in val_lower or 'null' in val_lower:
            return False

        if val_lower.startswith('data:'):
            return False

        static_ext = ('.css', '.png', '.jpg', '.gif', '.svg', '.woff', '.ttf', '.ico')
        if any(val_lower.endswith(ext) for ext in static_ext):
            return False

        return True

    def _is_valid_secret(self, value: str) -> bool:
        """Validate secret."""
        if not value or len(value) < 10:
            return False

        val_lower = value.lower()
        invalid = ('example', 'placeholder', 'your', 'xxxx', 'test', 'dummy', 'fake')
        if any(x in val_lower for x in invalid):
            return False

        return True

    def _is_valid_email(self, value: str) -> bool:
        """Validate email."""
        if not value or '@' not in value:
            return False

        parts = value.split('@')
        if len(parts) != 2:
            return False

        local_part, domain = parts

        # Filter minified code artifacts
        if len(local_part) < 3 or len(domain) < 5:
            return False

        # Domain must have a dot and valid TLD
        if '.' not in domain:
            return False

        tld = domain.split('.')[-1].lower()
        if len(tld) < 2 or len(tld) > 6:
            return False

        # Reject mixed case domains (minified code artifact)
        if domain != domain.lower() and domain != domain.upper():
            # Check if it's suspicious pattern like "Xg.JS" or "BGN.lT"
            if len(domain) < 8:
                return False

        val_lower = value.lower()
        domain_lower = domain.lower()

        fake_domains = {'example.com', 'test.com', 'domain.com', 'placeholder.com', 'email.com'}
        if domain_lower in fake_domains:
            return False

        invalid = ('example', 'test', 'placeholder', 'noreply', 'no-reply')
        if any(x in val_lower for x in invalid):
            return False

        return True

    def _is_valid_file(self, value: str) -> bool:
        """Validate file reference."""
        if not value or len(value) < 3:
            return False

        val_lower = value.lower()

        noise = (
            'package.json', 'tsconfig.json', 'webpack', 'babel',
            'eslint', 'prettier', 'node_modules', '.min.',
            'polyfill', 'vendor', 'chunk', 'bundle', 'runtime'
        )
        if any(x in val_lower for x in noise):
            return False

        if val_lower.endswith('.map'):
            return False

        # Skip locale files
        filename = value.split('/')[-1]
        if filename.endswith('.json') and len(filename) <= 7:
            return False

        return True

    def reset(self):
        """Reset seen values for fresh analysis."""
        self.seen_values.clear()
