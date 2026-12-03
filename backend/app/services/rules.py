"""
Detection rule catalogue.

Rules are plain data so they can be seeded into the ``scan_rules`` table and
tuned by operators. Each rule is evaluated line-by-line with a compiled
regular expression; ``analyzer`` optionally names a post-filter (for example
"skip comments") implemented by the engine in ``scan_service``.
"""

from __future__ import annotations

from typing import Any, Dict, List

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _rule(
    rule_id: str,
    *,
    type: str,
    severity: str,
    pattern: str,
    title: str,
    description: str,
    recommendation: str,
    cwe_id: str,
    owasp_category: str,
    confidence: float,
    languages: List[str] | None = None,
) -> Dict[str, Any]:
    return {
        "id": rule_id,
        "type": type,
        "severity": severity,
        "pattern": pattern,
        "title": title,
        "description": description,
        "recommendation": recommendation,
        "cwe_id": cwe_id,
        "owasp_category": owasp_category,
        "confidence": confidence,
    }


PYTHON_RULES: List[Dict[str, Any]] = [
    _rule(
        "PY001", type="SQL Injection", severity="critical",
        pattern=r"(?:execute|executemany)\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*%|[\"'][^\"']*[\"']\s*\+|[\"'][^\"']*\{\d?\})",
        title="SQL query built with string interpolation",
        description="A SQL statement is assembled with an f-string, %-formatting, concatenation or .format(); user input reaching this call allows SQL injection.",
        recommendation="Use parameterised queries: cursor.execute('SELECT ... WHERE id = %s', (value,)).",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "PY002", type="Command Injection", severity="critical",
        pattern=r"\bos\.(?:system|popen|popen2|popen3|popen4)\s*\(",
        title="Shell command executed through the os module",
        description="os.system/os.popen pass a string to the shell; concatenated or interpolated input enables command injection.",
        recommendation="Use subprocess.run([...], shell=False) with an argument list and validate every value.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "PY003", type="Remote Code Execution", severity="critical",
        pattern=r"\b(?:eval|exec)\s*\(\s*(?:input|request|sys\.argv|os\.environ|args|kwargs)",
        title="Dynamic code execution of external input",
        description="eval()/exec() invoked on request data, CLI arguments or environment variables permits arbitrary code execution.",
        recommendation="Never eval untrusted input; use ast.literal_eval for data or an explicit dispatch table.",
        cwe_id="CWE-95", owasp_category="A03:2021 - Injection", confidence=0.9,
    ),
    _rule(
        "PY004", type="Insecure Deserialization", severity="critical",
        pattern=r"\b(?:pickle|cPickle|_pickle)\.loads?\s*\(|\b(?:marshal|shelve)\.loads?\s*\(|\byaml\.load\s*\([^,)]*\)",
        title="Unsafe deserialisation",
        description="pickle/marshal/shelve/yaml.load can construct arbitrary objects and execute code while parsing hostile data.",
        recommendation="Use JSON, or yaml.safe_load(); never deserialise data from untrusted sources.",
        cwe_id="CWE-502", owasp_category="A08:2021 - Software and Data Integrity Failures", confidence=0.9,
    ),
    _rule(
        "PY005", type="Path Traversal", severity="high",
        pattern=r"\bopen\s*\(\s*(?:os\.path\.join\s*\([^)]*[+.]|.*(?:request|args|input|filename|user))",
        title="File opened using user-controlled path",
        description="A file path derived from request data or concatenation may escape the intended directory (../../).",
        recommendation="Resolve with pathlib.Path(root, name).resolve() and verify the result is inside root.",
        cwe_id="CWE-22", owasp_category="A01:2021 - Broken Access Control", confidence=0.7,
    ),
    _rule(
        "PY006", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|aws_secret)\s*=\s*[\"'][^\"'\s]{6,}[\"']",
        title="Credential hardcoded in source",
        description="A password, API key or token literal is embedded in the repository and will leak with the code.",
        recommendation="Load secrets from environment variables or a managed secret store; rotate the exposed value.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.75,
    ),
    _rule(
        "PY007", type="Weak Cryptography", severity="medium",
        pattern=r"\b(?:hashlib\.(?:md5|sha1)|Crypto\.Hash\.(?:MD5|SHA1))\s*\(",
        title="Broken hash algorithm",
        description="MD5/SHA-1 are unsuitable for passwords or integrity checks; collisions are practical.",
        recommendation="Use SHA-256+ for integrity and Argon2/bcrypt/scrypt for password storage.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "PY008", type="Insecure Random", severity="medium",
        pattern=r"\brandom\.(?:random|randint|choice|shuffle|sample)\s*\(",
        title="Non-cryptographic randomness",
        description="The random module is predictable and must not generate tokens, session IDs or passwords.",
        recommendation="Use secrets.token_urlsafe(), secrets.choice() or os.urandom().",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.6,
    ),
    _rule(
        "PY009", type="SSRF", severity="high",
        pattern=r"\brequests\.(?:get|post|put|delete|head|request)\s*\(\s*(?:request|args|input|url|user|data)",
        title="Outbound request to a user-supplied URL",
        description="Fetching an arbitrary URL enables Server-Side Request Forgery against internal services and metadata endpoints.",
        recommendation="Allow-list outbound hosts and block link-local/private address ranges.",
        cwe_id="CWE-918", owasp_category="A10:2021 - Server-Side Request Forgery", confidence=0.7,
    ),
    _rule(
        "PY010", type="Debug Mode Enabled", severity="medium",
        pattern=r"\bapp\.run\s*\([^)]*debug\s*=\s*True",
        title="Debug mode enabled in code",
        description="The Werkzeug/Flask debugger exposes an interactive console; never ship debug=True.",
        recommendation="Drive debug from an environment variable that is disabled in production.",
        cwe_id="CWE-489", owasp_category="A05:2021 - Security Misconfiguration", confidence=0.8,
    ),
    _rule(
        "PY011", type="Weak TLS", severity="medium",
        pattern=r"\bverify\s*=\s*False|\bssl\._create_unverified_context|\brequests\.(?:get|post)\([^)]*verify\s*=\s*False",
        title="TLS certificate verification disabled",
        description="Disabling certificate validation permits man-in-the-middle attacks.",
        recommendation="Keep verification enabled; pin a CA bundle if internal certificates are required.",
        cwe_id="CWE-295", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.9,
    ),
    _rule(
        "PY012", type="Code Quality", severity="low",
        pattern=r"(?i)#\s*(?:todo|fixme|hack|xxx)\b",
        title="Unresolved task marker in code",
        description="A TODO/FIXME marker may hide incomplete security work.",
        recommendation="Track the item in the issue tracker and remove the marker.",
        cwe_id="CWE-1078", owasp_category="Code Quality", confidence=0.3,
    ),
    _rule(
        "PY013", type="Information Disclosure", severity="low",
        pattern=r"\bprint\s*\([^)]*(?:password|token|secret|key)",
        title="Sensitive value written to standard output",
        description="Printing credentials lands them in logs, terminal scrollback and CI output.",
        recommendation="Remove the statement or log a redacted identifier instead.",
        cwe_id="CWE-532", owasp_category="A09:2021 - Security Logging and Monitoring Failures", confidence=0.6,
    ),
]

JAVASCRIPT_RULES: List[Dict[str, Any]] = [
    _rule(
        "JS001", type="Cross-Site Scripting", severity="high",
        pattern=r"\.innerHTML\s*=\s*(?![\"'`][^\"'`]*[\"'`]\s*$)|\bdocument\.write\s*\(|\binsertAdjacentHTML\s*\(",
        title="HTML sink receives dynamic content",
        description="Assigning non-literal content to innerHTML/document.write enables DOM XSS.",
        recommendation="Use textContent, or sanitise with DOMPurify before inserting HTML.",
        cwe_id="CWE-79", owasp_category="A03:2021 - Injection", confidence=0.75,
    ),
    _rule(
        "JS002", type="Command Injection", severity="critical",
        pattern=r"\b(?:child_process\.)?exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|.*\+)",
        title="Shell command built from dynamic strings",
        description="exec() spawns a shell; interpolated input enables command injection.",
        recommendation="Use execFile/spawn with an argument array and no shell.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "JS003", type="Remote Code Execution", severity="critical",
        pattern=r"\beval\s*\(\s*(?![\"'`])|\bnew\s+Function\s*\(",
        title="Dynamic JavaScript evaluation",
        description="eval()/new Function() execute arbitrary strings and defeat CSP.",
        recommendation="Parse data with JSON.parse and avoid dynamic code generation.",
        cwe_id="CWE-95", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "JS004", type="SQL Injection", severity="critical",
        pattern=r"\b(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)",
        title="SQL query built with string interpolation",
        description="Template literals/concatenation in a query call are injectable.",
        recommendation="Use parameterised queries or an ORM's bind parameters.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "JS005", type="Insecure Random", severity="medium",
        pattern=r"\bMath\.random\s*\(",
        title="Math.random() used for security value",
        description="Math.random() is not cryptographically secure and is predictable.",
        recommendation="Use crypto.getRandomValues() or crypto.randomUUID().",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.55,
    ),
    _rule(
        "JS006", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']",
        title="Credential hardcoded in source",
        description="Secrets committed to the client bundle are public.",
        recommendation="Inject configuration at build time from a secret store; rotate the value.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.75,
    ),
    _rule(
        "JS007", type="Weak Cryptography", severity="medium",
        pattern=r"\bcreateHash\s*\(\s*[\"'](?:md5|sha1)[\"']",
        title="Broken hash algorithm",
        description="MD5/SHA-1 are unsuitable for integrity or password hashing.",
        recommendation="Use sha256 and a password KDF (scrypt/argon2/bcrypt).",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "JS008", type="Code Quality", severity="low",
        pattern=r"\bconsole\.(?:log|debug|info)\s*\(|(?i://\s*(?:todo|fixme|hack)\b)",
        title="Debug output left in code",
        description="Console logging and task markers should not ship to production bundles.",
        recommendation="Strip debug logging in production builds.",
        cwe_id="CWE-532", owasp_category="Code Quality", confidence=0.3,
    ),
    _rule(
        "JS009", type="Prototype Pollution", severity="high",
        pattern=r"\bObject\.assign\s*\(\s*\w+\s*,\s*(?:req\.|input|params|body)|\[[^\]]+\]\s*=\s*.*\b(?:req\.|input|params|body)\b",
        title="Unsafe object merge from request data",
        description="Merging unvalidated request objects can overwrite __proto__ and pollute the prototype.",
        recommendation="Validate with a schema and merge only known keys (e.g. lodash mergeWith with a guard).",
        cwe_id="CWE-1321", owasp_category="A08:2021 - Software and Data Integrity Failures", confidence=0.6,
    ),
]

JAVA_RULES: List[Dict[str, Any]] = [
    _rule(
        "JAVA001", type="SQL Injection", severity="critical",
        pattern=r"\b(?:createStatement|prepareStatement)\s*\(|\bexecute(?:Query|Update)?\s*\(\s*\w+\s*\+",
        title="SQL statement built without parameter binding",
        description="Building SQL by concatenation or using createStatement with dynamic input allows injection.",
        recommendation="Use PreparedStatement with bind parameters and never concatenate SQL.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "JAVA002", type="Command Injection", severity="critical",
        pattern=r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(|new\s+ProcessBuilder\s*\(\s*[^)]*\+",
        title="OS command executed with dynamic arguments",
        description="Runtime.exec/ProcessBuilder with concatenated strings allows shell injection.",
        recommendation="Pass an argument list and validate each element against an allow-list.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "JAVA003", type="Insecure Deserialization", severity="critical",
        pattern=r"\bnew\s+ObjectInputStream\s*\(|\breadObject\s*\(\s*\)",
        title="Java object deserialisation",
        description="Deserialising untrusted bytes enables remote code execution via gadget chains.",
        recommendation="Use JSON with a strict schema, or an ObjectInputFilter allow-list.",
        cwe_id="CWE-502", owasp_category="A08:2021 - Software and Data Integrity Failures", confidence=0.7,
    ),
    _rule(
        "JAVA004", type="Path Traversal", severity="high",
        pattern=r"\bnew\s+File\s*\([^)]*\+\s*(?:request|param|input|id)|\bPaths\.get\s*\([^)]*\+",
        title="File path built from request data",
        description="Concatenating request values into a path allows ../ traversal.",
        recommendation="Normalise and verify the resolved path stays within the allowed root.",
        cwe_id="CWE-22", owasp_category="A01:2021 - Broken Access Control", confidence=0.7,
    ),
    _rule(
        "JAVA005", type="Weak Cryptography", severity="medium",
        pattern=r"\bMessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']|\bCipher\.getInstance\s*\(\s*[\"']DES",
        title="Broken cryptographic algorithm",
        description="MD5, SHA-1 and DES are cryptographically broken.",
        recommendation="Use SHA-256+/AES-GCM and a password KDF.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "JAVA006", type="Insecure Random", severity="medium",
        pattern=r"\bnew\s+Random\s*\(\s*\)|Math\.random\s*\(",
        title="Non-cryptographic random source",
        description="java.util.Random/Math.random are predictable.",
        recommendation="Use SecureRandom for tokens and nonces.",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.6,
    ),
    _rule(
        "JAVA007", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|access[_-]?token)\s*=\s*\"[^\"\s]{6,}\"",
        title="Credential hardcoded in source",
        description="Secret literals in source are exposed to anyone with repository access.",
        recommendation="Inject secrets from environment/vault configuration.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.75,
    ),
    _rule(
        "JAVA008", type="XML External Entity", severity="high",
        pattern=r"\bDocumentBuilderFactory\.newInstance\s*\(\s*\)|\bSAXParserFactory\.newInstance\s*\(\s*\)",
        title="XML parser without XXE hardening",
        description="Default JAXP parsers may resolve external entities, exposing files and SSRF.",
        recommendation="Set disallow-doctype-decl and disable external entity features.",
        cwe_id="CWE-611", owasp_category="A05:2021 - Security Misconfiguration", confidence=0.5,
    ),
]

CPP_RULES: List[Dict[str, Any]] = [
    _rule(
        "CPP001", type="Buffer Overflow", severity="critical",
        pattern=r"\b(?:strcpy|strcat|sprintf|gets|scanf)\s*\(",
        title="Unbounded string operation",
        description="strcpy/strcat/sprintf/gets/scanf do not bound writes and overflow buffers.",
        recommendation="Use strlcpy/strlcat/snprintf or std::string/std::vector.",
        cwe_id="CWE-120", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "CPP002", type="Format String", severity="high",
        pattern=r"\bprintf\s*\(\s*(?:argv|input|buf|user)",
        title="Non-literal format string",
        description="User data used as a printf format string enables memory disclosure and writes.",
        recommendation='Use printf("%s", value) and never pass data as the format.',
        cwe_id="CWE-134", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "CPP003", type="Command Injection", severity="critical",
        pattern=r"\bsystem\s*\(\s*[^)]*(?:\+|sprintf|argv)",
        title="Shell command built from input",
        description="system() with concatenated input executes arbitrary commands.",
        recommendation="Use execve/fork with an argument vector and validate inputs.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "CPP004", type="Memory Safety", severity="high",
        pattern=r"\b(?:malloc|calloc|realloc)\s*\([^)]*\)\s*;",
        title="Heap allocation requires explicit free",
        description="Unchecked allocation may be NULL and leak if not freed on every path.",
        recommendation="Use RAII containers (std::vector/std::string) instead of raw malloc.",
        cwe_id="CWE-401", owasp_category="Code Quality", confidence=0.35,
    ),
    _rule(
        "CPP005", type="Weak Cryptography", severity="medium",
        pattern=r"\b(?:MD5|SHA1|DES_)\w*\s*\(",
        title="Broken cryptographic primitive",
        description="MD5/SHA-1/DES are unsuitable for security decisions.",
        recommendation="Use SHA-256+/AES-GCM from a maintained crypto library.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.7,
    ),
]

GO_RULES: List[Dict[str, Any]] = [
    _rule(
        "GO001", type="SQL Injection", severity="critical",
        pattern=r"\b(?:db|tx)\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf|[\"'][^\"']*\"\s*\+)",
        title="SQL built with Sprintf or concatenation",
        description="Formatting values into SQL allows injection.",
        recommendation="Use placeholders: db.Query('... WHERE id = $1', id).",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "GO002", type="Command Injection", severity="critical",
        pattern=r"\bexec\.Command\s*\(\s*[\"'](?:sh|bash|cmd)[\"']|\bexec\.Command\s*\([^)]*\+",
        title="Shell invoked with dynamic command",
        description="exec.Command with a shell and concatenated arguments allows injection.",
        recommendation="Invoke the binary directly with separate arguments and validate them.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "GO003", type="Insecure Random", severity="medium",
        pattern=r"\bmath/rand\b|\brand\.(?:Int|Intn|Seed|Read)\s*\(",
        title="Non-cryptographic random source",
        description="math/rand is predictable and unsuitable for tokens.",
        recommendation="Use crypto/rand.",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.6,
    ),
    _rule(
        "GO004", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|token)\s*:?=\s*\"[^\"\s]{6,}\"",
        title="Credential hardcoded in source",
        description="Secrets in source are exposed with the repository.",
        recommendation="Load from environment or a secret manager.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.7,
    ),
    _rule(
        "GO005", type="Weak TLS", severity="medium",
        pattern=r"\bInsecureSkipVerify\s*:\s*true\b",
        title="TLS verification disabled",
        description="InsecureSkipVerify accepts any certificate, enabling MITM.",
        recommendation="Leave verification enabled and configure a CA bundle.",
        cwe_id="CWE-295", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.9,
    ),
]

RUBY_RULES: List[Dict[str, Any]] = [
    _rule(
        "RB001", type="Command Injection", severity="critical",
        pattern=r"\b(?:system|exec|spawn|`)\s*.*#\{|\bIO\.popen\s*\(|%x\{",
        title="Shell command with interpolation",
        description="Interpolated strings in system/backticks enable command injection.",
        recommendation="Use the array form: system('cmd', arg) with validated arguments.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "RB002", type="SQL Injection", severity="critical",
        pattern=r"\.(?:where|find_by_sql|execute)\s*\(\s*[\"'][^\"']*#\{",
        title="SQL fragment with interpolation",
        description="String interpolation inside ActiveRecord queries is injectable.",
        recommendation="Use placeholders: where('name = ?', name).",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "RB003", type="Insecure Deserialization", severity="critical",
        pattern=r"\b(?:Marshal\.load|YAML\.load\s*\(|eval\s*\()",
        title="Unsafe object loading",
        description="Marshal.load/YAML.load/eval execute arbitrary code from data.",
        recommendation="Use JSON.parse and YAML.safe_load.",
        cwe_id="CWE-502", owasp_category="A08:2021 - Software and Data Integrity Failures", confidence=0.85,
    ),
    _rule(
        "RB004", type="Weak Cryptography", severity="medium",
        pattern=r"\bDigest::(?:MD5|SHA1)\b",
        title="Broken hash algorithm",
        description="MD5/SHA-1 are unsuitable for security.",
        recommendation="Use Digest::SHA256 or bcrypt/argon2 for passwords.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "RB005", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']",
        title="Credential hardcoded in source",
        description="Secrets in source are exposed with the repository.",
        recommendation="Load from ENV or Rails credentials.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.7,
    ),
]

PHP_RULES: List[Dict[str, Any]] = [
    _rule(
        "PHP001", type="SQL Injection", severity="critical",
        pattern=r"\b(?:mysqli?_query|mysql_query|pg_query)\s*\(\s*[^,]*\$(?!\w*stmt)|\bquery\s*\(\s*\".*\$",
        title="SQL query interpolates a variable",
        description="Unescaped variables in SQL strings allow injection.",
        recommendation="Use prepared statements (PDO with bound parameters or mysqli_prepare).",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "PHP002", type="Command Injection", severity="critical",
        pattern=r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(",
        title="Shell command execution function",
        description="These functions execute shell commands; any user influence is critical.",
        recommendation="Use escapeshellarg/escapeshellcmd and an allow-list of commands.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.7,
    ),
    _rule(
        "PHP003", type="Remote Code Execution", severity="critical",
        pattern=r"\b(?:eval|assert)\s*\(\s*\$|\bcreate_function\s*\(",
        title="Dynamic PHP code evaluation",
        description="eval() with request data executes arbitrary PHP.",
        recommendation="Remove dynamic evaluation and dispatch through explicit handlers.",
        cwe_id="CWE-95", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "PHP004", type="Cross-Site Scripting", severity="high",
        pattern=r"\b(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE)\b",
        title="Request value echoed without escaping",
        description="Reflecting request data into HTML without htmlspecialchars is XSS.",
        recommendation="Escape with htmlspecialchars($v, ENT_QUOTES, 'UTF-8') or a templating engine's autoescape.",
        cwe_id="CWE-79", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "PHP005", type="Path Traversal", severity="high",
        pattern=r"\b(?:include|require|fopen|file_get_contents)\s*\([^)]*\$_(?:GET|POST|REQUEST)",
        title="File operation on request-controlled path",
        description="Including or reading a request path allows local file inclusion/traversal.",
        recommendation="Map identifiers to fixed paths; never concatenate request data into a path.",
        cwe_id="CWE-98", owasp_category="A01:2021 - Broken Access Control", confidence=0.8,
    ),
    _rule(
        "PHP006", type="Weak Cryptography", severity="medium",
        pattern=r"\b(?:md5|sha1)\s*\(",
        title="Broken hash algorithm",
        description="md5()/sha1() are unsuitable for passwords or signatures.",
        recommendation="Use password_hash()/password_verify() and hash('sha256', ...).",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.8,
    ),
]

CSHARP_RULES: List[Dict[str, Any]] = [
    _rule(
        "CS001", type="SQL Injection", severity="critical",
        pattern=r"\bnew\s+SqlCommand\s*\(\s*(?:\$?\"[^\"]*\{|\w+\s*\+)|\bSqlCommand\s*\(\s*\"[^\"]*\"\s*\+",
        title="SQL command built with interpolation",
        description="String interpolation in SqlCommand enables SQL injection.",
        recommendation="Use SqlCommand with SqlParameter objects.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "CS002", type="Command Injection", severity="critical",
        pattern=r"\bProcess\.Start\s*\([^)]*\+|\bProcessStartInfo\s*\{[^}]*Arguments\s*=",
        title="Process started with dynamic arguments",
        description="Concatenated arguments can break out of the intended command.",
        recommendation="Use ArgumentList and validate each argument.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.75,
    ),
    _rule(
        "CS003", type="Insecure Deserialization", severity="critical",
        pattern=r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer)\s*\(|\bJsonConvert\.DeserializeObject\s*<[^>]*>\s*\([^)]*TypeNameHandling",
        title="Unsafe .NET deserialisation",
        description="BinaryFormatter et al. can execute arbitrary code during deserialisation.",
        recommendation="Use System.Text.Json with concrete types.",
        cwe_id="CWE-502", owasp_category="A08:2021 - Software and Data Integrity Failures", confidence=0.85,
    ),
    _rule(
        "CS004", type="Weak Cryptography", severity="medium",
        pattern=r"\b(?:MD5|SHA1)\.Create\s*\(|\bDESCryptoServiceProvider\b",
        title="Broken cryptographic algorithm",
        description="MD5/SHA-1/DES are unsuitable for security.",
        recommendation="Use SHA256/AesGcm and Rfc2898DeriveBytes for passwords.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "CS005", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|connectionString)\s*=\s*\"[^\"]{6,}\"",
        title="Credential hardcoded in source",
        description="Secrets in code are exposed with the repository.",
        recommendation="Use configuration providers backed by a secret store.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.75,
    ),
    _rule(
        "CS006", type="XML External Entity", severity="high",
        pattern=r"\bnew\s+XmlDocument\s*\(\s*\)\s*;[\s\S]{0,200}\.Load\s*\(|\bXmlReaderSettings\s*\(\s*\)",
        title="XML parsing may resolve external entities",
        description="XmlDocument/XmlReader default settings can resolve DTDs (XXE).",
        recommendation="Set DtdProcessing = Prohibit and XmlResolver = null.",
        cwe_id="CWE-611", owasp_category="A05:2021 - Security Misconfiguration", confidence=0.45,
    ),
]

SWIFT_RULES: List[Dict[str, Any]] = [
    _rule(
        "SW001", type="Command Injection", severity="critical",
        pattern=r"\b(?:Process|NSTask)\s*\(\s*\)|/bin/(?:sh|bash)\b",
        title="Process launched with shell",
        description="Launching /bin/sh with interpolated arguments enables injection.",
        recommendation="Launch the binary directly and pass arguments separately.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.6,
    ),
    _rule(
        "SW002", type="Weak Cryptography", severity="medium",
        pattern=r"\bCC_MD5\s*\(|\bCC_SHA1\s*\(",
        title="Broken hash algorithm",
        description="MD5/SHA-1 are unsuitable for security.",
        recommendation="Use CryptoKit SHA256 or a password KDF.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "SW003", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|token)\s*=\s*\"[^\"]{6,}\"",
        title="Credential hardcoded in source",
        description="Secrets in source are exposed with the repository.",
        recommendation="Load from Keychain or a remote configuration service.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.7,
    ),
    _rule(
        "SW004", type="Insecure Random", severity="medium",
        pattern=r"\bsrand\s*\(|\brand\s*\(\s*\)|\barc4random\s*\(",
        title="Predictable random source",
        description="rand()/srand() are not cryptographically secure.",
        recommendation="Use SecRandomCopyBytes or SystemRandomNumberGenerator.",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.6,
    ),
]

KOTLIN_RULES: List[Dict[str, Any]] = [
    _rule(
        "KT001", type="SQL Injection", severity="critical",
        pattern=r"\b(?:rawQuery|execSQL)\s*\(\s*\".*\\$|\.execSQL\s*\([^)]*\+",
        title="SQL built with string interpolation",
        description="Interpolated SQL in rawQuery/execSQL is injectable.",
        recommendation="Use selectionArgs with ? placeholders.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.85,
    ),
    _rule(
        "KT002", type="Command Injection", severity="critical",
        pattern=r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(",
        title="OS command execution",
        description="Runtime.exec with dynamic input executes arbitrary commands.",
        recommendation="Use ProcessBuilder with validated argument lists.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.7,
    ),
    _rule(
        "KT003", type="Weak Cryptography", severity="medium",
        pattern=r"\bMessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"\s*\)|\bCipher\.getInstance\s*\(\s*\"DES",
        title="Broken cryptographic algorithm",
        description="MD5/SHA-1/DES are unsuitable for security.",
        recommendation="Use SHA-256/AES-GCM or the Android Keystore.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "KT004", type="Insecure Random", severity="medium",
        pattern=r"\bjava\.util\.Random\b|\bMath\.random\s*\(",
        title="Non-cryptographic random source",
        description="java.util.Random is predictable.",
        recommendation="Use SecureRandom.",
        cwe_id="CWE-338", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.6,
    ),
    _rule(
        "KT005", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key|token)\s*=\s*\"[^\"]{6,}\"",
        title="Credential hardcoded in source",
        description="Secrets in source are exposed with the repository.",
        recommendation="Store secrets in EncryptedSharedPreferences or the backend.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.7,
    ),
]

SCALA_RULES: List[Dict[str, Any]] = [
    _rule(
        "SC001", type="SQL Injection", severity="critical",
        pattern=r"\b(?:createStatement|prepareStatement)\s*\(|\bsql\s*\(\s*\".*\\$",
        title="SQL built without binding",
        description="Interpolated SQL allows injection.",
        recommendation="Use parameterised queries or Anorm/Slick bind parameters.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.75,
    ),
    _rule(
        "SC002", type="Command Injection", severity="critical",
        pattern=r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(|\bProcess\s*\(\s*Seq\s*\(",
        title="OS command execution",
        description="Executing commands built from input allows injection.",
        recommendation="Validate arguments against an allow-list and avoid the shell.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.65,
    ),
    _rule(
        "SC003", type="Weak Cryptography", severity="medium",
        pattern=r"\bMessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\"\s*\)",
        title="Broken hash algorithm",
        description="MD5/SHA-1 are unsuitable for security.",
        recommendation="Use SHA-256+ and a password KDF.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
]

VB_RULES: List[Dict[str, Any]] = [
    _rule(
        "VB001", type="SQL Injection", severity="critical",
        pattern=r"\bNew\s+SqlCommand\s*\(\s*[^)]*&|\bCommandText\s*=\s*[^=]*&",
        title="SQL string concatenated",
        description="Concatenating values into a command enables injection.",
        recommendation="Use SqlParameter objects with parameterised commands.",
        cwe_id="CWE-89", owasp_category="A03:2021 - Injection", confidence=0.8,
    ),
    _rule(
        "VB002", type="Command Injection", severity="critical",
        pattern=r"\bShell\s*\(|\bProcess\.Start\s*\([^)]*&",
        title="Shell command with concatenation",
        description="Shell() and Process.Start() with dynamic arguments execute arbitrary commands.",
        recommendation="Use ProcessStartInfo.ArgumentList with validated values.",
        cwe_id="CWE-78", owasp_category="A03:2021 - Injection", confidence=0.75,
    ),
    _rule(
        "VB003", type="Weak Cryptography", severity="medium",
        pattern=r"\b(?:MD5|SHA1)\.Create\s*\(|\bDESCryptoServiceProvider\b",
        title="Broken cryptographic algorithm",
        description="MD5/SHA-1/DES are unsuitable for security.",
        recommendation="Use SHA256/AesGcm and PBKDF2 for passwords.",
        cwe_id="CWE-327", owasp_category="A02:2021 - Cryptographic Failures", confidence=0.85,
    ),
    _rule(
        "VB004", type="Hardcoded Secret", severity="high",
        pattern=r"(?i)\b(?:password|secret|api[_-]?key)\s*=\s*\"[^\"]{6,}\"",
        title="Credential hardcoded in source",
        description="Secrets in source are exposed with the repository.",
        recommendation="Use configuration backed by a secret store.",
        cwe_id="CWE-798", owasp_category="A07:2021 - Identification and Authentication Failures", confidence=0.7,
    ),
]

RULES: Dict[str, List[Dict[str, Any]]] = {
    "python": PYTHON_RULES,
    "javascript": JAVASCRIPT_RULES,
    "typescript": JAVASCRIPT_RULES + JAVA_RULES[:1],  # TS shares the JS sinks + SQL
    "java": JAVA_RULES,
    "cpp": CPP_RULES,
    "c": CPP_RULES,
    "csharp": CSHARP_RULES,
    "go": GO_RULES,
    "ruby": RUBY_RULES,
    "php": PHP_RULES,
    "swift": SWIFT_RULES,
    "kotlin": KOTLIN_RULES,
    "scala": SCALA_RULES,
    "vb": VB_RULES,
}

EXTENSION_LANGUAGE = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".c": "c", ".h": "c",
    ".cs": "csharp",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".kt": "kotlin", ".kts": "kotlin",
    ".scala": "scala",
    ".vb": "vb", ".vbnet": "vb",
}

SUPPORTED_EXTENSIONS = sorted(EXTENSION_LANGUAGE)
