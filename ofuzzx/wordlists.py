from __future__ import annotations

from collections import OrderedDict
from typing import List, Tuple

# ═══════════════════════════════════════════════════════════════
# EMBEDDED WORDLISTS  (detection canaries & structural probes only)
# ═══════════════════════════════════════════════════════════════


#
# These lists are intentionally compact. They are NOT a directory
# brute-force dictionary (use ODirHunt) and contain NO code that a
# server could execute. The XSS/SSTI entries are *canaries*: unique
# markers whose literal reflection in the response body signals a
# candidate injection point for a human to review manually.

# -- Common interesting paths (candidate endpoints worth a probe) --
WL_PATHS: List[str] = [
    "admin", "administrator", "login", "logout", "signin", "signup",
    "register", "dashboard", "panel", "console", "cp", "manage",
    "api", "api/v1", "api/v2", "api/v3", "graphql", "rest", "soap",
    "status", "health", "healthz", "readyz", "livez", "ping", "metrics",
    "debug", "test", "dev", "staging", "beta", "demo", "sandbox",
    "config", "settings", "setup", "install", "installer", "upgrade",
    "backup", "backups", "dump", "export", "import", "download",
    "upload", "uploads", "files", "file", "static", "assets", "media",
    "images", "img", "css", "js", "fonts", "docs", "doc", "documentation",
    "swagger", "swagger-ui", "openapi", "openapi.json", "api-docs",
    "redoc", "graphiql", "playground", "explorer",
    "user", "users", "account", "accounts", "profile", "profiles",
    "me", "whoami", "session", "sessions", "token", "tokens", "auth",
    "oauth", "oauth2", "sso", "saml", "jwt", "keys", "key", "secret",
    "private", "internal", "secure", "protected", "restricted",
    "robots.txt", "sitemap.xml", "humans.txt", "security.txt",
    ".well-known", ".well-known/security.txt", "crossdomain.xml",
    ".git", ".git/config", ".git/HEAD", ".svn", ".hg", ".env",
    ".env.local", ".env.production", ".DS_Store", "web.config",
    "wp-admin", "wp-login.php", "wp-config.php", "wp-json", "xmlrpc.php",
    "phpinfo.php", "info.php", "server-status", "server-info",
    "actuator", "actuator/health", "actuator/env", "actuator/mappings",
    "console/", "jolokia", "trace", "heapdump", "threaddump", "env",
    "search", "query", "q", "report", "reports", "logs", "log",
    "error", "errors", "exception", "crash", "feedback", "contact",
    "cart", "checkout", "order", "orders", "invoice", "payment",
    "v1", "v2", "v3", "latest", "current", "legacy", "old", "new",
    "cgi-bin", "bin", "tmp", "temp", "cache", "data", "db", "database",
    "sql", "mysql", "pgsql", "redis", "mongo", "elasticsearch",
    "jenkins", "gitlab", "grafana", "kibana", "prometheus", "consul",
    "vault", "nomad", "portainer", "rancher", "kubernetes", "k8s",
]

# -- Common parameter names to try fuzzing one-by-one --
WL_PARAMS: List[str] = [
    "id", "uid", "user", "userid", "user_id", "account", "acct",
    "page", "p", "pg", "offset", "limit", "start", "end", "count",
    "q", "query", "search", "keyword", "term", "s", "k", "key",
    "file", "filename", "path", "dir", "folder", "doc", "document",
    "name", "title", "slug", "url", "uri", "link", "href", "src",
    "redirect", "redirect_uri", "return", "returnurl", "return_url",
    "next", "continue", "dest", "destination", "target", "goto", "ref",
    "callback", "jsonp", "cb", "format", "type", "mode", "view",
    "action", "cmd", "command", "do", "op", "func", "method", "call",
    "token", "access_token", "auth", "apikey", "api_key", "key",
    "session", "sessionid", "sid", "csrf", "nonce", "state", "code",
    "lang", "language", "locale", "country", "region", "tz", "timezone",
    "sort", "order", "orderby", "filter", "fields", "select", "where",
    "from", "to", "date", "time", "year", "month", "day", "status",
    "category", "cat", "tag", "tags", "group", "role", "level", "perm",
    "debug", "test", "dev", "admin", "preview", "draft", "raw", "data",
    "email", "mail", "phone", "address", "zip", "city", "state_",
    "amount", "price", "qty", "quantity", "total", "discount", "coupon",
    "template", "tpl", "theme", "skin", "style", "css", "layout",
    "include", "inc", "require", "load", "import", "module", "plugin",
]

# -- XSS reflection canaries (markers, not executable exploits) --
# Each canary is a unique, inert token. If the exact token appears
# un-encoded in the response body, OFuzzX flags a possible reflection
# for manual review. No script actually executes anything here.
WL_XSS_CANARIES: List[str] = [
    "ofzxCANARY1234",
    "'ofzxCANARY1234",
    "\"ofzxCANARY1234",
    "<ofzxCANARY1234>",
    "</ofzxCANARY1234>",
    "<x ofzx=1234>",
    "ofzx\"'><1234",
    "`ofzxCANARY1234`",
    "${ofzxCANARY1234}",
    "{{ofzxCANARY1234}}",
    "javascript:ofzx1234",
    "ofzx(1234)",
    "&lt;ofzx1234&gt;",
    "%3Cofzx1234%3E",
    "ofzx\\u003c1234",
]

# -- SSTI detection canaries (arithmetic probes, no RCE) --
# These evaluate to a predictable constant ONLY in a vulnerable
# template engine. OFuzzX merely looks for the evaluated result in
# the body; it never sends engine-specific code-execution payloads.
WL_SSTI_CANARIES: List[Tuple[str, str]] = [
    ("{{1337*1338}}",     "1789306"),
    ("${1337*1338}",      "1789306"),
    ("#{1337*1338}",      "1789306"),
    ("<%= 1337*1338 %>",  "1789306"),
    ("{{7*191}}",         "1337"),
    ("${7*191}",          "1337"),
    ("#{7*191}",          "1337"),
    ("@(7*191)",          "1337"),
    ("{{'ofzx'~'ssti'}}", "ofzxssti"),
    ("${'ofzx'+'ssti'}",  "ofzxssti"),
    ("*{7*191}",          "1337"),
    ("{7*191}",           "1337"),
    ("[[${7*191}]]",      "1337"),
]

# -- Path traversal probes (structural; detection only) --
WL_TRAVERSAL: List[str] = [
    "../", "../../", "../../../", "../../../../",
    "..%2f", "..%2f..%2f", "..%2f..%2f..%2f",
    "%2e%2e%2f", "%2e%2e/", "..%252f", "..%255c",
    "..\\", "..\\..\\", "..%5c", "..%5c..%5c",
    "/etc/passwd", "../etc/passwd", "../../etc/passwd",
    "../../../etc/passwd", "../../../../etc/passwd",
    "....//", "....\\\\", "..;/", "%2e%2e%2f%2e%2e%2f",
    "/proc/self/environ", "../proc/self/environ",
    "file:///etc/passwd", "C:\\Windows\\win.ini",
    "..%c0%af", "..%c1%9c", "%c0%ae%c0%ae/",
]

# -- Backup / temp file suffixes appended to a seed name --
WL_BACKUP_SUFFIXES: List[str] = [
    ".bak", ".bak1", ".backup", ".old", ".orig", ".save", ".swp",
    ".swo", ".tmp", ".temp", ".copy", ".new", ".1", ".2", "~",
    ".gz", ".tar", ".tar.gz", ".tgz", ".zip", ".rar", ".7z",
    ".sql", ".sql.gz", ".dump", ".dmp", ".log", ".txt", ".csv",
    ".json", ".xml", ".conf", ".config", ".ini", ".yml", ".yaml",
    ".inc", ".php~", ".php.bak", ".jsp.bak", ".asp.bak", ".bkp",
    "_backup", "_old", "_bak", "_copy", ".DEFAULT", ".dist",
]

# -- REST/API verbs & resource suffixes (method/endpoint probes) --
WL_API_VERBS: List[str] = [
    "list", "all", "get", "fetch", "read", "show", "view", "detail",
    "create", "add", "new", "insert", "update", "edit", "modify",
    "delete", "remove", "destroy", "purge", "patch", "upsert",
    "search", "query", "filter", "count", "exists", "validate",
    "export", "import", "sync", "refresh", "reset", "reload",
    "enable", "disable", "activate", "deactivate", "toggle",
    "login", "logout", "refresh-token", "revoke", "verify", "confirm",
    "status", "health", "ping", "version", "info", "meta", "schema",
    "me", "self", "profile", "settings", "preferences", "config",
]

# -- Common seed file names for backup suffix mutation --
WL_SEED_FILES: List[str] = [
    "index", "config", "database", "db", "backup", "dump", "site",
    "app", "application", "web", "www", "admin", "login", "users",
    "data", "export", "settings", "wp-config", "configuration",
    "settings.py", "credentials", "secrets", ".env", "docker-compose",
]

# Registry mapping a wordlist key to (display name, payload list).
WORDLIST_REGISTRY: "OrderedDict[str, Tuple[str, List[str]]]" = OrderedDict([
    ("paths",     ("Interesting paths",      WL_PATHS)),
    ("params",    ("Parameter names",        WL_PARAMS)),
    ("xss",       ("XSS reflection canaries", WL_XSS_CANARIES)),
    ("ssti",      ("SSTI canaries",          [p for p, _ in WL_SSTI_CANARIES])),
    ("traversal", ("Path traversal probes",  WL_TRAVERSAL)),
    ("backup",    ("Backup suffixes",        WL_BACKUP_SUFFIXES)),
    ("api",       ("API verbs",              WL_API_VERBS)),
])

def builtin_wordlist(key: str) -> List[str]:
    key = (key or "").strip().lower()
    entry = WORDLIST_REGISTRY.get(key)
    return list(entry[1]) if entry else []
