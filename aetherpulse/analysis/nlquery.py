"""Natural language questions over the telemetry.

A security analyst should not have to remember the column names to ask
"show me every curl or wget in the last day". This module turns a
question written in Arabic (or English) into the SQL that answers it,
and explains in plain language what it understood.

The translator is deliberately *transparent* rather than magical: every
question is parsed into a small set of explicit slots - a time window,
the programs that were mentioned, the entities that were mentioned and
the intent - and the SQL is generated from those slots. The explanation
is always shown next to the result so the analyst can verify the
interpretation instead of trusting it.

Supported slots
---------------
time window   "آخر 24 ساعة", "في آخر يوم", "last 2 hours", "منذ 10 دقائق"
programs      "curl أو wget", "using bash", "any command with nmap"
entities      an IP address, a port, a PID, a user name, a path
intent        count / list / timeline / alerts / incidents / hosts
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# --------------------------------------------------------------------------
# normalisation
# --------------------------------------------------------------------------
_DIACRITICS = re.compile(r"[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]")
_ARABIC_DIGITS = {
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
    "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
    "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9",
}

#: Words that carry no filter meaning.
STOPWORDS = {
    # Arabic
    "وريني", "وري", "show", "me", "give", "list", "all", "the", "every",
    "من", "في", "على", "الى", "الي", "عن", "مع", "او", "أو", "و", "يا",
    "كل", "كله", "كلها", "أي", "اي", "شي", "شيء", "thing", "things",
    "المحاولات", "محاولة", "محاوله", "الاحداث", "احداث", "العمليات",
    "عملية", "تنبيهات", "تنبيه", "الحوادث", "حادثة", "حوادث",
    "استعملت", "استعمل", "استخدام", "استخدم", "شغلت", "شغل", "نفذ",
    "نفذت", "تشغيل", "STDIN", "stdin", "اللي", "الذي", "التي",
    "خلال", "منذ", "اخر", "آخر", "فـ", "متى", "كم", "عدد",
    "where", "when", "who", "what", "which", "how", "many", "much",
    "attempts", "attempt", "events", "event", "alerts", "alert",
    "incidents", "incident", "used", "using", "use", "ran", "run",
    "commands", "command", "processes", "process", "connections",
    "connection", "last", "past", "recent", "within", "during", "from",
    "to", "of", "on", "at", "is", "are", "was", "were", "has", "have",
    "and", "or", "not", "no", "yes", "showme", "tell", "find", "search",
}

#: Programs an analyst is likely to ask about.
KNOWN_PROGRAMS = {
    "curl", "wget", "bash", "sh", "zsh", "dash", "ksh", "python",
    "python3", "perl", "ruby", "php", "node", "nc", "ncat", "netcat",
    "socat", "ssh", "scp", "sftp", "base64", "openssl", "xxd", "dd",
    "tar", "zip", "unzip", "gzip", "bzip2", "xz", "chmod", "chown",
    "sudo", "su", "systemctl", "crontab", "at", "kill", "ps", "top",
    "netstat", "ss", "ifconfig", "ip", "whoami", "id", "env", "printenv",
    "vim", "vi", "nano", "less", "more", "cat", "awk", "sed", "grep",
    "find", "ls", "stat", "lsof", "docker", "podman", "kubectl", "crictl",
    "nsenter", "unshare", "systemd-run", "screen", "tmux", "nohup",
    "setsid", "nmap", "masscan", "tcpdump", "tshark", "wireshark",
    "hydra", "john", "hashcat", "sqlmap", "msfconsole", "meterpreter",
    "chisel", "frpc", "ngrok", "gost", "sshd", "nginx", "apache2",
    "httpd", "mysqld", "postgres", "redis-server", "xmrig", "minerd",
    "cpuminer", "strace", "ltrace", "gdb", "objdump", "readelf",
}

#: Units of time, in Arabic and English.
TIME_UNITS = {
    "ثانية": 1, "ثانيه": 1, "ثواني": 1, "second": 1, "seconds": 1,
    "sec": 1, "s": 1,
    "دقيقة": 60, "دقيقه": 60, "دقائق": 60, "دقيقتان": 120,
    "minute": 60, "minutes": 60, "min": 60, "m": 60,
    "ساعة": 3600, "ساعه": 3600, "ساعات": 3600, "ساعتين": 7200,
    "hour": 3600, "hours": 3600, "hr": 3600, "h": 3600,
    "يوم": 86400, "ايام": 86400, "أيام": 86400, "يومين": 172800,
    "day": 86400, "days": 86400,
    "اسبوع": 604800, "اسابيع": 604800, "أسبوع": 604800, "أسابيع": 604800,
    "week": 604800, "weeks": 604800,
    "شهر": 2592000, "اشهر": 2592000, "أشهر": 2592000, "شهرين": 5184000,
    "month": 2592000, "months": 2592000,
}

#: Phrases that mark the beginning of a past time window.
PAST_MARKERS = (
    "اخر", "آخر", "last", "past", "recent", "منذ", "خلال", "within",
    "during", "من ",
)

#: Intent keywords.
INTENT_WORDS: dict[str, tuple[str, ...]] = {
    "count": ("كم", "عدد", "العدد", "how many", "count", "totals"),
    "alerts": ("تنبيه", "تنبيهات", "alert", "alerts", "الtriages"),
    "incidents": ("حادثه", "حادثة", "حوادث", "incident", "incidents"),
    "hosts": ("مضيف", "مضيفين", "host", "hosts", "which machines"),
    "connections": ("اتصال", "اتصالات", "connection", "connections",
                    "connect", "connects"),
    "dns": ("dns", "نطاقات", "استعلام", "query"),
}


def normalize(text: str) -> str:
    """Fold Arabic and English orthography into one comparable form."""
    lowered = text.strip().lower()
    lowered = _DIACRITICS.sub("", lowered)
    for source, target in _ARABIC_DIGITS.items():
        lowered = lowered.replace(source, target)
    replacements = {
        "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا",
        "ى": "ي", "ئ": "ي", "ة": "ه", "ؤ": "و",
    }
    for source, target in replacements.items():
        lowered = lowered.replace(source, target)
    # Keep the Arabic letters, drop the punctuation that carries no
    # meaning for the analysis.
    lowered = re.sub(r"[^\w\s\.\-:/\.@]", " ", lowered, flags=re.UNICODE)
    return re.sub(r"\s+", " ", lowered).strip()


# --------------------------------------------------------------------------
# slot extraction
# --------------------------------------------------------------------------
@dataclass(slots=True)
class Translation:
    """The parsed question and the SQL that answers it."""

    sql: str = ""
    params: list[Any] = field(default_factory=list)
    explanation: str = ""
    intent: str = "list"
    table: str = "signals"
    window_seconds: float = 86400.0
    programs: list[str] = field(default_factory=list)
    entities: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "sql": self.sql,
            "params": list(self.params),
            "explanation": self.explanation,
            "intent": self.intent,
            "table": self.table,
            "window_seconds": self.window_seconds,
            "programs": list(self.programs),
            "entities": dict(self.entities),
            "confidence": round(self.confidence, 2),
            "error": self.error,
        }


def extract_window(text: str) -> tuple[float, str]:
    """Find the time window the question asks about."""
    # "آخر 24 ساعة" / "last 24 hours" / "24h"
    match = re.search(r"(\d+)\s*(?:ساعه|ساعات|ساعة|hour|hours|hr|h)\b", text)
    if match:
        return int(match.group(1)) * 3600, f"آخر {match.group(1)} ساعة"
    match = re.search(r"(\d+)\s*(?:دقيقه|دقائق|دقيقة|minute|minutes|min)\b", text)
    if match:
        return int(match.group(1)) * 60, f"آخر {match.group(1)} دقيقة"
    match = re.search(r"(\d+)\s*(?:يوم|ايام|أيام|day|days)\b", text)
    if match:
        return int(match.group(1)) * 86400, f"آخر {match.group(1)} يوم"
    match = re.search(r"(\d+)\s*(?:اسبوع|اسابيع|أسبوع|أسابيع|week|weeks)\b", text)
    if match:
        return int(match.group(1)) * 604800, f"آخر {match.group(1)} أسبوع"
    match = re.search(r"(\d+)\s*(?:شهر|اشهر|أشهر|month|months)\b", text)
    if match:
        return int(match.group(1)) * 2592000, f"آخر {match.group(1)} شهر"
    match = re.search(r"(\d+)\s*(?:ثانيه|ثواني|ثانية|second|seconds|sec)\b", text)
    if match:
        return int(match.group(1)), f"آخر {match.group(1)} ثانية"
    # A bare unit with no number means "one unit".
    for unit, seconds in (("ساعه", 3600), ("ساعة", 3600), ("ساعات", 3600),
                          ("hour", 3600), ("hours", 3600)):
        if re.search(rf"\b{unit}\b", text):
            return seconds, "آخر ساعة"
    for unit, seconds in (("يوم", 86400), ("day", 86400), ("days", 86400)):
        if re.search(rf"\b{unit}\b", text):
            return seconds, "آخر يوم"
    for unit, seconds in (("دقيقه", 60), ("دقيقة", 60), ("minute", 60),
                          ("minutes", 60)):
        if re.search(rf"\b{unit}\b", text):
            return seconds, "آخر دقيقة"
    return 86400.0, "آخر 24 ساعة"


def extract_programs(text: str) -> list[str]:
    """The programs the question mentions."""
    found: list[str] = []
    # Quoted strings are always taken literally.
    for quoted in re.findall(r"[\"'`]([^\"'`]{1,64})[\"'`]", text):
        cleaned = quoted.strip()
        if cleaned and cleaned not in found:
            found.append(cleaned)
    for token in re.findall(r"[a-zA-Z0-9_.\-/]{2,32}", text):
        lowered = token.lower()
        if lowered in STOPWORDS:
            continue
        if lowered in KNOWN_PROGRAMS and lowered not in found:
            found.append(lowered)
    return found


def extract_entities(text: str) -> dict[str, Any]:
    """IPs, ports, PIDs, users and paths mentioned in the question."""
    entities: dict[str, Any] = {}
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if ips:
        entities["ips"] = ips
    cidrs = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", text)
    if cidrs:
        entities["cidrs"] = cidrs
    ports = re.findall(r"(?:port|منفذ|بورت)\s*(\d{1,5})", text)
    if not ports:
        ports = re.findall(r":(\d{2,5})\b", text)
    if ports:
        entities["ports"] = [int(port) for port in ports]
    pids = re.findall(r"(?:pid|process id|رقم العمليه|رقم العملية)\s*(\d+)", text)
    if pids:
        entities["pids"] = [int(pid) for pid in pids]
    paths = re.findall(r"(?:^|\s)(/[a-zA-Z0-9_.\-/]{2,120})", text)
    if paths:
        entities["paths"] = paths
    return entities


def detect_intent(text: str) -> str:
    """What does the analyst want: a count, a list, a timeline?"""
    for intent, words in INTENT_WORDS.items():
        for word in words:
            if word in text:
                return intent
    if re.search(r"\bمتي|متى|when\b", text) or "متى" in text:
        return "timeline"
    return "list"


# --------------------------------------------------------------------------
# SQL generation
# --------------------------------------------------------------------------
_LIST_COLUMNS = {
    "signals": ("time", "category", "action", "process", "cmdline",
                "user", "src_ip", "dst_ip", "dst_port", "severity"),
    "alerts": ("time", "rule", "title", "severity", "stage", "mitre_json",
               "process", "cmdline", "src_ip", "dst_ip"),
    "incidents": ("first_time", "last_time", "severity", "score", "title",
                  "status", "summary"),
    "timeline": ("time", "incident_id", "stage", "title", "actor",
                 "description"),
}


def _quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_sql(intent: str, table: str, window: float, programs: list[str],
              entities: dict[str, Any], *, limit: int = 200) -> tuple[str, list[Any]]:
    """Build the SQL and its parameters."""
    params: list[Any] = []
    where: list[str] = []

    if table == "incidents":
        where.append("last_seen >= ?")
        params.append(0.0)  # replaced below with a computed epoch
    elif table == "timeline" or table == "alerts":
        where.append("ts >= ?")
        params.append(0.0)
    else:
        where.append("ts >= ?")
        params.append(0.0)

    if programs:
        clauses = []
        for program in programs:
            clauses.append("(cmdline LIKE ? OR process LIKE ? OR exe LIKE ?)")
            params.extend([f"%{program}%"] * 3)
        where.append("(" + " OR ".join(clauses) + ")")
        where.append("category = 'process'")

    for ip in entities.get("ips", []):
        where.append("(src_ip = ? OR dst_ip = ?)")
        params.extend([ip, ip])
    for port in entities.get("ports", []):
        where.append("dst_port = ?")
        params.append(port)
    for pid in entities.get("pids", []):
        where.append("pid = ?")
        params.append(pid)
    for path in entities.get("paths", []):
        where.append("(cmdline LIKE ? OR file LIKE ?)")
        params.extend([f"%{path}%"] * 2)

    if intent == "count":
        columns = "count(*) AS count"
    elif intent == "timeline":
        columns = ", ".join(_LIST_COLUMNS.get(table, _LIST_COLUMNS["signals"]))
    else:
        columns = ", ".join(_LIST_COLUMNS.get(table, _LIST_COLUMNS["signals"]))

    sql = f"SELECT {columns} FROM {table}"
    if where:
        sql += " WHERE " + " AND ".join(where)
    if intent == "count":
        sql += " LIMIT ?"
    else:
        order = "last_seen" if table == "incidents" else "ts"
        sql += f" ORDER BY {order} DESC LIMIT ?"
    params.append(limit)
    return sql, params


def translate(question: str, *, limit: int = 200) -> Translation:
    """Translate a question into SQL."""
    result = Translation()
    text = normalize(question)
    if not text:
        result.error = "the question is empty"
        return result

    result.window_seconds, window_label = extract_window(text)
    result.programs = extract_programs(text)
    result.entities = extract_entities(text)
    result.intent = detect_intent(text)

    if "alert" in result.intent or "تنبيه" in text or "الert" in text:
        result.table = "alerts"
    elif "incident" in result.intent or "حادث" in text:
        result.table = "incidents"
    elif result.intent == "timeline" and "timeline" in text:
        result.table = "timeline"
    else:
        result.table = "signals"

    sql, params = build_sql(result.intent, result.table, result.window_seconds,
                            result.programs, result.entities, limit=limit)
    # The window is applied as a parameter, computed now.
    import time as _time
    cutoff = _time.time() - result.window_seconds
    params = [cutoff if value == 0.0 and index == 0 else value
              for index, value in enumerate(params)]
    result.sql = sql
    result.params = params

    parts = [f"الجدول: {result.table}", f"النافذة الزمنية: {window_label}"]
    if result.programs:
        parts.append("البرامج: " + "، ".join(result.programs))
    if result.entities:
        parts.append("الكيانات: " + ", ".join(
            f"{key}={value}" for key, value in result.entities.items()))
    parts.append(f"النية: {result.intent}")
    result.explanation = " | ".join(parts)

    score = 0.3
    if result.programs:
        score += 0.3
    if any(marker in text for marker in PAST_MARKERS):
        score += 0.15
    if result.entities:
        score += 0.15
    if result.intent != "list":
        score += 0.1
    result.confidence = min(score, 0.99)
    return result


def suggest(question: str) -> list[str]:
    """SQL suggestions for a question that could not be parsed well."""
    hints: list[str] = []
    text = normalize(question)
    if not extract_programs(text):
        hints.append("لم يتم التعرف على أي برنامج - "
                     "اذكر اسم البرنامج مثل curl أو wget")
    if not any(marker in text for marker in PAST_MARKERS):
        hints.append("لم يتم تحديد نافذة زمنية - تم افتراض آخر 24 ساعة")
    return hints
