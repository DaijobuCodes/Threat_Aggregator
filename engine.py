"""
Threat Intelligence Aggregator - core engine (no AI / ML).

Pipeline:
    1. load feed      -> raw text (from a file upload or a URL)
    2. parse          -> pull IOCs out with regular expressions
    3. normalize      -> clean, validate, add metadata
    4. correlate      -> count how many feeds report each IOC, assign severity
    5. blocklists     -> group IOCs by the tool that enforces them
    6. report         -> summary numbers + high-priority list
"""

import csv
import io
import ipaddress
import json
import re
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

# Severity thresholds: number of different feeds an IOC appears in
HIGH_THRESHOLD = 3     # seen in 3+ feeds  -> High
MEDIUM_THRESHOLD = 2   # seen in 2 feeds   -> Medium, otherwise Low

# Words that look like domains but are really file names / JSON keys
NOT_A_TLD = {"txt", "csv", "json", "xml", "exe", "dll", "zip", "pdf",
             "doc", "docx", "xls", "xlsx", "py", "js", "php", "html", "htm",
             "png", "jpg", "gif", "log", "bin", "dat", "tmp", "value", "type",
             "name", "id", "lnk", "iso", "img", "vbs", "hta", "scr", "msi",
             "rar", "docm", "xlsm", "bat", "elf", "apk", "jar", "one", "cab",
             "gz", "tar", "sh", "ps"}

# Allowlist: domains that must never be treated as malicious.
# Feeds often contain reference links (MITRE, vendor portals) and internal
# logs contain your own organisation's domain - add yours here.
ALLOWLIST = {
    "attack.mitre.org", "mitre.org", "virustotal.com", "otx.alienvault.com",
    "abuse.ch", "misp-project.org", "oasis-open.org", "cert-in.org.in",
    "acmecorp.in",          # sample "own organisation" domain used in the logs
}


def is_allowlisted(host):
    host = host.lower()
    return any(host == d or host.endswith("." + d) for d in ALLOWLIST)

# ---------------------------------------------------------------------------
# Regular expressions for each IOC type
# ---------------------------------------------------------------------------

RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>\]\[,]+", re.IGNORECASE)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_DOMAIN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)
RE_SHA256 = re.compile(r"\b[A-Fa-f0-9]{64}\b")
RE_SHA1 = re.compile(r"\b[A-Fa-f0-9]{40}\b")
RE_MD5 = re.compile(r"\b[A-Fa-f0-9]{32}\b")


# ---------------------------------------------------------------------------
# STEP 1: Load feeds
# ---------------------------------------------------------------------------

def fetch_url(url, timeout=15):
    """Download a feed from a URL and return its text."""
    req = urllib.request.Request(url, headers={"User-Agent": "TI-Aggregator/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def feed_to_text(content, filename=""):
    """
    Turn any supported feed format into plain text so the regex parser can
    scan it. CSV, TXT, JSON and STIX (which is JSON) are supported.
    """
    name = filename.lower()

    # JSON / STIX: collect every string value in the document
    if name.endswith(".json") or content.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(content)
            strings = []
            _collect_strings(data, strings)
            return "\n".join(strings)
        except ValueError:
            # JSON Lines (one JSON object per line, e.g. Suricata eve.json)
            strings = []
            parsed_any = False
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    _collect_strings(json.loads(line), strings)
                    parsed_any = True
                except ValueError:
                    strings.append(line)
            if parsed_any:
                return "\n".join(strings)
            # otherwise treat as plain text

    # CSV: join all cells
    if name.endswith(".csv"):
        rows = csv.reader(io.StringIO(content))
        return "\n".join(" ".join(row) for row in rows)

    # TXT and anything else
    return content


def _collect_strings(obj, out):
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_strings(v, out)
    elif isinstance(obj, str):
        out.append(obj)


# ---------------------------------------------------------------------------
# STEP 2: Parse indicators
# ---------------------------------------------------------------------------

def refang(text):
    """Undo common 'defanging' used in threat reports: hxxp, [.], (dot) ..."""
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    text = text.replace("[:]", ":").replace("[@]", "@")
    return text


def parse_indicators(text):
    """
    Extract IOCs from text. Returns a list of (type, value) tuples.
    URLs and emails are removed from the text after extraction so their
    domain part is not counted a second time as a separate domain.
    """
    text = refang(text)
    found = []

    for url in RE_URL.findall(text):
        found.append(("url", url.rstrip(".);")))
    text = RE_URL.sub(" ", text)

    for email in RE_EMAIL.findall(text):
        found.append(("email", email))
    text = RE_EMAIL.sub(" ", text)

    for h in RE_SHA256.findall(text):
        found.append(("sha256", h))
    text = RE_SHA256.sub(" ", text)
    for h in RE_SHA1.findall(text):
        found.append(("sha1", h))
    text = RE_SHA1.sub(" ", text)
    for h in RE_MD5.findall(text):
        found.append(("md5", h))

    for ip in RE_IPV4.findall(text):
        found.append(("ip", ip))
    text = RE_IPV4.sub(" ", text)

    for d in RE_DOMAIN.findall(text):
        found.append(("domain", d))

    return found


# ---------------------------------------------------------------------------
# STEP 3: Normalize & validate
# ---------------------------------------------------------------------------

def normalize(ioc_type, value):
    """
    Clean and validate one indicator.
    Returns the normalized value, or None if the indicator is invalid.
    """
    value = value.strip().strip(".,;'\"")

    if ioc_type == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        # private / loopback / reserved addresses are not useful to block
        if not ip.is_global:
            return None
        return str(ip)

    if ioc_type in ("md5", "sha1", "sha256"):
        expected = {"md5": 32, "sha1": 40, "sha256": 64}[ioc_type]
        value = value.lower()
        if len(value) != expected or not re.fullmatch(r"[0-9a-f]+", value):
            return None
        if len(set(value)) == 1:  # e.g. all zeros
            return None
        return value

    if ioc_type == "domain":
        value = value.lower().rstrip(".")
        if value.startswith("www."):
            value = value[4:]
        tld = value.rsplit(".", 1)[-1]
        if "." not in value or tld in NOT_A_TLD or not tld.isalpha():
            return None
        return value

    if ioc_type == "email":
        return value.lower()

    if ioc_type == "url":
        # lowercase scheme + host, keep the path as-is
        m = re.match(r"([a-zA-Z]+)://([^/]+)(.*)", value)
        if not m:
            return None
        return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3)}"

    return None


def category_of(ioc_type):
    """Group IOC types into broad categories (used for blocklists)."""
    if ioc_type == "ip":
        return "network"
    if ioc_type in ("url", "domain"):
        return "web"
    if ioc_type in ("md5", "sha1", "sha256"):
        return "file"
    return "email"


def process_feed(content, source_name, filename=""):
    """
    Run steps 2 and 3 on one feed.
    Returns (records, stats) where records is a dict keyed by (type, value).
    Duplicates inside the same feed are collapsed.
    """
    text = feed_to_text(content, filename)
    raw = parse_indicators(text)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    records = {}
    invalid = 0
    allowlisted = 0
    for ioc_type, value in raw:
        norm = normalize(ioc_type, value)
        if norm is None:
            invalid += 1
            continue
        if ioc_type in ("domain", "url", "email") and is_allowlisted(_host_of(ioc_type, norm)):
            allowlisted += 1
            continue
        key = (ioc_type, norm)
        if key not in records:
            records[key] = {
                "value": norm,
                "type": ioc_type,
                "category": category_of(ioc_type),
                "source": source_name,
                "timestamp": now,
            }

    stats = {
        "source": source_name,
        "raw_found": len(raw),
        "invalid": invalid,
        "allowlisted": allowlisted,
        "duplicates": len(raw) - invalid - allowlisted - len(records),
        "unique": len(records),
    }
    return records, stats


def _host_of(ioc_type, value):
    if ioc_type == "email":
        return value.split("@", 1)[1]
    if ioc_type == "url":
        return value.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    return value


# ---------------------------------------------------------------------------
# STEP 4: Correlation engine
# ---------------------------------------------------------------------------

def severity_for(feed_count):
    if feed_count >= HIGH_THRESHOLD:
        return "High"
    if feed_count >= MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"


def correlate(per_feed_records):
    """
    Merge the records of all feeds. An IOC seen in several feeds gets a
    higher severity. Returns a list sorted by feed count (highest first).
    """
    merged = {}
    for records in per_feed_records:
        for key, rec in records.items():
            if key not in merged:
                merged[key] = {
                    "value": rec["value"],
                    "type": rec["type"],
                    "category": rec["category"],
                    "sources": [],
                    "first_seen": rec["timestamp"],
                }
            if rec["source"] not in merged[key]["sources"]:
                merged[key]["sources"].append(rec["source"])

    result = []
    for rec in merged.values():
        rec["feed_count"] = len(rec["sources"])
        rec["severity"] = severity_for(rec["feed_count"])
        result.append(rec)

    result.sort(key=lambda r: (-r["feed_count"], r["type"], r["value"]))
    return result


# ---------------------------------------------------------------------------
# STEP 5: Blocklist generation
# ---------------------------------------------------------------------------

BLOCKLISTS = {
    "firewall": {"title": "Firewall (IP set)", "types": ["ip"]},
    "webfilter": {"title": "Web filter (URLs & domains)", "types": ["url", "domain"]},
    "edr": {"title": "EDR / AV (file hashes)", "types": ["md5", "sha1", "sha256"]},
    "email": {"title": "Email gateway (sender addresses)", "types": ["email"]},
}


def build_blocklists(iocs, min_severity="Low"):
    order = {"Low": 1, "Medium": 2, "High": 3}
    lists = {}
    for name, info in BLOCKLISTS.items():
        lists[name] = [
            r for r in iocs
            if r["type"] in info["types"] and order[r["severity"]] >= order[min_severity]
        ]
    return lists


def export(records, fmt):
    """Export a list of IOC records as txt, csv or json text."""
    if fmt == "txt":
        return "\n".join(r["value"] for r in records) + "\n"

    if fmt == "csv":
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["value", "type", "category", "severity", "feed_count", "sources", "first_seen"])
        for r in records:
            w.writerow([r["value"], r["type"], r["category"], r["severity"],
                        r["feed_count"], ";".join(r["sources"]), r["first_seen"]])
        return out.getvalue()

    return json.dumps(records, indent=2)


# ---------------------------------------------------------------------------
# STEP 6: Reporting
# ---------------------------------------------------------------------------

def build_report(feed_stats, iocs):
    by_type = {}
    by_sev = {"High": 0, "Medium": 0, "Low": 0}
    for r in iocs:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
        by_sev[r["severity"]] += 1

    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "feeds_processed": len(feed_stats),
        "feed_stats": feed_stats,
        "total_unique": len(iocs),
        "by_type": by_type,
        "by_severity": by_sev,
        "repeated": [r for r in iocs if r["feed_count"] >= MEDIUM_THRESHOLD],
    }


def report_as_text(report):
    lines = [
        "=" * 60,
        "THREAT INTELLIGENCE REPORT",
        "=" * 60,
        f"Generated: {report['generated']}",
        "",
        "1. FEEDS PROCESSED",
        "-" * 60,
    ]
    for s in report["feed_stats"]:
        lines.append(f"  {s['source']}: {s['unique']} unique IOCs "
                     f"({s['raw_found']} found, {s['invalid']} invalid, "
                     f"{s.get('allowlisted', 0)} allowlisted, {s['duplicates']} duplicates)")
    lines += ["", "2. SUMMARY", "-" * 60,
              f"  Total unique indicators: {report['total_unique']}"]
    for t, c in sorted(report["by_type"].items()):
        lines.append(f"    {t:<8} {c}")
    lines.append("  By severity:")
    for sev, c in report["by_severity"].items():
        lines.append(f"    {sev:<8} {c}")

    lines += ["", "3. HIGH-PRIORITY REPEATED INDICATORS", "-" * 60]
    if not report["repeated"]:
        lines.append("  None - no indicator appeared in more than one feed.")
    for r in report["repeated"]:
        lines.append(f"  [{r['severity']:<6}] {r['type']:<7} {r['value']}")
        lines.append(f"           seen in {r['feed_count']} feeds: {', '.join(r['sources'])}")
    lines.append("")
    return "\n".join(lines)
