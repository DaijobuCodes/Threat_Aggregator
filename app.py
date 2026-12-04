"""
Threat Intelligence Aggregator - Flask web app.

Run:
    pip install flask
    python app.py
Then open http://127.0.0.1:5000
"""

import json
import os

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, url_for

import engine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB upload limit

SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "sample_feeds")

# Results of the last run are kept in memory (simple single-user app)
STATE = {"iocs": [], "report": None, "errors": []}

# Short descriptions shown on the sample feed cards (matched by file name prefix)
SAMPLE_INFO = {
    "01": ("Botnet C2 IPs", "Like abuse.ch Feodo Tracker"),
    "02": ("Malware URLs", "Like URLhaus"),
    "03": ("Malware hashes", "Like MalwareBazaar"),
    "04": ("Phishing URLs", "Like OpenPhish"),
    "05": ("Compromised IPs", "Like Emerging Threats"),
    "06": ("OTX pulse", "AlienVault OTX export"),
    "07": ("MISP event", "MISP event export"),
    "08": ("CERT STIX 2.1 bundle", "Government CERT feed"),
    "09": ("CERT advisory", "Text advisory, defanged IOCs"),
    "10": ("Suricata IDS alerts", "eve.json, one record per line"),
    "11": ("Firewall threat log", "Palo Alto style export"),
    "12": ("Email quarantine report", "Email gateway export"),
}


def list_samples():
    """Describe every file in sample_feeds/ for the load page."""
    samples = []
    if not os.path.isdir(SAMPLE_DIR):
        return samples
    for name in sorted(os.listdir(SAMPLE_DIR)):
        path = os.path.join(SAMPLE_DIR, name)
        if not os.path.isfile(path):
            continue
        title, note = SAMPLE_INFO.get(name[:2], (os.path.splitext(name)[0].replace("_", " "), "Sample feed"))
        with open(path, encoding="utf-8", errors="ignore") as fh:
            content = fh.read()
        _, stats = engine.process_feed(content, name, name)
        samples.append({
            "name": name,
            "title": title,
            "note": note,
            "format": os.path.splitext(name)[1].lstrip(".").upper(),
            "size_kb": max(1, round(os.path.getsize(path) / 1024)),
            "count": stats["unique"],
        })
    return samples


def run_pipeline(feeds):
    """feeds: list of (source_name, filename, content)."""
    per_feed, stats, errors = [], [], []
    for source, filename, content in feeds:
        try:
            records, s = engine.process_feed(content, source, filename)
            per_feed.append(records)
            stats.append(s)
        except Exception as e:  # keep going if one feed is broken
            errors.append(f"{source}: {e}")

    iocs = engine.correlate(per_feed)
    STATE["iocs"] = iocs
    STATE["report"] = engine.build_report(stats, iocs)
    STATE["errors"] = errors


def read_sample(name):
    """Return the text of a sample feed. Only names that exist in sample_feeds/ are allowed."""
    if name not in os.listdir(SAMPLE_DIR):
        abort(404)
    with open(os.path.join(SAMPLE_DIR, name), encoding="utf-8", errors="ignore") as fh:
        return fh.read()


@app.route("/")
def index():
    return render_template("index.html", samples=list_samples())


@app.route("/samples/<name>/preview")
def sample_preview(name):
    """First lines of a sample feed, shown in the browser before running."""
    lines = read_sample(name).splitlines()
    return jsonify(name=name, total_lines=len(lines), text="\n".join(lines[:60]),
                   truncated=len(lines) > 60)


@app.route("/analyze", methods=["POST"])
def analyze():
    feeds, errors = [], []

    # bundled sample feeds ticked on the page
    for name in request.form.getlist("samples"):
        feeds.append((name, name, read_sample(name)))

    # uploaded files
    for f in request.files.getlist("files"):
        if f and f.filename:
            content = f.read().decode("utf-8", errors="ignore")
            feeds.append((f.filename, f.filename, content))

    # feed URLs, one per line
    for url in request.form.get("urls", "").splitlines():
        url = url.strip()
        if not url:
            continue
        try:
            feeds.append((url, url, engine.fetch_url(url)))
        except Exception as e:
            errors.append(f"Could not fetch {url}: {e}")

    # pasted text
    pasted = request.form.get("pasted", "").strip()
    if pasted:
        feeds.append(("pasted-text", "pasted.txt", pasted))

    if not feeds:
        return render_template("index.html", samples=list_samples(),
                               error="Pick at least one feed (sample, file, URL or pasted text).")

    run_pipeline(feeds)
    STATE["errors"] = errors + STATE["errors"]
    return redirect(url_for("results"))


@app.route("/sample")
def sample():
    """Shortcut: run the pipeline on all bundled sample feeds."""
    feeds = [(n, n, read_sample(n)) for n in sorted(os.listdir(SAMPLE_DIR))]
    run_pipeline(feeds)
    return redirect(url_for("results"))


@app.route("/results")
def results():
    if STATE["report"] is None:
        return redirect(url_for("index"))

    blocklists = engine.build_blocklists(STATE["iocs"])
    blocklist_high = engine.build_blocklists(STATE["iocs"], "High")
    return render_template(
        "results.html",
        report=STATE["report"],
        iocs=STATE["iocs"],
        errors=STATE["errors"],
        blocklists=blocklists,
        blocklist_high=blocklist_high,
        blocklist_info=engine.BLOCKLISTS,
        top=[r for r in STATE["iocs"] if r["severity"] == "High"][:6],
    )


MIME = {"txt": "text/plain", "csv": "text/csv", "json": "application/json"}


@app.route("/export/blocklist/<name>.<fmt>")
def export_blocklist(name, fmt):
    if name not in engine.BLOCKLISTS or fmt not in MIME:
        return "Not found", 404
    min_sev = request.args.get("min", "Low")
    if min_sev not in ("Low", "Medium", "High"):
        min_sev = "Low"
    records = engine.build_blocklists(STATE["iocs"], min_sev)[name]
    return _download(engine.export(records, fmt), f"blocklist_{name}.{fmt}", fmt)


@app.route("/export/iocs.<fmt>")
def export_iocs(fmt):
    if fmt not in MIME:
        return "Not found", 404
    return _download(engine.export(STATE["iocs"], fmt), f"ioc_database.{fmt}", fmt)


@app.route("/export/report.<fmt>")
def export_report(fmt):
    if STATE["report"] is None:
        return redirect(url_for("index"))
    if fmt == "txt":
        body = engine.report_as_text(STATE["report"])
    elif fmt == "json":
        body = json.dumps(STATE["report"], indent=2)
    else:
        return "Not found", 404
    return _download(body, f"ti_report.{fmt}", fmt)


def _download(body, filename, fmt):
    return Response(body, mimetype=MIME[fmt],
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


if __name__ == "__main__":
    # Local use: debug on, localhost only.
    # On a host like Render, PORT is set, so listen on all interfaces with debug off.
    # (Better still: start with gunicorn, see README.)
    port = os.environ.get("PORT")
    if port:
        app.run(host="0.0.0.0", port=int(port), debug=False)
    else:
        app.run(debug=True)
