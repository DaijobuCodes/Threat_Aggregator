# Threat Intelligence Aggregator (Non-AI)

A simple Flask web app that collects IOC feeds, parses and normalizes indicators,
correlates them across feeds, and produces blocklists and a threat report.
It uses no AI or machine learning, only regular expressions and plain rules.

## Run it

```bash
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. Then either upload feeds or click **Run with sample feeds**.

## Deploy on Render (free web service)

| Setting | Value |
|---|---|
| Build Command | `pip install -r requirements.txt` |
| Start Command | `gunicorn app:app --workers 1 --bind 0.0.0.0:$PORT` |

Use a single worker: results are kept in memory, so more workers would not share them.
Results are shared by all visitors, so keep a public copy for demo data only.

## Using the web UI

- **Load feeds page:** the Sample feeds tab lists every file in `sample_feeds/`. Tick the feeds you want
  (or Select all), click Preview to read a feed in the browser, then Run aggregation.
  Drop your own files into `sample_feeds/` and they show up on the page automatically.
  You can also upload files, enter URLs or paste text, and combine them with the samples.
- **Results page:** four tabs (Overview, Repeated, Blocklists & export, All indicators).
  Long tables are paged and the All indicators tab has search and type/severity filters.
  The Blocklists tab can limit all downloads to Medium+ or High only.

## How it works (engine.py)

| Step | Function | What it does |
|---|---|---|
| 1. Load feeds | `fetch_url`, `feed_to_text` | Files, URLs or pasted text. TXT, CSV, JSON, STIX 2.x |
| 2. Parse | `parse_indicators` | Regex extraction of IPs, URLs, domains, emails, MD5/SHA1/SHA256. Refangs `hxxp`, `[.]` |
| 3. Normalize | `normalize`, `process_feed` | Validates (e.g. `ipaddress`, hash length), lowercases, drops private IPs and duplicates, adds source/timestamp/category |
| 4. Correlate | `correlate` | Counts how many feeds report each IOC. 3+ feeds = High, 2 = Medium, 1 = Low |
| 5. Blocklists | `build_blocklists`, `export` | Firewall (IPs), Web filter (URLs/domains), EDR (hashes), Email. TXT/CSV/JSON |
| 6. Report | `build_report`, `report_as_text` | Feed summary, totals, repeated high-priority IOCs |

To change the severity thresholds, edit `HIGH_THRESHOLD` and `MEDIUM_THRESHOLD` at the top of `engine.py`.

## Project layout

```
app.py            Flask routes (upload, results, exports)
engine.py         Parsing / normalization / correlation / blocklists / report
templates/        HTML pages
static/style.css  Styling
sample_feeds/     12 test feeds in realistic formats (see below)
```

## Sample feeds

All indicators are fictional and generated for testing. Each feed has 24+ valid
indicators, and some indicators are shared across feeds so correlation produces
High (3+ feeds, some in 5-9 feeds), Medium and Low results.

| File | Modelled on | Format |
|---|---|---|
| 01_botnet_c2_ipblocklist.csv | abuse.ch Feodo Tracker | CSV with `#` comment header |
| 02_malware_urls.csv | URLhaus recent URLs | CSV |
| 03_malware_hashes.csv | MalwareBazaar export | CSV (SHA256/MD5/SHA1 per sample) |
| 04_phishing_urls.txt | OpenPhish community feed | one URL per line |
| 05_compromised_ips.txt | Emerging Threats compromised IPs | one IP per line |
| 06_otx_pulse_export.json | AlienVault OTX pulse | JSON |
| 07_misp_event.json | MISP event export | JSON |
| 08_cert_stix21_bundle.json | Government CERT feed | STIX 2.1 bundle |
| 09_cert_advisory.txt | CERT security advisory | text with defanged IOCs |
| 10_suricata_eve_alerts.json | Suricata IDS eve.json | JSON Lines |
| 11_firewall_threat_log.csv | Palo Alto threat log export | CSV |
| 12_email_gateway_quarantine.csv | Email gateway quarantine report | CSV |

The internal logs (10-12) contain private IPs and your own mail domain. These are
removed by validation (private IPs) and by the `ALLOWLIST` in `engine.py`, which
also drops reference links such as MITRE ATT&CK pages. Add your own domain to it.

## Limitations of this first version

- Results are held in memory (last run only, single user). No database yet.
- IPv4 only. STIX is read by scanning its pattern strings, not by a full STIX library. No TAXII client.
