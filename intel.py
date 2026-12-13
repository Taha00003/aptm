"""Local read-only advisory lookup. Feed URLs never include a user's query."""
import csv
import gzip
import io
import json
import re
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.request import Request, urlopen

DB = Path(__file__).resolve().parent / "private" / "intel.sqlite"
HOUR = 3600
LOCK = threading.Lock()
CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MITRE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
FIRST = "https://epss.cyentia.com/epss_scores-current.csv.gz"
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
ID = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def connect():
    return sqlite3.connect(DB, timeout=30)


def init():
    DB.parent.mkdir(exist_ok=True)
    with closing(connect()) as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS feeds(name TEXT PRIMARY KEY, checked INTEGER, stamp TEXT, error TEXT);
        CREATE TABLE IF NOT EXISTS issues(id TEXT PRIMARY KEY, published TEXT, modified TEXT, severity TEXT, summary TEXT);
        CREATE INDEX IF NOT EXISTS newest ON issues(published DESC);
        CREATE TABLE IF NOT EXISTS kev(id TEXT PRIMARY KEY, added TEXT, title TEXT, action TEXT);
        CREATE TABLE IF NOT EXISTS defenses(id TEXT PRIMARY KEY, title TEXT, summary TEXT, stamp TEXT);
        CREATE TABLE IF NOT EXISTS scores(id TEXT PRIMARY KEY, score REAL);
        """)


def download(url):
    with urlopen(Request(url, headers={"User-Agent":"APTM-local-review/0.2"}), timeout=80) as r:
        if not r.url.startswith("https://"):
            raise ValueError("Invalid redirect")
        raw = r.read(125_000_001)
        if len(raw) > 125_000_000:
            raise ValueError("Feed too large")
    if raw.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as z:
            raw = z.read(750_000_001)
            if len(raw) > 750_000_000:
                raise ValueError("Feed too large")
    return raw


def nvd_rows(raw):
    # Decode one record at a time to keep memory bounded on annual feeds.
    text = raw.decode("utf-8-sig")
    header, sep, body = text.partition('"vulnerabilities"')
    if not sep:
        raise ValueError("Missing records")
    meta = json.loads(header + '"vulnerabilities":[]}')
    del text
    pos = body.index("[") + 1
    decoder = json.JSONDecoder()
    rows = []
    for _ in range(meta["resultsPerPage"]):
        pos = body.index("{", pos)
        item, pos = decoder.raw_decode(body, pos)
        c = item["cve"]
        if not ID.fullmatch(c["id"]):
            raise ValueError("Invalid identifier")
        severity = "Unrated"
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            scores = c.get("metrics", {}).get(key, [])
            if scores:
                metric = scores[0]["cvssData"]
                severity = f'{metric.get("baseSeverity","")} {metric["baseScore"]}/10'
                break
        description = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        rows.append((c["id"], c["published"], c["lastModified"], severity,
                     "" if c["vulnStatus"] == "Rejected" else description[:3000]))
    if not rows or not re.fullmatch(r"\s*\]\s*\}\s*", body[pos:]):
        raise ValueError("Incomplete records")
    return meta["timestamp"][:10], rows


def parse(name, data):
    if name.startswith("NVD"):
        return nvd_rows(data)
    if name == "FIRST EPSS":
        stream = io.StringIO(data.decode("utf8"))
        stamp = stream.readline().split("score_date:")[1][:10]
        rows = [(r["cve"], float(r["epss"])) for r in csv.DictReader(stream)]
        if len(rows) < 10000 or any(not ID.fullmatch(k) or not 0 <= v <= 1 for k,v in rows):
            raise ValueError("Invalid scores")
        return stamp, rows
    doc = json.loads(data)
    if name == "CISA KEV":
        rows = [(r["cveID"], r["dateAdded"], r["vulnerabilityName"], r["requiredAction"])
                for r in doc["vulnerabilities"]]
        if len(rows) != doc["count"] or not rows:
            raise ValueError("Incomplete catalog")
        return doc["dateReleased"][:10], rows
    rows = []
    for obj in doc["objects"]:
        if obj["type"] != "course-of-action" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        key = obj["external_references"][0]["external_id"]
        if re.fullmatch("M[0-9]{4}", key):
            rows.append((key, obj["name"], obj["description"][:2000], obj["modified"][:10]))
    return max(row[-1] for row in rows), rows


def recent_api():
    end = datetime.now(timezone.utc).replace(minute=0,second=0,microsecond=0)
    start = end - timedelta(days=5)
    fmt = "%Y-%m-%dT%H:00:00.000"
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=" +
           start.strftime(fmt) + "&pubEndDate=" + end.strftime(fmt))
    rows = []
    for page in range(12):
        if page:
            time.sleep(6.5)
        raw = download(url + "&startIndex=" + str(len(rows)))
        meta = json.loads(raw.partition(b'"vulnerabilities"')[0] + b'"vulnerabilities":[]}')
        if meta["startIndex"] != len(rows):
            raise ValueError("Missing page")
        if meta["totalResults"] == 0:
            return meta["timestamp"][:10], []
        stamp, batch = nvd_rows(raw)
        rows.extend(batch)
        if len(rows) >= meta["totalResults"]:
            return stamp, rows
    raise ValueError("Incomplete publication window")


def update(name, url):
    try:
        stamp, rows = recent_api() if name == "NVD API" else parse(name, download(url))
        datetime.fromisoformat(stamp)
        with closing(connect()) as db, db:
            previous = db.execute("SELECT stamp FROM feeds WHERE name=?", (name,)).fetchone()
            if previous and previous[0] and stamp < previous[0]:
                raise ValueError("Older snapshot")
            if name.startswith("NVD"):
                db.executemany("""INSERT INTO issues VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                    published=excluded.published,modified=excluded.modified,severity=excluded.severity,
                    summary=excluded.summary WHERE excluded.modified>=issues.modified""", rows)
            else:
                table = {"CISA KEV":"kev", "MITRE":"defenses", "FIRST EPSS":"scores"}[name]
                db.execute("DELETE FROM " + table)
                db.executemany("INSERT INTO " + table + " VALUES(" + ",".join("?" * len(rows[0])) + ")", rows)
            db.execute("INSERT OR REPLACE INTO feeds VALUES(?,?,?,NULL)", (name, int(time.time()), stamp))
    except Exception as exc:
        with closing(connect()) as db, db:
            db.execute("""INSERT INTO feeds VALUES(?,0,NULL,?) ON CONFLICT(name)
                        DO UPDATE SET error=excluded.error""", (name, type(exc).__name__))


def feeds():
    year = datetime.now(timezone.utc).year
    return {"CISA KEV":CISA, "NVD API":None, "NVD recent":NVD.format("recent"), "NVD modified":NVD.format("modified"),
            "MITRE":MITRE, "FIRST EPSS":FIRST,
            **{f"NVD {y}":NVD.format(y) for y in range(year, 2023, -1)}}


def sync(manual=False):
    if not LOCK.acquire(False):
        return
    try:
        with closing(connect()) as db:
            last = dict(db.execute("SELECT name,checked FROM feeds"))
        for name,url in feeds().items():
            age = time.time() - last.get(name,0)
            archive = name[-4:].isdigit()
            interval = 24*HOUR if archive or name in ("MITRE","FIRST EPSS") else 2*HOUR
            if age >= interval or (manual and not archive and age >= 120):
                update(name,url)
    finally:
        LOCK.release()


def start():
    init()
    def worker():
        while True:
            sync()
            time.sleep(2*HOUR)
    threading.Thread(target=worker, daemon=True).start()


def status():
    with closing(connect()) as db:
        sources = list(db.execute("SELECT * FROM feeds ORDER BY name"))
        counts = [db.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] for t in ("issues WHERE summary!=''", "kev", "defenses", "scores")]
    return dict(busy=LOCK.locked(), sources=sources, counts=counts, expected=len(feeds()))


def lookup(question):
    q = question.lower()
    match = ID.search(q)
    with closing(connect()) as db:
        stamps = dict(db.execute("SELECT name,stamp FROM feeds"))
        stale = db.execute("""SELECT count(*) FROM feeds WHERE error IS NOT NULL OR checked < ?
                           OR (name IN ('NVD API','CISA KEV','NVD modified','NVD recent') AND checked < ?)""",
                           (time.time()-27*HOUR,time.time()-3*HOUR)).fetchone()[0]
        note = "Some sources may be missing or outdated. " if stale or len(stamps)<len(feeds()) else ""
        stamp = max((v for k,v in stamps.items() if k.startswith("NVD") and v), default="unknown")
        refs = []
        if match or re.search(r"\b(cves?|advisories|security news|security updates|latest vulnerabilities|kev|epss)\b", q):
            kev = "kev" in q or "exploited" in q
            if match:
                ids = [match.group().upper()]
            elif kev:
                ids = [r[0] for r in db.execute("SELECT id FROM kev ORDER BY added DESC,id LIMIT 3")]
            else:
                ids = [r[0] for r in db.execute("SELECT id FROM issues WHERE summary!='' ORDER BY published DESC LIMIT 3")]
            if not ids:
                return dict(answer="No matching records cached yet. Check the update panel.", sources=[])
            lines = []
            for key in ids:
                item = db.execute("SELECT published,severity,summary FROM issues WHERE id=? AND summary!=''",(key,)).fetchone()
                known = db.execute("SELECT added,title,action FROM kev WHERE id=?",(key,)).fetchone()
                score = db.execute("SELECT score FROM scores WHERE id=?",(key,)).fetchone()
                refs.append([key + " · NIST", "https://nvd.nist.gov/vuln/detail/" + key])
                text = key
                if item:
                    text += " · Published " + item[0][:10] + " · " + item[1]
                    # Only broad defensive categories leave the raw advisory store.
                    categories = {"denial of service":"Service disruption", "information disclosure":"Data exposure",
                                  "cross-site scripting":"Web content security", "authentication":"Sign-in security",
                                  "privilege":"Access control", "authorization":"Access control", "memory":"Memory safety",
                                  "code execution":"Software integrity", "injection":"Input validation"}
                    category = next((v for k,v in categories.items() if k in item[2].lower()), None)
                    if category:
                        text += " · " + category
                if known:
                    text += "\n" + known[1] + ". Added to CISA’s known exploited catalog " + known[0] + "."
                    if match:
                        text += " " + known[2]
                    link = ["CISA KEV","https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]
                    if link not in refs:
                        refs.append(link)
                elif not item:
                    text += " · No published details in this collection. Check the source directly."
                if match and score and (item or known):
                    text += f"\nFIRST EPSS ({stamps['FIRST EPSS']}): {score[0]:.2%} estimated probability of exploitation in the next 30 days, not the risk to your device."
                    refs.append(["FIRST EPSS","https://www.first.org/epss/"])
                lines.append(text)
            head = "Advisory lookup" if match else ("Latest CISA additions" if kev else "Newest CVEs in the local database")
            return dict(answer=note + head + f" · NIST feed dated {stamp}\n\n" + "\n\n".join(lines) +
                        "\n\nThese records don’t confirm a device is affected. Check the vendor’s advisory for your exact version before updating.",
                        sources=refs)
        topics = {"phishing":"M1017","ransomware":"M1053","malware":"M1049","multi-factor":"M1032",
                  "segmentation":"M1030","encryption":"M1041","patching":"M1051"}
        code = re.search(r"\bm\d{4}\b",q)
        key = code.group().upper() if code else next((v for k,v in topics.items() if k in q),None)
        if key:
            row = db.execute("SELECT title,summary,stamp FROM defenses WHERE id=?",(key,)).fetchone()
            if row:
                summary = re.sub(r"\(Citation:.*?\)", "", row[1]).split("\n")[0][:550]
                summary = summary.rsplit(". ",1)[0].rstrip(".")+"." if summary.endswith(":") else summary
                return dict(answer=note + "MITRE ATT&CK · " + row[0] + " · Updated " + row[2] + "\n\n" + summary,
                            sources=[[key+" · MITRE","https://attack.mitre.org/mitigations/"+key+"/"]])
    return None


if __name__ == "__main__":
    init()
    sync()
    print(status())
