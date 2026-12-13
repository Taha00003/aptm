"""Run one fixed defensive operation in an unprivileged Kali process."""
import collections
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path("/var/tmp/aptm-5o6tot33")
BIN = ROOT / "usr/bin"
SHARE = ROOT / "usr/share"
RULES = ROOT / "etc/suricata/rules"
DB = ROOT / "signatures"
ENV = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL="C", TERM="dumb",
           LD_LIBRARY_PATH=str(ROOT / "usr/lib/x86_64-linux-gnu"),
           ZEEKPATH=":".join(str(SHARE / "zeek" / d) for d in (".","policy","site","builtin-plugins")))
# Limited triage rules. A match is an indicator for review, not a verdict.
YARA = r"""
rule Private_Key_Material {
 strings:
  $a = "-----BEGIN PRIVATE KEY-----"
  $b = "-----BEGIN RSA PRIVATE KEY-----"
  $c = "-----BEGIN OPENSSH PRIVATE KEY-----"
 condition: any of them
}
rule Office_Macro_Indicator {
 strings:
  $a = "AutoOpen" nocase ascii wide
  $b = "Document_Open" nocase ascii wide
 condition: any of them
}
rule Embedded_Executable {
 strings: $pe = "This program cannot be run in DOS mode"
 condition: $pe and uint16(0) != 0x5a4d
}
"""
ZEEK = """
@load base/frameworks/input
type Line: record { line: string; };
global total: count = 0;
global rejected: count = 0;
event record_line(desc: Input::EventDescription, t: Input::Event, r: Line)
    {
    if ( /^#/ in r$line ) return;
    ++total;
    if ( /REJ|Failed|failure/ in r$line ) ++rejected;
    }
event zeek_init()
    {
    Input::add_event([$source="input.bin", $name="log", $reader=Input::READER_RAW,
                      $fields=Line, $ev=record_line]);
    }
event Input::end_of_data(name: string, source: string)
    {
    print fmt("%d %d", total, rejected);
    terminate();
    }
"""


def run(kind, data, tmp):
    target = tmp / "input.bin"
    if kind != "lynis":
        target.write_bytes(data)
    def call(args, cwd=tmp, ok=(0,)):
        p = subprocess.run(args, cwd=cwd, env={**ENV,"HOME":str(tmp),"TMPDIR":str(tmp)},
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=100)
        if p.returncode not in ok:
            print(p.stderr[-500:],p.stdout[-300:],file=sys.stderr)
            raise RuntimeError("Tool failed")
        return p.stdout.decode(errors="replace")
    if kind == "clamav":
        text = call([BIN/"clamscan","--no-summary","--max-filesize=16M","--max-scansize=64M",
                     "--alert-exceeds-max=yes","--database="+str(DB),target],ok=(0,1))
        if " FOUND" in text:
            return "ClamAV flagged this file or reached a scan limit. Keep it closed and review it with your security administrator."
        if ": OK" not in text:
            raise RuntimeError("Scan incomplete")
        return "ClamAV reported no match with the installed signatures. This does not guarantee safety."
    if kind == "yara":
        rules = tmp/"review.yar"
        rules.write_text(YARA)
        hits = call([BIN/"yara","-a","25",rules,target]).splitlines()
        labels = [s.split()[0].replace("_"," ") for s in hits]
        return ("Review indicators: "+", ".join(labels) if labels else "No matches in the three bundled triage rules.") + " Checks for key material, macro markers and embedded executable markers only."
    if kind == "zeek":
        if data.startswith((b"#separator", b"#fields", b"#path")) or data.lstrip().startswith(b"{"):
            script = tmp/"summary.zeek"
            script.write_text(ZEEK)
            text = call([BIN/"zeek","-b",script])
            n,bad = map(int,text.strip().split())
            return f"{n} log records. {bad} lines contain rejection or failure markers. These markers alone do not prove an incident."
        raise ValueError("Expected Zeek TSV or JSON lines")
    if kind == "suricata":
        if not data.lstrip().startswith(b"{"):
            call([BIN/"suricata","--runmode","single","-c",ROOT/"etc/suricata/suricata.yaml",
                  "-l",tmp,"-S",RULES/"decoder-events.rules","-r",target])
            data = (tmp/"eve.json").read_bytes()
        n = alerts = 0
        counts = collections.Counter()
        for line in data.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if "event_type" not in obj:
                raise ValueError("Expected EVE JSON")
            n += 1
            if obj["event_type"] == "alert":
                alerts += 1
                severity = obj["alert"].get("severity")
                counts[severity if severity in (1,2,3) else "other"] += 1
        return f"{n} EVE events, {alerts} alerts. " + ("Alert priority counts: "+str(dict(counts)) if alerts else "No alerts in this input.") + " Saved captures use decoder-event rules only. Confirm alerts against your own logs."
    if kind == "lynis":
        report = tmp/"report.dat"
        call([ROOT/"usr/sbin/lynis","audit","system","--quick","--no-colors","--no-plugins",
              "--tests-from-group","file_permissions","--log-file",tmp/"audit.log","--report-file",report],
             cwd=SHARE/"lynis")
        lines = report.read_text(errors="replace").splitlines()
        tests = next((int(s.split("=")[1]) for s in lines if s.startswith("lynis_tests_done=")),0)
        findings = [s.split("=",1)[1].split("|")[0] for s in lines if s.startswith(("warning[]=","suggestion[]="))]
        if not tests or not any(s.startswith("tests_executed=") and "FILE-" in s for s in lines):
            raise RuntimeError("No checks completed")
        return f"Kali Linux only, unprivileged file-permission audit. {tests} tests recorded. {len(findings)} recommendations or warnings. " + ("Review Lynis checks "+", ".join(findings[:8]) if findings else "Windows was not assessed.")
    raise ValueError("Unsupported operation")


if __name__ == "__main__":
    if ROOT.is_symlink() or ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o022 or not os.getuid():
        raise PermissionError("Invalid private tools directory")
    if sys.argv[1] == "status":
        print(json.dumps({k:p.exists() for k,p in dict(zeek=BIN/"zeek",suricata=BIN/"suricata",
            clamav=DB/"daily.cvd",yara=BIN/"yara",lynis=ROOT/"usr/sbin/lynis").items()}))
    else:
        with tempfile.TemporaryDirectory() as path:
            print(run(sys.argv[1], sys.stdin.buffer.read(12*1024*1024+1), Path(path)))

