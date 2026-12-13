"""Bounded local tasks. The model can only select from pre-authorized names."""
import json
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request
from aptm import MODEL, NoRedirect

ROOT = Path(__file__).resolve().parent
TSHARK = Path(r"C:\Program Files\Wireshark\tshark.exe")
NAMES = dict(tshark="Wireshark / TShark", zeek="Zeek", suricata="Suricata",
             clamav="ClamAV", yara="YARA", lynis="Lynis")
HELP = dict(tshark="Saved packet capture summary", zeek="Zeek log review",
            suricata="EVE alerts or saved capture decoder events",
            clamav="Malware signature check on one file", yara="Three file indicator rules",
            lynis="Kali Linux file permissions only")
LOCK = threading.Lock()
JOBS = {}
READY = {}


def linux(kind, data=b""):
    if kind not in {*NAMES,"status"} or kind=="tshark":
        raise ValueError()
    return subprocess.run(["wsl.exe","-d","kali-linux","--exec","/usr/bin/python3","-I",
                           "kali_runner.py",kind],cwd=ROOT,input=data,capture_output=True,
                          timeout=115,check=True).stdout.decode("utf8").strip()


def detect():
    READY["tshark"] = TSHARK.is_file()
    try:
        READY.update(json.loads(linux("status")))
    except (ValueError, OSError, subprocess.SubprocessError):
        READY.update({k:False for k in NAMES if k!="tshark"})


def status():
    with LOCK:
        return dict(tools=[dict(id=k,name=n,summary=HELP[k],ready=READY.get(k)) for k,n in NAMES.items()],
                    jobs=[dict(id=k,**v) for k,v in reversed(JOBS.items())])


def eligible(q, data):
    q=q.lower()
    if not data:
        if (re.search(r"\b(lynis|kali|linux|wsl)\b",q) and
                re.search(r"\b(audit|check|review|run|inspect)\b",q) and
                not re.search(r"\b(what|how|why|don't|never|not|explain)\b",q)):
            return ["lynis"]
        return []
    if data[:4] in (bytes.fromhex(k) for k in ("d4c3b2a1","a1b2c3d4","0a0d0d0a","4d3cb2a1","a1b23c4d")):
        return ["tshark","suricata","clamav","yara"]
    if data.startswith((b"#separator",b"#fields",b"#path")):
        return ["zeek","clamav","yara"]
    if data.lstrip().startswith(b"{"):
        if b'"event_type"' in data[:65536]:
            return ["suricata","clamav","yara"]
        if b'"ts"' in data[:65536]:
            return ["zeek","clamav","yara"]
    return ["clamav","yara"]


def choose(q, choices):
    if len(choices)==1:
        return choices[0]
    options = {k:HELP[k] for k in choices}
    prompt = ("Select one tool for the attached file. The first is the default for generic checks. "
              "Use tshark for capture summaries, suricata for alerts, clamav for malware and yara for rule matches. "
              "Only use these allowed options: "+json.dumps(options)+" /no_think")
    body = dict(model=MODEL, stream=False,think=False,options=dict(num_ctx=2048,num_predict=40,temperature=0),
                format=dict(type="object",properties=dict(tool=dict(type="string",enum=choices)),required=["tool"]),
                messages=[dict(role="system",content=prompt),dict(role="user",content=q)])
    req=Request("http://127.0.0.1:11434/api/chat",json.dumps(body).encode(),{"Content-Type":"application/json"})
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=45) as r:
            selection=json.loads(json.load(r)["message"]["content"])["tool"]
        if selection in choices:
            return selection
    except (TypeError,KeyError,ValueError,OSError):
        pass
    return next((k for k in choices if k in q),choices[0])


def execute(kind,data):
    if kind!="tshark":
        return linux(kind,data)
    result = subprocess.run([str(TSHARK),"-n","-r","-","-c","50000","-T","fields","-e","frame.len"],
                            input=data,capture_output=True,timeout=60,check=True)
    lengths = [int(x) for x in result.stdout.splitlines()]
    if not lengths:
        return "No readable packets in this saved capture."
    return (f"{len(lengths):,} packets reviewed, {sum(lengths):,} bytes on the wire. "
            f"Average frame size {sum(lengths)/len(lengths):.0f} bytes. "
            "This is a traffic volume summary, limited to 50,000 frames. It does not assess device safety.")


def start(q,data):
    choices=eligible(q,data)
    if not choices:
        return None
    explicit = [k for k in NAMES if re.search(r"\b"+k+r"\b",q)]
    if "wireshark" in q:
        explicit.append("tshark")
    if explicit and not set(explicit).intersection(choices):
        return {"answer":"That tool does not support this input. Check Tools for the accepted file type."}
    with LOCK:
        if any(j["state"]=="running" for j in JOBS.values()):
            return {"answer":"A local check is already running. Please wait for it to finish."}
        if len(JOBS)>=12:
            JOBS.pop(next(iter(JOBS)))
        key=secrets.token_hex(12)
        job=JOBS[key]=dict(state="running",tool="Selecting a tool",result="",at=int(time.time()))
    def work():
        try:
            kind=choose(q, [k for k in choices if k in explicit] or choices)
            if kind not in choices:
                raise ValueError()
            with LOCK:
                job["tool"]=NAMES[kind]
            result=execute(kind,data)
            if not result:
                raise ValueError()
            state="done"
        except Exception:
            state="failed"
            result="The check did not finish. Verify the file format and tool availability. No conclusion was reached."
        with LOCK:
            job.update(state=state,result=result[:1400])
    threading.Thread(target=work,daemon=True).start()
    return {"job":key}

