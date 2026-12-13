# APTM

Run `python dashboard.py` from this directory, then open http://127.0.0.1:997/.
The local server uses Python 3.13, the Python standard library and Ollama with
`qwen3:4b`. Run `python -m unittest -v` for offline regression tests.

## Local checks

Attach a single nonempty file up to 12 MiB and describe the question. APTM
limits the choices by input format. The local model selects among compatible
tools, with a default if model selection fails. A named compatible tool
takes precedence. Only one job may run at a time. Review recent results in
the dashboard. The last 12 job summaries stay in server memory until restart.
A new chat clears that conversation, not running checks or the job list.

* TShark reads saved captures and reports aggregate frame sizes for up to 50,000 frames.
* Zeek reads saved Zeek TSV or JSON-line logs and counts failure markers.
* Suricata summarizes EVE JSON alert priorities or checks a saved capture using decoder-event rules.
* ClamAV checks an attached file against locally downloaded signatures. This app does not quarantine files.
* YARA checks three limited indicators covering private key material, macro markers and embedded executable markers.
* Ask “Audit Kali permissions” without a file for an unprivileged Lynis check of the Kali file permissions group. This does not audit Windows.

No live capture, arbitrary shell, network discovery or automated remediation.
Use files you are authorized to review. A clean result never guarantees safety.
File content is passed to the selected utility locally. Model routing receives
the question and available tool descriptions. Chat context can include results.
Jobs use temporary files in Kali. Abnormal process termination can leave files behind.

## Installation on this machine

Wireshark is in the Windows Program Files directory. The Linux runner uses
the non-root default account of the kali-linux WSL distribution. Verified Kali
packages were extracted privately under /var/tmp/aptm-5o6tot33 with no system
library changes. This installation is machine-specific. Removing that folder
or cleaning temporary storage will require restoring the tools. ClamAV signatures
were downloaded during setup. Update them separately with FreshClam.
The SQLite public advisory cache in private/ is excluded from Git. The app
checks public sources while running. The CLI in aptm.py remains available for
independently provided offline control inventories.
