# APTM

Review network device security settings from a JSON inventory. This first
prototype uses three fixed checks and an optional local AI explanation.
It does not contact devices, verify vulnerabilities or change settings.

## Try the fictional inventory

Run from the repository folder with Python 3.10 or later. No pip packages needed.

```powershell
python aptm.py demo.json
python -m unittest -v
```

Expect two review items and one unknown. OK means the inventory reports
the control enabled or verified. REVIEW means false. UNKNOWN means missing
or null. Confirm findings with the device owner before making changes.

## Optional local explanations

Install [Ollama](https://ollama.com/download), start it, then run

```powershell
ollama pull qwen3:4b
python aptm.py demo.json --ai
```

Only the built-in recommendations for failed controls go to Ollama on
127.0.0.1. AI text is advisory. If inference fails, the report still prints
and the command exits with status 1. No model is called when nothing needs review.

## Use your own inventory

Copy demo.json into a private/ directory as inventory.json. Use unique
device aliases and JSON booleans for automatic updates, administrator MFA
and tested backup recovery. Omit unknown controls. Never include credentials.
The private/ folder is ignored by Git.

```powershell
python aptm.py private/inventory.json --ai
```
