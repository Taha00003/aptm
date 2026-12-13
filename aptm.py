"""Review self-reported controls from an offline inventory."""
import argparse
import json
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request, HTTPRedirectHandler

RULES = {
    "updates_enabled": "Review the patch schedule and enable supported automatic updates.",
    "admin_mfa": "Check MFA support and enroll administrators with a recovery method.",
    "backup_verified": "Test restoring a backup in an isolated environment.",
}
MODEL = "qwen3:4b"


def assess(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("Expected a nonempty JSON list.")
    report = {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row).difference(RULES, {"device"}):
            raise ValueError(f"Row {i} has an unexpected field or format.")
        name = row.get("device")
        if not isinstance(name, str) or not name.strip() or not name.isprintable():
            raise ValueError(f"Row {i} needs a printable device name.")
        if name in report:
            raise ValueError(f"Duplicate device in row {i}.")
        report[name] = {}
        for key in RULES:
            value = row.get(key)
            if value is not None and type(value) is not bool:
                raise ValueError(f"Row {i} needs true, false or null for {key}.")
            report[name][key] = {None: "UNKNOWN", False: "REVIEW", True: "OK"}[value]
    return report


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def explain(keys):
    # Only built-in control names and guidance reach the local model.
    prompt = ("Write one short plain English sentence per item explaining why "
              "this precaution matters. Return only a JSON array of strings in order.\n" +
              "\n".join(RULES[k] for k in keys) + "\n/no_think")
    schema = dict(type="array", items=dict(type="string"), minItems=len(keys), maxItems=len(keys))
    data = json.dumps(dict(model=MODEL, prompt=prompt, stream=False, think=False,
                           format=schema, options=dict(num_ctx=2048, num_predict=140, temperature=0))).encode()
    request = Request("http://127.0.0.1:11434/api/generate", data,
                      {"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=120) as reply:
        answer = json.loads(json.load(reply)["response"])
        if (not isinstance(answer, list) or len(answer) != len(keys)
                or not all(isinstance(s, str) and s.strip() and s.isprintable() for s in answer)):
            raise ValueError("Invalid response")
        return "\n".join(f"{key}: {s}" for key, s in zip(keys, answer))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--ai", action="store_true", help="Explain review items with local Ollama")
    args = parser.parse_args()
    try:
        report = assess(json.loads(args.inventory.read_text(encoding="utf-8-sig")))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    reviews = []
    unknown = 0
    for device, checks in report.items():
        print(f"\n{device}")
        for key, status in checks.items():
            print(f"  {status:7} {key}", RULES[key] if status == "REVIEW" else "")
            if status == "REVIEW":
                reviews.append(key)
            unknown += status == "UNKNOWN"
    print(f"\n{len(report)} devices | {len(reviews)} to review | {unknown} unknown")
    if args.ai and reviews:
        try:
            print("\nAI explanation (verify before acting)\n" + explain(dict.fromkeys(reviews)))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            parser.exit(1, f"AI unavailable. Check Ollama and run ollama pull {MODEL}.\n")


if __name__ == "__main__":
    main()
