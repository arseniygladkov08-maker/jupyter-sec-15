import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = BASE_DIR / "evidence"
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

DEMO_EVENTS = [
    {"request_id": "S1", "path": "/nbconvert/html/demo.ipynb", "status": 200, "csp_header": "sandbox", "label_vuln": False},
    {"request_id": "S2", "path": "/api/contents", "status": 200, "csp_header": "default-src 'self'", "label_vuln": False},
    {"request_id": "C1", "path": "/nbconvert/script/demo.ipynb", "status": 200, "csp_header": "default-src 'self'", "label_vuln": False},
    {"request_id": "T1", "path": "/nbconvert/html/payload.ipynb", "status": 200, "csp_header": "default-src 'self'", "label_vuln": True},
    {"request_id": "T2", "path": "/nbconvert/html/report.ipynb", "status": 200, "csp_header": "", "label_vuln": True},
]


def is_alert(event: dict) -> bool:
    path = event.get("path", "")
    csp = event.get("csp_header", "").lower()
    return path.startswith("/nbconvert/html") and "sandbox" not in csp


def main() -> None:
    jsonl_path = EVIDENCE_DIR / "demo.jsonl"
    jsonl_path.write_text(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in DEMO_EVENTS),
        encoding="utf-8",
    )

    tp = tn = fp = fn = 0
    lines = ["request_id | path | csp_header | expected | alert | result"]
    for ev in DEMO_EVENTS:
        expected = ev["label_vuln"]
        alert = is_alert(ev)
        if expected and alert:
            tp += 1
            res = "TP"
        elif not expected and not alert:
            tn += 1
            res = "TN"
        elif not expected and alert:
            fp += 1
            res = "FP"
        else:
            fn += 1
            res = "FN"
        lines.append(f"{ev['request_id']} | {ev['path']} | {ev['csp_header'] or '<empty>'} | {expected} | {alert} | {res}")

    summary = f"\nИтог: TP={tp}, TN={tn}, FP={fp}, FN={fn}"
    lines.append(summary)
    out = "\n".join(lines)
    (EVIDENCE_DIR / "results.txt").write_text(out, encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()