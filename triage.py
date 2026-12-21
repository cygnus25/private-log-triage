#!/usr/bin/env python3
"""Real CLI tool for triaging raw log files privately via Ollama or vLLM.

Reuses the hardened prompt & JSON parser from benchmark.py (zero external dependencies).

Examples:
  # Triage a real Linux log file using a local/private Ollama server:
  python triage.py /var/log/auth.log --model qwen2.5:32b --only-malicious

  # Pipe from stdin and export structured JSONL:
  Get-Content sample.log | python triage.py --model qwen2.5:32b --format jsonl

  # Dry-run without a GPU server:
  python triage.py --mock data/logs_v2.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from pathlib import Path

from benchmark import format_user_prompt, normalize_mitre, normalize_severity, parse_json_output, query_model


def detect_source(line: str) -> str:
    low = line.lower()
    if "sshd" in low:
        return "ssh"
    if "sysmon" in low:
        return "windows_sysmon"
    if "named:" in low or "query:" in low:
        return "dns"
    if "ufw" in low or "iptables" in low or "fw-" in low or "outbound allow" in low:
        return "firewall"
    if "http/1." in low or "http/2." in low:
        return "nginx"
    return "linux_exec"


def read_lines(path: Path | None, limit: int | None) -> list[str]:
    if path is not None:
        text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        text = sys.stdin.read().splitlines()

    lines: list[str] = []
    for raw in text:
        raw = raw.strip()
        if not raw:
            continue
        # Convenience: allow feeding .jsonl benchmark files directly too
        if raw.startswith("{") and '"log"' in raw:
            try:
                obj = json.loads(raw)
                if isinstance(obj.get("log"), str):
                    lines.append(obj["log"])
                    continue
            except json.JSONDecodeError:
                pass
        lines.append(raw)
    if limit is not None and limit > 0:
        lines = lines[:limit]
    return lines


def mock_verdict(line: str) -> dict:
    low = line.lower()
    suspicious_markers = (
        "union select",
        "../../",
        "/etc/passwd",
        "sqlmap",
        "nikto",
        "nuclei",
        "gobuster",
        "bash -i",
        "curl -fssl http://",
        "-enc ",
        "chmod 4755",
        "mysqldump",
        "attempts in",
        "syn in",
        "4444",
        "/.env",
        "/.git/config",
    )
    hit = any(m in low for m in suspicious_markers)
    mitre = "T1190" if any(k in low for k in ("union select", "../../", "/etc/passwd", "sqlmap")) else (
        "T1110" if "attempts in" in low else (
            "T1595" if any(k in low for k in ("nikto", "nuclei", "gobuster", "/.env", "/.git")) else (
                "T1059" if any(k in low for k in ("bash -i", "-enc ", "chmod 4755", "curl -fssl http://")) else (
                    "T1041" if any(k in low for k in ("mysqldump", "4444")) else (
                        "T1046" if "syn in" in low else "None"
                    )
                )
            )
        )
    )
    return {
        "is_malicious": hit,
        "severity": "high" if hit else "info",
        "mitre_id": mitre if hit else "None",
        "reason": "Offline heuristic match (mock mode)." if hit else "No heuristic indicator matched (mock mode).",
        "recommended_action": "Investigate source IP and correlate host telemetry." if hit else "No action required.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Private CLI security log triage tool.")
    parser.add_argument("logfile", nargs="?", type=Path, help="Log file to analyze (or omit to read stdin)")
    parser.add_argument("--provider", choices=["ollama", "openai"], default="ollama")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument("--model", default="qwen2.5:32b")
    parser.add_argument("--prompt-mode", choices=["baseline", "mitre_guided", "hardened"], default="hardened")
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--format", choices=["table", "jsonl", "md"], default="table")
    parser.add_argument("--only-malicious", action="store_true", help="Only print events flagged malicious")
    parser.add_argument("--no-think", action="store_true")
    parser.add_argument("--mock", action="store_true", help="Run heuristic mock mode without an LLM server")
    args = parser.parse_args()

    lines = read_lines(args.logfile, args.limit)
    if not lines:
        print("No log lines provided.", file=sys.stderr)
        sys.exit(1)

    results: list[dict] = []
    for idx, line in enumerate(lines, start=1):
        source = detect_source(line)
        entry = {"source": source, "log": line}
        if args.mock:
            verdict = mock_verdict(line)
            latency = 0.0
        else:
            try:
                raw, latency = query_model(
                    args.provider, args.base_url, args.model, entry, args.prompt_mode, args.timeout, args.api_key, args.no_think
                )
                parsed, _, _ = parse_json_output(raw)
                if parsed is None:
                    verdict = {"is_malicious": None, "severity": "unknown", "mitre_id": "None", "reason": "Unparseable model output", "recommended_action": "Manual review required."}
                else:
                    verdict = {
                        "is_malicious": bool(parsed.get("is_malicious")),
                        "severity": normalize_severity(parsed.get("severity")),
                        "mitre_id": normalize_mitre(parsed.get("mitre_id")),
                        "reason": str(parsed.get("reason", "")).strip(),
                        "recommended_action": str(parsed.get("recommended_action", "")).strip(),
                    }
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, json.JSONDecodeError) as exc:
                verdict = {"is_malicious": None, "severity": "error", "mitre_id": "None", "reason": str(exc), "recommended_action": "Check server connection."}
                latency = 0.0

        row = {"line": idx, "source": source, "log": line, "latency_s": round(latency, 3), **verdict}
        if args.only_malicious and not row["is_malicious"]:
            continue
        results.append(row)

    if args.format == "jsonl":
        for row in results:
            print(json.dumps(row, ensure_ascii=False))
    elif args.format == "md":
        print("| Line | Verdict | Severity | MITRE | Source | Reason |")
        print("| :---: | :--- | :--- | :--- | :--- | :--- |")
        for row in results:
            verdict = "MALICIOUS" if row["is_malicious"] else ("ERROR" if row["is_malicious"] is None else "benign")
            reason = row["reason"].replace("|", "\\|")
            print(f"| {row['line']} | {verdict} | {row['severity']} | `{row['mitre_id']}` | {row['source']} | {reason} |")
    else:
        mal_n = sum(1 for r in results if r["is_malicious"])
        print(f"Triaged {len(lines)} log line(s) ({mal_n} flagged malicious) [mode={args.prompt_mode}, model={'mock' if args.mock else args.model}]\n")
        for row in results:
            tag = "MALICIOUS" if row["is_malicious"] else ("ERROR    " if row["is_malicious"] is None else "benign   ")
            print(f"[{tag}] line {row['line']:>3} | {row['severity']:<8} | {row['mitre_id']:<6} | {row['source']}")
            print(f"   log:    {row['log'][:140]}")
            print(f"   reason: {row['reason']}")
            if row["is_malicious"]:
                print(f"   action: {row['recommended_action']}")


if __name__ == "__main__":
    main()
