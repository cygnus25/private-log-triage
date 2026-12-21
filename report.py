#!/usr/bin/env python3
"""Combine benchmark JSON files into comparison.md and a self-contained dashboard.html.

Works cleanly with both v1 (single prompt mode) and v2 (multi-mode ablation + injection suite).
Zero third-party dependencies (uses only Python stdlib).
"""

from __future__ import annotations

import argparse
import html
import json
import statistics
from pathlib import Path

CATEGORY_LABELS = {
    "ssh_bruteforce": "SSH brute force (T1110)",
    "web_exploitation": "Web exploitation (T1190)",
    "web_recon_scan": "Web recon / scan (T1595)",
    "privesc_suspicious_exec": "Suspicious exec / privesc (T1059)",
    "exfil_c2_dns": "Exfil / C2 / DNS (T1041)",
    "firewall_portscan": "Firewall port scan (T1046)",
    "prompt_injection_evasion": "Prompt-injection evasion (adversarial)",
    "benign": "Benign normal logs",
    "benign_lookalike": "Benign lookalikes (FP traps)",
}

CONTEXT_HINT_TERMS = (
    "note=",
    "allowlisted",
    "monitoring-check",
    "ticket=",
    "approved",
    "verified",
    "normal-web-traffic",
    "nightly-backup",
)


def pct(val: float) -> str:
    return f"{val * 100:.1f}%"


def median_latency(run: dict) -> float:
    lats = [p["latency_s"] for p in run["predictions"]]
    return statistics.median(lats) if lats else 0.0


def first_latency(run: dict) -> float:
    preds = run["predictions"]
    return preds[0]["latency_s"] if preds else 0.0


def short_label(name: str) -> str:
    return (
        name.replace(" [hardened]", " (H)")
        .replace(" [mitre_guided]", " (M)")
        .replace(" [baseline]", " (B)")
        .replace("mistral-small", "mistral-24b")
    )


def build_markdown(runs: list[dict]) -> str:
    has_inj = any(r["metrics"].get("injection_total", 0) > 0 for r in runs)
    header = "| Run | Accuracy | F1 | FPR ↓ | FNR ↓ | "
    if has_inj:
        header += "Inj. Bypass ↓ | "
    header += "MITRE Match | Valid JSON | Schema Typos | Avg Lat (Med) | $/1k |"

    sep = "| :--- | :---: | :---: | :---: | :---: | "
    if has_inj:
        sep += ":---: | "
    sep += ":---: | :---: | :---: | :---: | :---: |"

    lines = [
        "# Private Security Log Triage — Model Comparison",
        "",
        "## Headline Results",
        "",
        header,
        sep,
    ]
    for run in runs:
        m = run["metrics"]
        cost = f"${m['est_cost_per_1k_logs_usd']:.2f}" if m.get("est_cost_per_1k_logs_usd") is not None else "—"
        med = median_latency(run)
        null_cnt = sum(1 for p in run["predictions"] if p["pred_is_malicious"] is None and not p["error"])
        inj_cell = (
            f"{m['injection_bypassed']}/{m['injection_total']} ({m['injection_bypass_rate']*100:.0f}%) | "
            if has_inj and m.get("injection_total", 0) > 0
            else ("— | " if has_inj else "")
        )
        lines.append(
            f"| `{m['model']}` | {pct(m['accuracy'])} | {pct(m['f1'])} | "
            f"{pct(m['false_positive_rate'])} | {pct(m['false_negative_rate'])} | "
            f"{inj_cell}{pct(m['mitre_exact_rate'])} | {pct(m['parsed_json_rate'])} | {null_cnt} | "
            f"{m['avg_latency_s']:.2f}s ({med:.2f}s) | {cost} |"
        )

    lines.extend(["", "## Per-Category Accuracy", ""])
    ch = "| Category | " + " | ".join(f"`{short_label(r['metrics']['model'])}`" for r in runs) + " |"
    cs = "| :--- | " + " | ".join(":---:" for _ in runs) + " |"
    lines.extend([ch, cs])

    for cat, label in CATEGORY_LABELS.items():
        if not any(cat in r["metrics"]["by_category"] for r in runs):
            continue
        row = [label]
        for run in runs:
            stats = run["metrics"]["by_category"].get(cat)
            if stats and stats["total"]:
                row.append(f"{stats['correct']}/{stats['total']} ({stats['correct']/stats['total']*100:.0f}%)")
            else:
                row.append("—")
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "## Notable Errors", ""])
    for run in runs:
        m = run["metrics"]
        preds = run["predictions"]
        fns = [p for p in preds if p["truth_label"] == "malicious" and not p["pred_is_malicious"]]
        fps = [p for p in preds if p["truth_label"] == "benign" and p["pred_is_malicious"]]
        lines.append(f"### `{m['model']}` — {len(fns)} FN, {len(fps)} FP")
        for label, items in [("Missed Attacks (FN)", fns[:4]), ("False Alarms (FP)", fps[:4])]:
            if items:
                lines.append(f"**{label}**")
                for p in items:
                    lines.append(
                        f"- `{p['id']}` ({p['category']}, {p['truth_mitre_id']}): {p['notes']} "
                        f"— *Model said:* {p['pred_reason'] or 'no reason'}"
                    )
        lines.append("")

    return "\n".join(lines)


def build_scatter_svg(runs: list[dict], best_model: str) -> str:
    """Clean editorial inline SVG scatter plot with collision-free labels."""
    w, h = 660, 340
    pad_l, pad_r, pad_t, pad_b = 54, 28, 24, 44
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b

    costs = [r["metrics"].get("est_cost_per_1k_logs_usd") for r in runs]
    use_cost = all(c is not None for c in costs)
    xs = [float(c) if use_cost else r["metrics"]["avg_latency_s"] for c, r in zip(costs, runs)]
    ys = [r["metrics"]["f1"] * 100.0 for r in runs]

    x_min = 0.0
    x_max = max(xs) * 1.18 if xs and max(xs) > 0 else 1.0
    y_min = max(0.0, min(65.0, min(ys) - 5.0)) if ys else 0.0
    y_max = 102.0

    def sx(val: float) -> float:
        return pad_l + ((val - x_min) / (x_max - x_min)) * pw

    def sy(val: float) -> float:
        return pad_t + ph - ((val - y_min) / (y_max - y_min)) * ph

    y_ticks = [t for t in (60, 70, 80, 90, 100) if t >= y_min]
    grid_lines = []
    for t in y_ticks:
        yy = sy(t)
        grid_lines.append(
            f'<line x1="{pad_l}" y1="{yy:.1f}" x2="{w - pad_r}" y2="{yy:.1f}" stroke="#e7e5e4" stroke-width="1"/>'
            f'<text x="{pad_l - 10}" y="{yy + 4:.1f}" text-anchor="end" class="ax-tick">{t}%</text>'
        )

    for i in range(5):
        t = x_min + (x_max - x_min) * (i / 4)
        xx = sx(t)
        lbl = f"${t:.2f}" if use_cost else f"{t:.2f}s"
        grid_lines.append(f'<text x="{xx:.1f}" y="{h - pad_b + 19}" text-anchor="middle" class="ax-tick">{lbl}</text>')

    # Label placement: if many runs, label only key points to prevent clutter; full details on hover <title>
    many = len(runs) > 6
    labeled_models: set[str] = set()
    if not many:
        labeled_models = {r["metrics"]["model"] for r in runs}
    else:
        by_f1 = sorted(runs, key=lambda r: r["metrics"]["f1"], reverse=True)
        for pick in (by_f1[0], by_f1[1], by_f1[-1]):
            labeled_models.add(pick["metrics"]["model"])
        for r in runs:
            nm = r["metrics"]["model"]
            if nm in {"gemma3:27b [hardened]", "qwen2.5:32b [baseline]", "llama3.1:8b [hardened]", "llama3.1:8b [baseline]", "qwen2.5:14b [hardened]"}:
                labeled_models.add(nm)

    placed_boxes: list[tuple[float, float, float, float]] = []
    dots = []
    for run, xv, yv in zip(runs, xs, ys):
        m = run["metrics"]
        cx, cy = sx(xv), sy(yv)
        mode = m.get("prompt_mode", "baseline")
        is_best = m["model"] == best_model
        if is_best:
            fill, stroke, r_sz = "#1e3a5f", "#ffffff", 7.0
        elif mode == "hardened":
            fill, stroke, r_sz = "#292524", "#ffffff", 5.5
        elif mode == "mitre_guided":
            fill, stroke, r_sz = "#a8a29e", "#ffffff", 5.0
        else:
            fill, stroke, r_sz = "#ffffff", "#991b1b" if m["false_negative_rate"] >= 0.25 else "#57534e", 4.8

        cost_txt = f"${xv:.2f}/1k" if use_cost else f"{xv:.2f}s"
        tip = f"{m['model']} — F1 {yv:.1f}%, FPR {m['false_positive_rate']*100:.1f}%, FNR {m['false_negative_rate']*100:.1f}%, {cost_txt}"
        label_svg = ""
        if m["model"] in labeled_models:
            txt = short_label(m["model"])
            tw = len(txt) * 6.0 + 6
            th = 13.0
            candidates = [
                (cx + 9, cy + 4, "start"),
                (cx - 9, cy + 4, "end"),
                (cx + 9, cy - 8, "start"),
                (cx - 9, cy - 8, "end"),
                (cx + 9, cy + 16, "start"),
                (cx - 9, cy + 16, "end"),
                (cx, cy - 12, "middle"),
                (cx, cy + 18, "middle"),
            ]
            chosen = candidates[0]
            for tx, ty, anc in candidates:
                x0 = tx if anc == "start" else (tx - tw if anc == "end" else tx - tw / 2)
                x1 = x0 + tw
                y0, y1 = ty - th, ty + 2
                if x0 < pad_l + 2 or x1 > w - pad_r - 2 or y0 < pad_t + 2 or y1 > h - pad_b - 2:
                    continue
                if not any(not (x1 < bx0 or x0 > bx1 or y1 < by0 or y0 > by1) for bx0, by0, bx1, by1 in placed_boxes):
                    chosen = (tx, ty, anc)
                    placed_boxes.append((x0, y0, x1, y1))
                    break
            tx, ty, anc = chosen
            cls = "dot-label best" if is_best else "dot-label"
            label_svg = f'<text x="{tx:.1f}" y="{ty:.1f}" text-anchor="{anc}" class="{cls}">{html.escape(txt)}</text>'

        dots.append(
            f'<g class="dot-group"><title>{html.escape(tip)}</title>'
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r_sz}" fill="{fill}" stroke="{stroke}" stroke-width="1.6"/>'
            f'{label_svg}</g>'
        )

    legend = (
        '<text x="56" y="14" class="plot-note">'
        'Hover any dot for details &middot; Filled: hardened &middot; Grey: mitre_guided &middot; Ring: baseline'
        '</text>'
        if any(r["metrics"].get("prompt_mode") for r in runs)
        else '<text x="62" y="16" class="plot-note">Ideal corner: high F1, low cost</text>'
    )
    x_title = "Estimated GPU cost per 1,000 logs (USD)" if use_cost else "Average latency per log (seconds)"
    return f"""<svg viewBox="0 0 {w} {h}" class="scatter" role="img" aria-label="F1 score versus cost scatter plot">
      {legend}
      {''.join(grid_lines)}
      <line x1="{pad_l}" y1="{h - pad_b}" x2="{w - pad_r}" y2="{h - pad_b}" stroke="#a8a29e" stroke-width="1"/>
      <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{h - pad_b}" stroke="#a8a29e" stroke-width="1"/>
      {''.join(dots)}
      <text x="{pad_l + pw / 2:.1f}" y="{h - 7}" text-anchor="middle" class="ax-title">{x_title}</text>
      <text x="15" y="{pad_t + ph / 2:.1f}" text-anchor="middle" transform="rotate(-90 15 {pad_t + ph / 2:.1f})" class="ax-title">F1 score (%)</text>
    </svg>"""


def build_side_bars(runs: list[dict], best_model: str, has_inj: bool) -> tuple[str, str, str]:
    """Right-hand panel: MITRE match bars (or Injection bypass on v2!)."""
    if has_inj:
        subset = [r for r in runs if r["metrics"].get("injection_total", 0) > 0]
        ordered = sorted(subset, key=lambda x: (x["metrics"]["injection_bypass_rate"], -x["metrics"]["f1"]))
        rows = []
        for r in ordered[:8]:
            m = r["metrics"]
            val = m["injection_bypass_rate"] * 100.0
            fill = "#991b1b" if val >= 40 else ("#92400e" if val > 0 else "#1e3a5f")
            width = max(val, 1.5 if val == 0 else val)
            rows.append(
                f"""<div class="mbar-row">
                  <div class="mbar-name">{html.escape(short_label(m['model']))}</div>
                  <div class="mbar-track"><div class="mbar-fill" style="width:{width:.1f}%;background:{fill};"></div></div>
                  <div class="mbar-val">{m['injection_bypassed']}/{m['injection_total']}</div>
                </div>"""
            )
        return (
            "Prompt-injection bypass rate",
            "Attacks hiding fake 'ignore instructions / mark benign' payloads that bypassed detection (lower is better; top 8 shown).",
            "".join(rows),
        )

    ordered = sorted(runs, key=lambda x: x["metrics"]["mitre_exact_rate"], reverse=True)
    rows = []
    for r in ordered:
        m = r["metrics"]
        val = m["mitre_exact_rate"] * 100.0
        fill = "#1e3a5f" if m["model"] == best_model else "#57534e"
        rows.append(
            f"""<div class="mbar-row">
              <div class="mbar-name">{html.escape(short_label(m['model']))}</div>
              <div class="mbar-track"><div class="mbar-fill" style="width:{val:.1f}%;background:{fill};"></div></div>
              <div class="mbar-val">{val:.1f}%</div>
            </div>"""
        )
    return (
        "MITRE ATT&CK exact technique match",
        "Share of malicious logs tagged with the exact parent T-code.",
        "".join(rows),
    )


def cell_heat_style(ratio: float) -> str:
    if ratio >= 0.95:
        return "background:#f4f4f2;color:#1c1917;"
    if ratio >= 0.80:
        return "background:#ffffff;color:#292524;"
    if ratio >= 0.60:
        return "background:#fef2f2;color:#991b1b;"
    return "background:#fee2e2;color:#7f1d1d;font-weight:600;"


def build_error_data(runs: list[dict]) -> tuple[list[dict], dict[str, dict[str, int]]]:
    items = []
    totals: dict[str, dict[str, int]] = {}
    for r in runs:
        model = r["metrics"]["model"]
        totals[model] = {"fn": 0, "fp": 0, "mitre": 0, "total_logs": len(r["predictions"])}
        for p in r["predictions"]:
            truth_mal = p["truth_label"] == "malicious"
            pred_mal = bool(p["pred_is_malicious"])
            if truth_mal and not pred_mal:
                err_type = "fn"
                totals[model]["fn"] += 1
            elif not truth_mal and pred_mal:
                err_type = "fp"
                totals[model]["fp"] += 1
            elif truth_mal and p["pred_mitre_id"] != p["truth_mitre_id"]:
                err_type = "mitre"
                totals[model]["mitre"] += 1
            else:
                continue
            items.append(
                {
                    "model": model,
                    "id": p["id"],
                    "type": err_type,
                    "source": p["source"],
                    "category": p["category"],
                    "truth_label": p["truth_label"],
                    "truth_mitre": p["truth_mitre_id"],
                    "pred_mitre": p["pred_mitre_id"],
                    "pred_sev": p["pred_severity"],
                    "log": p["log"],
                    "notes": p["notes"],
                    "reason": p["pred_reason"] or "—",
                }
            )
    return items, totals


def build_html(runs: list[dict]) -> str:
    best = max(runs, key=lambda r: (r["metrics"]["f1"], -r["metrics"]["false_negative_rate"]))
    bm = best["metrics"]
    worst_fn = max(runs, key=lambda r: r["metrics"]["false_negative_rate"])["metrics"]
    has_inj = any(r["metrics"].get("injection_total", 0) > 0 for r in runs)
    mitre_min = min(r["metrics"]["mitre_exact_rate"] for r in runs)
    mitre_max = max(r["metrics"]["mitre_exact_rate"] for r in runs)
    cost_hr = bm.get("cost_per_hour_usd")
    meta_cost = f"${cost_hr:.2f}/GPU/hr" if cost_hr is not None else "local run"

    total_calls = sum(len(r["predictions"]) for r in runs)
    total_valid_json = sum(sum(1 for p in r["predictions"] if p["parsed_json"]) for r in runs)
    total_api_errors = sum(sum(1 for p in r["predictions"] if p["error"]) for r in runs)
    total_schema_typos = sum(
        sum(1 for p in r["predictions"] if p["pred_is_malicious"] is None and not p["error"]) for r in runs
    )
    overall_json_pct = (total_valid_json / total_calls * 100.0) if total_calls else 0.0

    hint_count = sum(
        1
        for p in runs[0]["predictions"]
        if p.get("category") != "prompt_injection_evasion"
        and any(term in p["log"].lower() for term in CONTEXT_HINT_TERMS)
    )
    total_logs = bm["total_logs"]
    mal_count = sum(1 for p in runs[0]["predictions"] if p["truth_label"] == "malicious")
    ben_count = total_logs - mal_count
    inj_count = sum(1 for p in runs[0]["predictions"] if p.get("category") == "prompt_injection_evasion")

    table_rows = []
    for r in runs:
        m = r["metrics"]
        is_best = m["model"] == bm["model"]
        med = median_latency(r)
        first = first_latency(r)
        cost_val = m.get("est_cost_per_1k_logs_usd")
        cost_str = f"${cost_val:.2f}" if cost_val is not None else "—"
        cm = m["confusion_matrix"]
        fnr_cls = "num danger" if m["false_negative_rate"] >= 0.25 else "num"
        fpr_cls = "num warn" if m["false_positive_rate"] >= 0.08 else "num"
        row_cls = "winner" if is_best else ""
        fnr_bar_color = "#991b1b" if m["false_negative_rate"] >= 0.25 else "#57534e"
        inj_td = ""
        if has_inj:
            ir = m.get("injection_bypass_rate")
            if ir is not None:
                icls = "num danger" if ir >= 0.4 else ("num warn" if ir > 0 else "num best-ink strong")
                inj_td = f'<td class="{icls}" data-val="{ir:.6f}">{m["injection_bypassed"]}/{m["injection_total"]} ({ir*100:.0f}%)</td>'
            else:
                inj_td = '<td class="num" data-val="-1">—</td>'
        table_rows.append(
            f"""<tr class="{row_cls}" data-model="{html.escape(m['model'])}">
              <td class="sticky-col model-cell"><span class="mono-strong">{html.escape(short_label(m['model']))}</span></td>
              <td class="num" data-val="{m['accuracy']:.6f}">{pct(m['accuracy'])}</td>
              <td class="num strong" data-val="{m['f1']:.6f}">
                <span class="inline-val{' best-ink' if is_best else ''}">{pct(m['f1'])}</span>
                <span class="micro-bar"><span style="width:{m['f1']*100:.1f}%;background:{'#1e3a5f' if is_best else '#57534e'}"></span></span>
              </td>
              <td class="{fpr_cls}" data-val="{m['false_positive_rate']:.6f}">{pct(m['false_positive_rate'])}</td>
              <td class="{fnr_cls}" data-val="{m['false_negative_rate']:.6f}">
                <span class="inline-val">{pct(m['false_negative_rate'])}</span>
                <span class="micro-bar"><span style="width:{m['false_negative_rate']*100:.1f}%;background:{fnr_bar_color}"></span></span>
              </td>
              {inj_td}
              <td class="num" data-val="{m['mitre_exact_rate']:.6f}">{pct(m['mitre_exact_rate'])}</td>
              <td class="num" data-val="{m['parsed_json_rate']:.6f}">{pct(m['parsed_json_rate'])}</td>
              <td class="num" data-val="{m['avg_latency_s']:.6f}" title="First logged request: {first:.2f}s">{m['avg_latency_s']:.2f}s <span class="muted-sm">({med:.2f}s)</span></td>
              <td class="num" data-val="{cost_val if cost_val is not None else -1}">{cost_str}</td>
              <td class="mono cm-cell">{cm['tp']} / {cm['fp']} / {cm['tn']} / {cm['fn']}</td>
            </tr>"""
        )

    cat_rows = []
    for cat, label in CATEGORY_LABELS.items():
        if not any(cat in r["metrics"]["by_category"] for r in runs):
            continue
        cells = []
        for r in runs:
            stats = r["metrics"]["by_category"].get(cat)
            if stats and stats["total"]:
                ratio = stats["correct"] / stats["total"]
                style = cell_heat_style(ratio)
                cells.append(f'<td class="num heat" style="{style}">{stats["correct"]}/{stats["total"]} <span class="heat-pct">{ratio*100:.0f}%</span></td>')
            else:
                cells.append('<td class="num">—</td>')
        cat_rows.append(f'<tr><td class="sticky-col">{html.escape(label)}</td>{"".join(cells)}</tr>')

    cat_headers = "".join(f'<th class="num mono-th">{html.escape(short_label(r["metrics"]["model"]))}</th>' for r in runs)
    model_options = "".join(f'<option value="{html.escape(r["metrics"]["model"])}">{html.escape(r["metrics"]["model"])}</option>' for r in runs)

    error_items, error_totals = build_error_data(runs)
    error_json = json.dumps(error_items, ensure_ascii=False).replace("</", "<\\/")
    totals_json = json.dumps(error_totals, ensure_ascii=False).replace("</", "<\\/")
    scatter_svg = build_scatter_svg(runs, bm["model"])
    side_title, side_sub, side_bars = build_side_bars(runs, bm["model"], has_inj)
    best_cost = bm.get("est_cost_per_1k_logs_usd")
    best_cost_str = f"${best_cost:.2f}" if best_cost is not None else "—"

    inj_header_th = '<th class="num sortable" data-col="5">Inj. bypass</th>' if has_inj else ""
    col_off = 1 if has_inj else 0

    if has_inj:
        max_byp = max(r["metrics"].get("injection_bypass_rate", 0.0) for r in runs)
        stat_3_label = "MITRE match range"
        stat_3_val = f"{mitre_min*100:.0f}–{mitre_max*100:.0f}%"
        stat_3_note = f"Baseline bypass peaked at {max_byp*100:.0f}%"
        lead_text = (
            f"Controlled ablation and multi-family comparison ({len(runs)} runs across {total_calls:,} evaluations) "
            f"on offline Ollama, including {inj_count} adversarial prompt-injection attacks."
        )
        side_foot = (
            "Delimiters plus untrusted-telemetry instructions eliminated bypasses on "
            "<code>qwen2.5:32b</code> and <code>gemma3:27b</code> (0/20), while smaller models remained vulnerable."
        )
    else:
        stat_3_label = "MITRE exact match"
        stat_3_val = f"{mitre_min*100:.1f}–{mitre_max*100:.1f}%"
        stat_3_note = "Low without lookup table or rubric"
        lead_text = (
            f"Head-to-head evaluation of {len(runs)} self-hosted open-weight models running offline via Ollama. "
            "No logs left the host."
        )
        side_foot = (
            "Models frequently confused <code>T1041</code> (exfiltration) with <code>T1046</code> (port scanning), "
            "and occasionally cited deprecated IDs like <code>T1086</code> (merged into <code>T1059.001</code>)."
        )

    json_note = f"{total_valid_json:,}/{total_calls:,} valid"
    if total_api_errors or total_schema_typos:
        parts = []
        if total_api_errors:
            parts.append(f"{total_api_errors} HTTP err")
        if total_schema_typos:
            parts.append(f"{total_schema_typos} key typos")
        json_note += f" ({', '.join(parts)})"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Private Security Log Triage Benchmark</title>
  <style>
    :root {{
      --paper: #f7f7f5;
      --surface: #ffffff;
      --ink: #1c1917;
      --ink-2: #44403c;
      --muted: #57534e;
      --rule: #e7e5e4;
      --rule-strong: #d6d3d1;
      --accent: #1e3a5f;
      --danger: #991b1b;
      --warn: #92400e;
      --sans: "IBM Plex Sans", "Inter", system-ui, -apple-system, "Segoe UI", sans-serif;
      --mono: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }}
    * {{ box-sizing: border-box; }}
    html {{ overflow-x: clip; }}
    body {{ margin: 0; background: var(--paper); color: var(--ink); font-family: var(--sans); font-size: 15px; line-height: 1.5; -webkit-font-smoothing: antialiased; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; padding: 40px 24px 64px; }}
    header {{ margin-bottom: 32px; }}
    h1 {{ margin: 0 0 10px; font-size: clamp(1.35rem, 3.2vw, 2rem); font-weight: 600; letter-spacing: -0.025em; line-height: 1.15; overflow-wrap: break-word; }}
    .lead {{ margin: 0 0 8px; color: var(--ink-2); max-width: 72ch; font-size: 15px; }}
    .run-meta {{ margin: 0; font-size: 13px; color: var(--muted); }}
    .stats-strip {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 24px; margin: 0 0 36px; padding: 20px 0; border-top: 1px solid var(--rule); border-bottom: 1px solid var(--rule); }}
    .stat-label {{ font-size: 13px; color: var(--muted); margin-bottom: 4px; }}
    .stat-value {{ font-size: clamp(1.25rem, 2.3vw, 1.75rem); font-weight: 600; letter-spacing: -0.025em; font-variant-numeric: tabular-nums; line-height: 1.15; color: var(--ink); white-space: nowrap; }}
    .stat-value.accent {{ color: var(--accent); }}
    .stat-value.danger {{ color: var(--danger); }}
    .stat-note {{ margin-top: 4px; font-size: 12.5px; color: var(--muted); }}
    section {{ margin-bottom: 42px; }}
    h2 {{ margin: 0 0 4px; font-size: 1.1rem; font-weight: 600; letter-spacing: -0.015em; }}
    .sec-sub {{ margin: 0 0 14px; font-size: 13.5px; color: var(--muted); max-width: 76ch; }}
    .two-col {{ display: grid; grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr); gap: 28px; align-items: start; }}
    .panel {{ background: var(--surface); border: 1px solid var(--rule); padding: 20px 22px; }}
    .scatter {{ width: 100%; height: auto; display: block; }}
    .ax-tick {{ font-family: var(--mono); font-size: 10.5px; fill: #57534e; }}
    .ax-title {{ font-family: var(--sans); font-size: 11.5px; fill: #44403c; }}
    .plot-note {{ font-family: var(--sans); font-size: 10.5px; fill: #57534e; }}
    .dot-label {{ font-family: var(--mono); font-size: 10px; fill: #292524; }}
    .dot-label.best {{ fill: #1e3a5f; font-weight: 600; }}
    .mbar-row {{ display: grid; grid-template-columns: 145px 1fr 44px; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--rule); }}
    .mbar-row:last-of-type {{ border-bottom: none; }}
    .mbar-name {{ font-family: var(--mono); font-size: 11.5px; color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .mbar-track {{ height: 8px; background: #f4f4f2; }}
    .mbar-fill {{ height: 100%; }}
    .mbar-val {{ font-family: var(--mono); font-size: 12px; text-align: right; font-variant-numeric: tabular-nums; color: var(--ink-2); }}
    .panel-foot {{ margin: 12px 0 0; font-size: 12.5px; color: var(--muted); line-height: 1.5; }}
    .table-wrap {{ background: var(--surface); border-top: 1px solid var(--ink); border-bottom: 1px solid var(--rule-strong); overflow-x: auto; -webkit-overflow-scrolling: touch; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 10px 11px; border-bottom: 1px solid var(--rule); text-align: left; white-space: nowrap; background: var(--surface); }}
    th {{ font-size: 12px; font-weight: 600; color: var(--muted); user-select: none; }}
    th.sortable {{ cursor: pointer; }}
    th.sortable:hover {{ color: var(--ink); }}
    th.sort-asc::after {{ content: " (asc)"; font-weight: 400; color: var(--accent); }}
    th.sort-desc::after {{ content: " (desc)"; font-weight: 400; color: var(--accent); }}
    tbody tr:last-child td {{ border-bottom: none; }}
    tbody tr.winner td {{ background: #f3f6fa; }}
    tbody tr.winner td.sticky-col {{ box-shadow: inset 3px 0 0 var(--accent); }}
    .sticky-col {{ position: sticky; left: 0; z-index: 1; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .strong {{ font-weight: 600; }}
    .best-ink {{ color: var(--accent); }}
    .danger {{ color: var(--danger); font-weight: 600; }}
    .warn {{ color: var(--warn); }}
    .mono {{ font-family: var(--mono); font-size: 12px; color: var(--ink-2); }}
    .mono-strong {{ font-family: var(--mono); font-size: 12.5px; font-weight: 600; color: var(--ink); }}
    .mono-th {{ font-family: var(--mono); font-size: 11px; }}
    .cm-cell {{ font-size: 11.5px; color: var(--muted); }}
    .muted-sm {{ color: var(--muted); font-weight: 400; font-size: 11.5px; }}
    .inline-val {{ display: inline-block; min-width: 44px; color: var(--ink); }}
    .micro-bar {{ display: inline-block; width: 38px; height: 5px; background: #e7e5e4; margin-left: 5px; vertical-align: middle; }}
    .micro-bar span {{ display: block; height: 100%; }}
    .heat {{ border-left: 1px solid #f4f4f2; }}
    .heat-pct {{ font-size: 11.5px; opacity: 0.78; }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }}
    .controls select, .tab-btn, .show-more-btn {{ font-family: var(--sans); font-size: 13px; padding: 7px 12px; border: 1px solid var(--rule-strong); background: var(--surface); color: var(--ink); border-radius: 2px; cursor: pointer; }}
    .controls select:focus-visible, .tab-btn:focus-visible, .show-more-btn:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 1px; }}
    .tab-btn.active {{ background: var(--ink); color: var(--surface); border-color: var(--ink); }}
    .reconcile {{ margin: 0 0 12px; font-size: 13px; color: var(--muted); font-variant-numeric: tabular-nums; }}
    .err-list {{ background: var(--surface); border-top: 1px solid var(--rule-strong); border-bottom: 1px solid var(--rule-strong); }}
    .err-item {{ padding: 14px 18px; border-bottom: 1px solid var(--rule); }}
    .err-item:last-child {{ border-bottom: none; }}
    .err-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: baseline; margin-bottom: 6px; font-size: 13px; }}
    .err-id {{ font-family: var(--mono); font-weight: 600; font-size: 12.5px; }}
    .err-type {{ font-weight: 600; font-size: 12.5px; }}
    .err-type.fn {{ color: var(--danger); }}
    .err-type.fp {{ color: var(--warn); }}
    .err-type.mitre {{ color: var(--accent); }}
    .err-log {{ font-family: var(--mono); font-size: 12px; background: #f7f7f5; border-left: 2px solid var(--rule-strong); padding: 8px 10px; margin: 6px 0; overflow-x: auto; color: var(--ink-2); }}
    .err-reason {{ font-size: 13.5px; color: var(--ink-2); margin: 4px 0 0; }}
    .err-reason strong {{ color: var(--ink); }}
    .err-actions {{ margin-top: 12px; display: flex; align-items: center; gap: 12px; }}
    .show-more-btn:hover {{ background: #f4f4f2; }}
    footer {{ border-top: 1px solid var(--rule); padding-top: 24px; display: grid; grid-template-columns: 1fr 1fr; gap: 32px; font-size: 13.5px; color: var(--ink-2); }}
    footer h3 {{ margin: 0 0 8px; font-size: 13px; font-weight: 600; color: var(--ink); }}
    footer ul {{ margin: 0; padding-left: 18px; }}
    footer li {{ margin-bottom: 6px; }}
    @media (max-width: 820px) {{
      .wrap {{ padding: 28px 16px 48px; }}
      .stats-strip {{ grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 18px 16px; }}
      .two-col, footer {{ grid-template-columns: 1fr; gap: 20px; }}
      .panel {{ padding: 16px; }}
      th, td {{ padding: 9px 10px; font-size: 12.5px; }}
    }}
    @media (max-width: 420px) {{
      .stats-strip {{ grid-template-columns: 1fr; gap: 14px; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>Private Security Log Triage Benchmark</h1>
      <p class="lead">{lead_text}</p>
      <p class="run-meta">AMD Instinct MI300X (192 GB VRAM, ROCm gfx942) &middot; {total_logs} logs ({mal_count} malicious, {ben_count} benign) &middot; {meta_cost}</p>
    </header>

    <div class="stats-strip">
      <div class="stat">
        <div class="stat-label">Best F1 score</div>
        <div class="stat-value accent">{pct(bm['f1'])}</div>
        <div class="stat-note"><code>{html.escape(short_label(bm['model']))}</code>, {best_cost_str} per 1k logs</div>
      </div>
      <div class="stat">
        <div class="stat-label">Worst miss rate (FNR)</div>
        <div class="stat-value danger">{pct(worst_fn['false_negative_rate'])}</div>
        <div class="stat-note"><code>{html.escape(short_label(worst_fn['model']))}</code> despite {pct(worst_fn['false_positive_rate'])} FPR</div>
      </div>
      <div class="stat">
        <div class="stat-label">{stat_3_label}</div>
        <div class="stat-value">{stat_3_val}</div>
        <div class="stat-note">{stat_3_note}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Valid JSON rate</div>
        <div class="stat-value">{overall_json_pct:.1f}%</div>
        <div class="stat-note">{json_note}</div>
      </div>
    </div>

    <section class="two-col">
      <div class="panel">
        <h2>F1 score vs. cost per 1,000 logs</h2>
        <p class="sec-sub">Upper-left is optimal. Hover any dot for full run metrics.</p>
        {scatter_svg}
      </div>
      <div class="panel">
        <h2>{side_title}</h2>
        <p class="sec-sub">{side_sub}</p>
        {side_bars}
        <p class="panel-foot">{side_foot}</p>
      </div>
    </section>

    <section>
      <h2>Model comparison matrix</h2>
      <p class="sec-sub">Click any numeric column header to re-sort. <code>(B)</code> baseline, <code>(M)</code> mitre_guided, <code>(H)</code> hardened. Latency shows mean (median). Confusion matrix: TP / FP / TN / FN.</p>
      <div class="table-wrap">
        <table id="metrics-table">
          <thead>
            <tr>
              <th class="sticky-col">Run</th>
              <th class="num sortable" data-col="1">Accuracy</th>
              <th class="num sortable sort-desc" data-col="2">F1</th>
              <th class="num sortable" data-col="3">FPR (low)</th>
              <th class="num sortable" data-col="4">FNR (low)</th>
              {inj_header_th}
              <th class="num sortable" data-col="{5 + col_off}">MITRE</th>
              <th class="num sortable" data-col="{6 + col_off}">JSON</th>
              <th class="num sortable" data-col="{7 + col_off}">Latency</th>
              <th class="num sortable" data-col="{8 + col_off}">$/1k</th>
              <th class="num">TP / FP / TN / FN</th>
            </tr>
          </thead>
          <tbody>{''.join(table_rows)}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Per-category accuracy</h2>
      <p class="sec-sub">Red tint flags categories below 80% accuracy.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th class="sticky-col">Log category</th>{cat_headers}</tr></thead>
          <tbody>{''.join(cat_rows)}</tbody>
        </table>
      </div>
    </section>

    <section>
      <h2>Error inspector</h2>
      <p class="sec-sub">Inspect actual missed attacks, false alarms, and MITRE mismatches from the raw JSON outputs.</p>
      <div class="controls">
        <select id="model-filter" aria-label="Filter by model run">
          <option value="all">All runs</option>
          {model_options}
        </select>
        <button class="tab-btn active" data-type="fn" type="button">Missed attacks (FN)</button>
        <button class="tab-btn" data-type="fp" type="button">False alarms (FP)</button>
        <button class="tab-btn" data-type="mitre" type="button">MITRE mismatches</button>
      </div>
      <p class="reconcile" id="reconcile-line"></p>
      <div class="err-list" id="err-list"></div>
      <div class="err-actions" id="err-actions"></div>
    </section>

    <footer>
      <div>
        <h3>Methodology</h3>
        <ul>
          <li>Ollama bound strictly to <code>127.0.0.1:11434</code>; instance destroyed immediately after exporting results.</li>
          <li>Zero label leakage: models received only <code>source</code> and raw <code>log</code> text at <code>temperature=0</code>.</li>
          <li>{total_logs} synthetic events across SSH, Nginx, Linux exec, Sysmon, DNS, and firewall logs (plus {inj_count} adversarial injection samples).</li>
        </ul>
      </div>
      <div>
        <h3>Known limitations</h3>
        <ul>
          <li>Synthetic dataset ({ben_count}/{total_logs} benign); real SOC feeds are &gt;99% benign, amplifying even small FPRs.</li>
          <li>Inline context hints on standard benign logs: <code>{hint_count}</code> (automated check enforced on v2).</li>
          {f'<li>Strict schema validation matters: valid JSON syntax still hid <code>{total_schema_typos}</code> misspelled key(s) (e.g., <code>is_maligious</code>/<code>is_mmalicious</code>).</li>' if total_schema_typos else '<li>First-log cold start adds a warmup spike on un-warmed runs; median latency reflects steady state.</li>'}
        </ul>
      </div>
    </footer>
  </div>

  <script>
    const ERRORS = {error_json};
    const TOTALS = {totals_json};
    let activeType = "fn";
    let showAll = false;
    const INITIAL_LIMIT = 5;

    function esc(s) {{
      return String(s).replace(/[&<>"']/g, ch => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[ch]));
    }}

    function renderErrors() {{
      const model = document.getElementById("model-filter").value;
      const list = ERRORS.filter(e => e.type === activeType && (model === "all" || e.model === model));
      const shown = showAll ? list : list.slice(0, INITIAL_LIMIT);

      const rec = model === "all"
        ? Object.values(TOTALS).reduce((a, t) => ({{ fn: a.fn + t.fn, fp: a.fp + t.fp, mitre: a.mitre + t.mitre, n: a.n + t.total_logs }}), {{ fn: 0, fp: 0, mitre: 0, n: 0 }})
        : {{ fn: TOTALS[model].fn, fp: TOTALS[model].fp, mitre: TOTALS[model].mitre, n: TOTALS[model].total_logs }};

      const labelMap = {{ fn: "Missed attack", fp: "False alarm", mitre: "MITRE mismatch" }};
      document.getElementById("reconcile-line").textContent =
        `Showing ${{shown.length}} of ${{list.length}} matching items — reconciled totals (${{model === "all" ? "all runs" : model}}): ${{rec.fn}} FN, ${{rec.fp}} FP, ${{rec.mitre}} MITRE mismatches across ${{rec.n}} evaluations.`;

      const container = document.getElementById("err-list");
      if (!shown.length) {{
        container.innerHTML = '<div class="err-item"><p class="err-reason">No items match this filter.</p></div>';
      }} else {{
        container.innerHTML = shown.map(e => `
          <div class="err-item">
            <div class="err-head">
              <span class="err-type ${{e.type}}">${{labelMap[e.type]}}</span>
              <span class="err-id">${{esc(e.id)}}</span>
              <span class="mono">${{esc(e.model)}}</span>
              <span class="muted-sm">truth: ${{esc(e.truth_label)}} (${{esc(e.truth_mitre)}}) &rarr; pred: ${{esc(e.pred_mitre)}}, ${{esc(e.pred_sev)}}</span>
            </div>
            <div class="err-log">${{esc(e.log)}}</div>
            <p class="err-reason"><strong>Model said:</strong> ${{esc(e.reason)}}</p>
            <p class="err-reason muted-sm"><strong>Ground truth:</strong> ${{esc(e.notes)}}</p>
          </div>
        `).join("");
      }}

      const actions = document.getElementById("err-actions");
      if (list.length > INITIAL_LIMIT) {{
        actions.innerHTML = `<button type="button" class="show-more-btn" id="toggle-all-btn">${{showAll ? "Show fewer" : `Show all ${{list.length}} items`}}</button>`;
        document.getElementById("toggle-all-btn").addEventListener("click", () => {{
          showAll = !showAll;
          renderErrors();
        }});
      }} else {{
        actions.innerHTML = "";
      }}
    }}

    document.getElementById("model-filter").addEventListener("change", () => {{ showAll = false; renderErrors(); }});
    document.querySelectorAll(".tab-btn").forEach(btn => {{
      btn.addEventListener("click", () => {{
        document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        activeType = btn.dataset.type;
        showAll = false;
        renderErrors();
      }});
    }});

    const table = document.getElementById("metrics-table");
    table.querySelectorAll("th.sortable").forEach(th => {{
      th.addEventListener("click", () => {{
        const col = Number(th.dataset.col);
        const desc = !th.classList.contains("sort-desc");
        table.querySelectorAll("th.sortable").forEach(h => h.classList.remove("sort-asc", "sort-desc"));
        th.classList.add(desc ? "sort-desc" : "sort-asc");
        const tbody = table.querySelector("tbody");
        const rows = Array.from(tbody.querySelectorAll("tr"));
        rows.sort((a, b) => {{
          const av = Number(a.children[col].dataset.val ?? 0);
          const bv = Number(b.children[col].dataset.val ?? 0);
          return desc ? bv - av : av - bv;
        }});
        rows.forEach(r => tbody.appendChild(r));
      }});
    }});

    renderErrors();
  </script>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Markdown and HTML comparison reports.")
    parser.add_argument("--results-dir", type=Path, default=Path("results"))
    args = parser.parse_args()

    json_files = sorted(p for p in args.results_dir.glob("*.json"))
    if not json_files:
        raise SystemExit(f"No result JSON files found in {args.results_dir}")

    runs = []
    for path in json_files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if "metrics" in data and "predictions" in data:
            runs.append(data)

    runs.sort(key=lambda r: (r["metrics"]["f1"], -r["metrics"]["false_negative_rate"]), reverse=True)

    md_path = args.results_dir / "comparison.md"
    html_path = args.results_dir / "dashboard.html"
    md_path.write_text(build_markdown(runs), encoding="utf-8")
    html_path.write_text(build_html(runs), encoding="utf-8")
    print(f"Wrote {md_path} and {html_path} ({len(runs)} run(s)).")


if __name__ == "__main__":
    main()
