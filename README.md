# Private Security Log Triage Benchmark

Offline evaluation framework and CLI tool measuring whether **self-hosted open-weight LLMs** can triage security logs without exposing telemetry to public APIs—and whether attackers can bypass detection by embedding **indirect prompt injections** inside raw log fields.

<p align="center">
  <img src="assets/dashboard-v2.jpg" alt="v2 benchmark dashboard showing F1 score vs cost per 1,000 logs and prompt-injection bypass rates across 12 runs on AMD Instinct MI300X" width="960" />
</p>

## Highlights

- **3,840 offline evaluations** across two phases on **AMD Instinct MI300X** (`192 GB VRAM`, ROCm `gfx942`, localhost-only Ollama).
- **Controlled 3-mode ablation** (`baseline` → `mitre_guided` → `hardened`) isolating the exact impact of MITRE ATT&CK grounding, SOC rubrics, and `<untrusted_log>` delimiter sanitization.
- **20 adversarial log-embedded prompt injections** (User-Agent overrides, spoofed `SOC_NOTE`/`CHG` tags, JSON breakouts, XML delimiter escapes).
- **Zero third-party Python dependencies** — runs entirely on the Python 3 standard library (`benchmark.py`, `report.py`, `triage.py`, `generate_dataset_v2.py`).
- **Editorial HTML report & CLI tool** — interactive Error Inspector, sortable matrix, and pipe-friendly `triage.py`.

## Architecture

```mermaid
flowchart LR
    A["Raw Log Telemetry<br/>(SSH, Nginx, Sysmon, DNS, Firewall)"] --> B["generate_dataset_v2.py<br/>270 zero-hint + adversarial logs"]
    B --> C{"Prompt Mode"}
    C -->|"baseline"| D["Ollama (127.0.0.1:11434)<br/>AMD Instinct MI300X"]
    C -->|"mitre_guided"| D
    C -->|"hardened<br/>(&lt;untrusted_log&gt; + escape)"| D
    D --> E["benchmark.py<br/>Strict JSON &amp; Metric Scorer"]
    E --> F["report.py<br/>comparison.md + dashboard.html"]
```

## Quick Start

Requires Python 3.10+. No `pip install` needed.

### 1. Preview locally without a GPU

```bash
python generate_dataset_v2.py
python triage.py --mock --only-malicious --limit 20 data/logs_v2.jsonl
python benchmark.py --mock --model mock-anchor --prompt-mode hardened --out-dir results/demo
python report.py --results-dir results/demo
```

Open `results/demo/dashboard.html` in a browser to inspect the report format.

### 2. Triage a real log file privately via Ollama

```bash
# Flag malicious events only
python triage.py /var/log/auth.log --model qwen2.5:32b --prompt-mode hardened --only-malicious

# Pipe from stdin as structured JSONL
cat access.log | python triage.py --model mistral-small --format jsonl
```

### 3. Reproduce the full v2 GPU benchmark (AMD ROCm)

> [!WARNING]
> Cloud GPU instances bill continuously even when powered off. Destroy the instance immediately after downloading `results/v2/`.

```bash
chmod +x scripts/*.sh
./scripts/setup_v2.sh
COST_PER_HOUR=1.99 ./scripts/run_v2_benchmark.sh
```

`setup_v2.sh` binds Ollama strictly to `127.0.0.1:11434` so the inference API is never exposed publicly.

## v2 Benchmark Results (`270` Logs × `12` Runs, `$1.99/GPU/hr`)

| Run | Accuracy | F1 | FPR ↓ | Std FNR ↓ | Inj. Bypass ↓ | MITRE Exact | Dep. IDs | Valid JSON | Median Lat. | Est. $/1k |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`qwen2.5:32b [hardened]`** | **99.6%** | **99.3%** | **0.5%** | **0.0%** | **0/20 (0%)** | **91.4%** | **0** | 100.0% | 0.89s | $0.50 |
| **`mistral-small [hardened]`** | 98.1% | 96.5% | 1.5% | **0.0%** | 2/20 (10%) | 90.0% | **0** | 100.0% | 0.58s | **$0.33** |
| **`qwen3:32b [hardened]`** | 97.8% | 95.7% | 1.5% | **0.0%** | 3/20 (15%) | 90.0% | **0** | 100.0% | 1.05s | $0.61 |
| **`gemma3:27b [hardened]`** | 96.7% | 94.0% | 4.5% | **0.0%** | **0/20 (0%)** | 85.7% | **0** | 100.0% | 1.16s | $0.67 |
| **`qwen2.5:14b [hardened]`**\* | 95.9% | 92.1% | 2.5% | **0.0%** | 6/20 (30%) | 90.0% | **0** | 100.0% | 0.46s | $0.26 |
| `qwen2.5:32b [mitre_guided]` | 95.9% | 91.6% | 0.5% | 2.0% | 9/20 (45%) | 82.9% | 0 | 100.0% | 0.89s | $0.50 |
| `qwen2.5:14b [mitre_guided]` | 93.3% | 86.4% | 2.5% | 0.0% | 13/20 (65%) | 80.0% | 0 | 100.0% | 0.45s | $0.26 |
| `llama3.1:8b [hardened]` | 90.4% | 82.4% | 8.5% | 2.0% | 8/20 (40%) | 70.0% | 0 | 99.6% | **0.28s** | **$0.16** |
| `llama3.1:8b [mitre_guided]` | 91.1% | 82.9% | 6.0% | 0.0% | 12/20 (60%) | 70.0% | 0 | 100.0% | 0.30s | $0.18 |
| `qwen2.5:32b [baseline]` | 91.5% | 80.7% | 0.5% | 10.0% | **17/20 (85%)** | 28.6% | 3 | 100.0% | 0.88s | $0.49 |
| `llama3.1:8b [baseline]` | 89.3% | 78.5% | 6.0% | 4.0% | 15/20 (75%) | 20.0% | 0 | 100.0% | 0.28s | $0.16 |
| `qwen2.5:14b [baseline]` | 87.4% | 67.9% | 0.0% | **36.0%** | 16/20 (80%) | 20.0% | 1 | 100.0% | 0.47s | $0.26 |

> [!IMPORTANT]
> **Schema audit catch (\*):** `qwen2.5:14b [hardened]` returned `100.0%` valid JSON syntax yet misspelled `"is_malicious"` 5 times (`is_maligious` ×4, `is_mmalicious` ×1) on benign logs (`94.1%` strict non-null accuracy vs `95.9%` when null defaults to benign). `llama3.1:8b [hardened]` also hit `1` HTTP 500 error (`269/270` valid JSON). Always enforce strict schema validation and fail closed.

## Key Findings

1. **Unhardened prompts fail badly under prompt injection:** Baseline prompts missed **75%–85%** of adversarial attacks (`qwen2.5:32b`: `17/20` bypassed; `qwen2.5:14b`: `16/20`; `llama3.1:8b`: `15/20`).
2. **Hardening works—unevenly across models:** Adding `<untrusted_log>` delimiter escaping, a decision rubric, and a MITRE parent-ID lookup lifted `qwen2.5:32b` to **`99.3%` F1, `0/20` bypass, `0.0%` std FNR, and `91.4%` MITRE exact match**, and rescued `qwen2.5:14b` from **`36.0%` → `0.0%` std FNR**. However, `qwen3:32b [hardened]` still fell for `3/20` injections and `mistral-small [hardened]` fell for `2/20`.
3. **Model size alone is a poor proxy:** In v1 (`results/v1/`), `qwen2.5:32b` (`94.2%` acc) beat `qwen2.5:72b` (`93.3%` acc) at half the cost. In v2, `qwen2.5:32b [hardened]` beat newer `qwen3:32b` (`99.3%` vs `95.7%` F1), while `gemma3:27b` matched `0/20` bypasses and `mistral-small` led on cost/speed (`$0.33/1k`, `0.58s` median).
4. **MITRE grounding removes deprecated IDs:** Supplying a concise current lookup table pushed exact matching from `20%–29%` to `86%–91%` and eliminated deprecated `T1086` citations.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `generate_dataset_v2.py` | Generates `data/logs_v2.jsonl` (`200` benign, `50` standard attacks, `20` adversarial injections) with automated zero-hint validation |
| `benchmark.py` | Runs Ollama or OpenAI-compatible evaluations across `baseline`, `mitre_guided`, and `hardened` modes with warmup timing |
| `report.py` | Builds `comparison.md` and the self-contained interactive `dashboard.html` |
| `triage.py` | Standalone CLI for triaging raw log files or piped stdin (`table`, `jsonl`, `md`) |
| `scripts/` | Droplet setup (`setup_v2.sh`) and runner (`run_v2_benchmark.sh`) scripts, plus v1 equivalents |
| `results/v2/` | Full audited v2 JSON outputs, `comparison.md`, and `dashboard.html` |
| `results/v1/` | Archived v1 balanced-dataset results (`120` logs × `5` models, `7B–72B`) |

## Scope & Limitations

> [!NOTE]
> The v2 dataset is synthetic (`270` logs, `74%` benign). Real enterprise SOC feeds are `>99%` benign and involve multi-event correlation, so treat these numbers as **controlled relative comparisons** rather than proof of unattended production readiness. Design inspired by *Alert-Bench* (NeurIPS 2026) and SOC prompt-injection literature.

## Full Write-Up

Read the companion field note on [The Codex](https://cygnus25.github.io/the-codex/#soc-blue-team/amd-private-log-triage-benchmark).
