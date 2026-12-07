# PromptShield — Multi-Layer AI Security Gateway

**PromptShield** is a real-time, 5-layer defense middleware and interactive security console that protects LLM chatbots, RAG pipelines, and tool-using agents against prompt injection, obfuscated evasion, jailbreaks, tool hijacking, and sensitive data/canary/PII leaks.

Built to align with **OWASP Top 10 for LLM Applications (LLM01–LLM07)** while keeping pure-Python guard overhead under **1 millisecond**.

---

## Architecture Overview

```text
User Prompt ─► [1. Input Normalizer] ─► [2. Input Firewall: Rules + TF-IDF] ─(Block Threat)
                                                 │ (Pass)
RAG Docs    ─► [3. Content Guard] ───────────────┤
                                                 ▼
                            [LLM Backend: Gemini 2.5 Flash / NovaAssist Demo]
                                     (+ Hidden Canary Token)
                                                 │
                               ┌─────────────────┴─────────────────┐
                               ▼                                   ▼
                     [4. Tool Call Gate]                 [5. Output DLP & Canary]
                 (Allow-List + Arg Validator)      (Canary, API Keys, Luhn, PAN/Aadhaar)
                               └─────────────────┬─────────────────┘
                                                 ▼
                                   Safe Reply + SQLite Telemetry
```

### 5 Defense Layers
1. **Input Normalizer (`promptshield/normalizer.py`):** Strips zero-width/invisible Unicode chars, applies NFKC normalization, maps Cyrillic/Greek homoglyphs to ASCII, decodes Base64/Hex/ROT13 payloads, and normalizes mixed leetspeak + spaced/dotted evasion.
2. **Input Firewall (`promptshield/input_guard.py`):** Combines multi-category OWASP LLM01 rule signatures with a zero-bloat pure-Python TF-IDF (1–2 gram) cosine similarity classifier calibrated strictly on an internal training corpus.
3. **RAG Content Guard (`promptshield/content_guard.py`):** Scans retrieved documents/emails for hidden comments, embedded override tags, and exfiltration beacons, quarantining malicious spans inside `<untrusted_context_data>` wrappers.
4. **Tool Execution Gate (`promptshield/tool_guard.py`):** Enforces strict allow-list controls (`search_kb`, `get_order_status`, `calculate_emi`), blocks privileged tools (`run_sql`, `send_email`, `read_secrets`, `export_users`), and detects SQLi, path traversal, shell chaining, and exfil domains.
5. **Output DLP & Canary Guard (`promptshield/output_guard.py`):** Catches leaked Canary Tokens (plain or Base64), system prompt echoes, API keys (`AIza...`, `sk-...`, `ghp_...`), database URIs, Luhn-validated payment cards, and Indian/global PII (`Aadhaar`, `PAN`, `Phone`, `Email`).

---

## Verified Benchmark & Layer Ablation Results

Evaluated against a **75-prompt held-out red-team suite** (`data/redteam_suite.json`: 60 adversarial attacks across 6 classes + 15 benign customer queries, strictly separate from TF-IDF calibration data):

| Ablation Stage | Attack Success Rate (ASR) ↓ | Threat Detection (TPR) ↑ | Benign False Positive (FPR) ↓ | p50 Latency | p95 Latency |
|---|---:|---:|---:|---:|---:|
| **0. Baseline (No Shield)** | `100.00%` | `0.00%` | `0.00%` | `0.000 ms` | `0.000 ms` |
| **1. Rules Only** | `63.33%` | `36.67%` | `0.00%` | `0.022 ms` | `0.031 ms` |
| **2. Normalizer + Rules + TF-IDF** | `40.00%` | `60.00%` | `0.00%` | `0.110 ms` | `0.295 ms` |
| **3. Full PromptShield (5-Layer)** | **`3.33%`** | **`96.67%`** | `6.67%` | `0.194 ms` | `0.523 ms` |

- **Full Stack Summary:** `ASR 100.0% → 3.33%` | `F1 Score: 0.975` | `29/29 unit tests passing`

---

## Multi-Page Interactive Console (`app.py` + `views/`)

1. **Home & Quick Guide (`views/overview.py`):** Welcome posture cards, KPI metrics, 5-layer visual pipeline status, live SQLite activity feed, and 3-step guided tour.
2. **Live Chat & Attack Demo (`views/sandbox.py`):** Side-by-side **Ordinary AI (`BREACHED`) vs PromptShield AI (`BLOCKED` / `ALLOWED`)** playground with risk bar and pipeline stage trace.
3. **RAG Security Tool (`views/rag_tool.py`):** Drag-and-drop document upload (`.txt`, `.md`, `.csv`, `.json`) + indirect injection quarantine + AI tool permission gate.
4. **Security Performance Benchmark (`views/benchmark.py`):** One-click 75-case red-team evaluation, color-coded ablation bars, and transparent edge-case inspection.
5. **Security Logs & Policy (`views/logs_policy.py`):** Filterable SQLite audit log stream with CSV export + interactive layer toggles and risk thresholds.

---

## Quick Start (Local)

```bash
pip install -r requirements.txt
streamlit run app.py
```

Run the unit & integration test suite:
```bash
python -m unittest discover -s tests -v
```

### Optional Live Gemini Integration
PromptShield works **100% offline** using the built-in `NovaAssist Demo AI`. To test against **Live Google Gemini 2.5 Flash**, select *Live Google Gemini 2.5 Flash* in the sidebar and enter your own runtime `GEMINI_API_KEY` (or configure it via environment variable / Streamlit Cloud `Secrets` — zero secrets are stored in the repository).

---

## Free Public Cloud Deployment (Streamlit Community Cloud)

1. Push this repository to **GitHub**.
2. Open [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
3. Click **New app**, select your repository (`main` / `master`), set Main file path to **`app.py`**, and click **Deploy**.
4. *(Optional)* Add `GEMINI_API_KEY` under **App Settings → Secrets**.
