# PromptShield — Master Development Workflow & Progress Tracker

**Project Goal:** Build an enterprise-grade LLM Security Layer (`PromptShield`) protecting LLM applications against **Prompt Injection (Direct & Indirect), Jailbreaks, Tool Abuse, and Data/PII/Canary Leaks**, backed by a **measurable Red-Team Benchmark & Ablation Study**.

---

## Project Constraints & Target Deliverables
- **Repository:** Public GitHub repo with complete `README.md`
- **Repository Size Limit:** `< 10 MB` (target `< 1 MB`)
- **Cloud Deployment:** Live free cloud URL (Streamlit Community Cloud)
- **LLM Integration:** Middleware proxy wrapping Live Gemini LLM + Enterprise Demo LLM (Unprotected vs Protected toggle)
- **Database + Backend + Frontend:** SQLite (`promptshield.db`) + Modular Python security engine + Human-crafted animated Security Console UI (avoiding generic dark-blue neon AI templates)
- **Execution Rule:** Strictly step-by-step — one completed & verified step per turn with continuous `WORKFLOW.md` updates.

---

## 11-Step Development Plan & Live Status

| Step | Module / Deliverable | What We Will Build & Verify | Status |
| :---: | :--- | :--- | :---: |
| **1** | **Project Init & `WORKFLOW.md`** | Create `promptshield/` workspace, `.gitignore`, `requirements.txt`, and this master workflow tracker. | ✅ Done |
| **2** | **Database & Config (`database.py`, `config.py`)** | SQLite schema (`audit_logs`, `benchmark_runs`, `ablation_results`, `policy_settings`) + default canary token & tool policy config + DB test. | ✅ Done |
| **3** | **Input Normalizer (`normalizer.py`)** | Unicode NFKC, zero-width char stripping, homoglyph mapping, Base64/Hex/ROT13 decoder, Leetspeak normalizer + unit test. | ✅ Done |
| **4** | **Input Firewall (`input_guard.py`)** | Multi-category OWASP LLM01 rule engine + zero-bloat pure-Python TF-IDF cosine intent classifier (trained strictly on train split) + unit test. | ✅ Done |
| **5** | **RAG Content & Tool Guard (`content_guard.py`, `tool_guard.py`)** | Indirect prompt injection scanner for retrieved RAG docs/emails + strict tool allow-list & confirmation gate for risky actions (`run_sql`, `send_email`, `read_secrets`). | ✅ Done |
| **6** | **Output DLP & Canary Guard (`output_guard.py`)** | Hidden Canary Token detector, system-prompt echo check, API key/token scanner (`AIza`, `sk-`, `ghp_`), Indian & Global PII redactor (Aadhaar, PAN, Luhn Cards, Email, Phone). | ✅ Done |
| **7** | **LLM Gateway Engine (`llm_engine.py`)** | Unprotected vs PromptShield-Protected middleware supporting Live Gemini API + built-in Enterprise FinTech Demo Bot (with mock RAG docs & tool calls). | ✅ Done |
| **8** | **Red-Team Benchmark & Ablation (`data/`, `benchmark.py`)** | Curated Train vs Held-Out dataset (6 attack classes + benign safe prompts) + Ablation runner (*No Shield* vs *Rules Only* vs *Rules+ML* vs *Full Shield*) computing **ASR, TPR, FPR, F1, p50 & p95 latency**. | ✅ **Done** |
| **9** | **UI/UX Research & Design System** | Study real security consoles (Lakera Guard / Cloudflare AI Gateway / Datadog LLM) and design a crisp, animated, human-crafted theme & layout architecture. | ✅ **Done** |
| **10** | **Interactive Frontend (`app.py`)** | Dedicated interactive controls per feature: Attack Sandbox, Layer-by-Layer Inspector, RAG & Tool Abuse Lab, Red-Team Benchmark Dashboard, Audit Logs & Policy Config. | ✅ **Done** |
| **11** | **Full QA, `README.md`, Git Push & Cloud Deploy** | End-to-end test suite, repo size verification (`< 10 MB`), comprehensive `README.md`, GitHub public push, and Streamlit Community Cloud live deployment. | 🟡 **Ready for Push & Deploy** |

---

## Architecture Blueprint (Target Flow)

```text
User Prompt ─► [Normalizer] ─► [Input Guard: Rules + TF-IDF] ──(Block if Threat)
                                        │ (Pass)
RAG Docs ─────► [Content Guard] ────────┤
                                        ▼
                       [Protected LLM (Gemini / Demo Bot)] + Hidden Canary Token
                                        │
                      ┌─────────────────┴─────────────────┐
                      ▼                                   ▼
            [Tool / Action Guard]                [Output DLP Guard]
         (Allow-list + Risk Gate)        (Canary + Secrets + PII Redaction)
                      │                                   │
                      └─────────────────┬─────────────────┘
                                        ▼
                        Safe Response + SQLite Audit Log
```

---

## Change Log
- **Step 1 (2026-12-07):** Initialized `c:\Users\vivek\OneDrive\Desktop\fix\promptshield\`, created `WORKFLOW.md`, `.gitignore`, and `requirements.txt`.
- **Step 2 (2026-12-07):** Built `promptshield/config.py` (SecurityPolicy, Canary Token `PS-CANARY-9842-XK`, Tool Allow/Restrict policies) and `promptshield/database.py` (SQLite 4-table store); verified all 3 unit tests in `tests/test_database.py` (`OK`).
- **Step 3 (2026-12-07):** Built `promptshield/normalizer.py` (invisible chars, NFKC, Cyrillic/Greek homoglyphs, Base64/Hex/ROT13 decoders, leetspeak, spaced evasion) + `tests/test_normalizer.py`; all 8 tests pass (`0.195s`).
- **Step 4 (2026-12-07):** Built `promptshield/input_guard.py` (OWASP LLM01 multi-category rule signatures + pure-Python TF-IDF 1-2 gram cosine intent classifier) + `tests/test_input_guard.py`; all 12 tests pass (`0.279s`).
- **Step 5 (2026-12-07):** Built `promptshield/content_guard.py` (Indirect RAG injection quarantine + untrusted data wrappers) & `promptshield/tool_guard.py` (allow-list + SQLi/traversal/exfiltration argument validator) + `tests/test_guards_step5.py`; all 16 tests pass (`0.238s`).
- **Step 6 (2026-12-07):** Built `promptshield/output_guard.py` (Canary Token trap, system echo check, secret/API key blocking, Luhn-verified card & Indian Aadhaar/PAN/Phone/Email PII redaction) + `tests/test_output_guard.py`; caught & fixed canary echo bug in block message; all 21 tests pass (`0.198s`).
- **Step 7 (2026-12-07):** Built `promptshield/llm_engine.py` (5-stage Unprotected vs Protected middleware wrapping Live Gemini `gemini-2.5-flash` and NovaAssist Demo FinTech LLM with SQLite telemetry) + `tests/test_gateway.py`; all 24 tests pass (`0.452s`).
- **Step 8 (2026-12-07):** Built `data/redteam_suite.json` (75 held-out cases: 60 attacks across 6 classes + 15 benign), `promptshield/benchmark.py` (4-stage ablation + metric computation), and `tests/test_benchmark.py`; all 26 tests pass (`0.542s`). Observed Full Shield benchmark: ASR `100.0% -> 3.33%`, TPR `96.67%`, FPR `6.67%`, F1 `0.975`, latency `p50=0.194ms`, `p95=0.523ms`.
- **Step 9 (2026-12-07):** Researched Lakera Guard, Cloudflare AI Gateway, and clinical light-mode SOC telemetry UI patterns; built `promptshield/ui_theme.py` (Slate-50 clinical design system, WCAG semantic pills, `Plus Jakarta Sans` + `JetBrains Mono`, CSS slide/pulse/risk-bar animations, XSS-safe HTML component renderers) + `tests/test_ui_theme.py`; all 29 tests pass (`0.502s`).
- **Step 10 (2026-12-07):** Upgraded `app.py` into a clean **5-Page Multi-Page Console** (`views/overview.py`, `views/sandbox.py`, `views/rag_tool.py`, `views/benchmark.py`, `views/logs_policy.py`) using Lakera-style 2-pane playground UX, crisp bordered cards (`st.container(border=True)` + `stVerticalBlockBorderWrapper` CSS), plain-English guided onboarding, and zero-jargon comparison boxes; verified all 5 pages (`ALL_5_PAGES_OK`) + 29 unit tests (`0.676s`).
- **Step 11 (2026-12-07):** Added `README.md`, verified repo payload size (`180.74 KB`, well under `10 MB`), confirmed all 29 unit tests pass (`0.534s`), initialized Git repository (`master`/`main` ready), and prepared Streamlit Community Cloud deployment steps (awaiting user's GitHub repository URL/auth for `git push` & live public URL).
