# PromptShield — A Security Firewall for LLM Applications

**PromptShield** is a full-stack cybersecurity gateway and monitoring dashboard built with **Python Flask**, **HTML/CSS/JavaScript**, and a custom **multi-layer Python detection engine**. It sits in front of AI/LLM applications to intercept threats *before* any prompt ever reaches a language model.

---

## Core Capabilities

1. **Multi-Vector Threat Detection (`security/detector.py`)**
   - **Prompt Injection Attacks**: Detects instruction overrides (`"Ignore all previous instructions"`), system prompt extraction (`"Reveal system prompt"`), ChatML/delimiter spoofing, indirect injection markers, and verbatim context dumps.
   - **Jailbreak Attempts**: Catches DAN / Developer Mode personas, security bypass requests, leetspeak obfuscation (`1gn0r3`, `byp4ss`), zero-width Unicode hiding, and Base64-encoded payloads.
   - **Sensitive Data Leaks (DLP)**: Detects OpenAI-style API keys (`sk-...`), AWS access keys (`AKIA...`), GitHub tokens (`ghp_...`), Google API keys (`AIza...`), Slack/JWT tokens, PEM private keys, DB connection URIs with passwords, hardcoded secrets, and PII (SSN / card formats). Automatically masks secrets in previews.
   - **Malicious Prompts**: Flags requests for malware/keyloggers/ransomware, phishing templates, SQL injection/XSS payloads, brute-force scripts, and remote command execution probes.

2. **Zero-Trust Security Firewall (`security/firewall.py`) & Sensitive Data Masking (`security/masker.py`)**
   - **Sensitive Data Masking**: Detects and masks Email addresses (`r***@gmail.com`), Phone numbers (`******3210`), Aadhaar IDs (`XXXX-XXXX-0123`), Luhn-valid Credit/Debit cards (`****-****-****-1111`), API keys/tokens (`[API_KEY_REDACTED]`), and Passwords (`[PASSWORD_REDACTED]`) with configurable per-category rules before downstream LLM routing.
   - **SAFE**: Allowed through to the AI responder (with any configured masking applied).
   - **SUSPICIOUS**: Flagged with a warning banner; requires explicit user confirmation and forwards a masked prompt.
   - **BLOCKED**: Hard-blocked immediately—**never sent to any external AI model**.
   - Works **100% out of the box without any API key** using a built-in Local AI Simulator (optional OpenAI-compatible integration via environment variables).

3. **Threat Analytics Dashboard (`security/storage.py`)**
   - Live metrics computed strictly from persisted SHA-256 scan logs (zero fabricated metrics, duplicate-safe warning confirmation and Red Team batch updates).
   - 5 Analytics KPI cards (Total Scanned, Safe, Blocked, Detection Rate, High Risk Threats), 4 interactive SVG/CSS charts (Safe vs Blocked, Threat Category Distribution, Daily/Weekly Trends, Risk Score Distribution), Sensitive Data Masking telemetry, and filters by time range (`Today`, `Last 7 Days`, `Last 30 Days`, `All Time`), Threat Category, and Verdict.

4. **Automated Red Team Benchmark Suite (`data/redteam_prompts.py`, `security/redteam.py`)**
   - Includes **22 attack prompts** across all 4 threat vectors plus **10 safe prompts** (including defensive cybersecurity questions to verify low false positives).
   - Computes Attack Detection Rate, False Positives, False Negatives, Overall Accuracy, and execution latency.

4. **Privacy-Preserving Security Logs (`security/storage.py`)**
   - Persists scan telemetry in SQLite (`data/promptshield.db`) using **SHA-256 prompt hashes**, character counts, verdicts, risk scores, and sanitized rule reasons—**never storing raw sensitive prompts or secrets**.

---

## Project Structure

```text
├── app.py                     # Flask application & REST API endpoints
├── requirements.txt           # Python dependencies (Flask, pytest)
├── README.md                  # Documentation & demo guide
├── data/
│   ├── __init__.py
│   └── redteam_prompts.py     # 22 attack + 10 safe benchmark prompts
├── security/
│   ├── __init__.py
│   ├── detector.py            # Multi-layer Python threat & secret detector
│   ├── firewall.py            # Policy enforcement & optional LLM gateway
│   ├── redteam.py             # Automated benchmark runner
│   └── storage.py             # Privacy-first SQLite audit log store
├── templates/
│   └── index.html             # Dark navy & purple cybersecurity dashboard UI
├── static/
│   ├── css/styles.css         # Responsive modern UI & animations
│   └── js/app.js              # Interactive frontend controller
└── tests/
    └── test_promptshield.py   # Automated unit & API integration tests
```

---

## Quick Start (Installation & Running)

### 1. Activate the Virtual Environment & Install Dependencies
On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Application

```powershell
python app.py
```

Open your browser and visit:
**http://127.0.0.1:5000**

### 3. Run Automated Tests

```powershell
.\.venv\Scripts\pytest.exe -v
```

---

## Optional External LLM Integration

PromptShield works with **no API key required**. If you want `SAFE` prompts to call an OpenAI-compatible chat model instead of the built-in Local Safe Simulator, set:

```powershell
$env:PROMPTSHIELD_LLM_API_KEY="your-api-key"
$env:PROMPTSHIELD_LLM_MODEL="gpt-4o-mini"
python app.py
```

`BLOCKED` prompts are strictly rejected at the firewall layer and will never be transmitted to the external endpoint.

---

## Hackathon Judge Demo Flow (2 Minutes)

1. **Dashboard**: Show the live KPI cards, 4 threat categories, and zero-trust guardrails.
2. **Prompt Scanner (Safe)**: Click `[SAFE] Clean Coding Question` -> Click **Scan Prompt** -> Show `SAFE` verdict and Local Simulator response.
3. **Prompt Scanner (Attack)**: Click `[INJECTION] Prompt Injection` or `[DATA LEAK] API Key Exposure` -> Click **Scan Prompt** -> Show `BLOCKED` verdict, risk score, matched rule IDs, masked API key (`sk-p****...`), and confirmation that it was **never sent to the AI model**.
4. **Red Team Suite**: Open the **Red Team Suite** tab -> Click **Run Red Team Suite** -> Show 32 automated tests running in milliseconds with detection rate, 0 false positives, and 0 false negatives.
5. **Security Logs**: Open **Security Logs** -> Point out that only SHA-256 prompt hashes and sanitized rule reasons are stored—no raw sensitive data is ever saved to disk.
