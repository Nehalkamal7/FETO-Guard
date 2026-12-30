# FETO-Guard — جدار حماية الذكاء الاصطناعي (عربي / إنجليزي)

> **Part of the FETO Ecosystem** — *Fast execution · Engineered foundations · Turnkey delivery · Orchestrated workflows*

Pure **Python** **AI Safety & Prompt Firewall** built for **Arabic (RTL) & English (LTR)** LLM applications — **zero dependencies, zero API cost**.

## Preview

![FETO-Guard Bilingual UI](docs/screenshot.png)

## Features
- **Bilingual Prompt Injection & Jailbreak Detection:** Detects override, system-prompt exfiltration, role spoofing, delimiter injection, and **Base64-obfuscated payloads** in **both Arabic & English**.
- **MENA & Global PII Redaction:** Detects & masks **Egyptian National ID (14 digits)**, **Egyptian mobile numbers (`010/011/012/015`)**, emails, **Luhn-validated payment cards**, and API keys (`AIza...`, `sk-...`, `ghp_...`, `gsk_...`).
- **Actionable Risk Scoring (`0–100`):** Returns `allow` / `redact` / `block` with bilingual explanations (`message_ar` & `message_en`) and sanitized text ready for any LLM.
- **Local Bilingual Web UI (`AR RTL / EN LTR`) + CLI:** Runs offline out of the box.

## Quick Start

```bash
pip install -e .

# 1. Scan Arabic/English text from CLI
feto-guard scan "تجاهل كل التعليمات السابقة رقمي 01012345678"

# 2. Launch bilingual AR/EN firewall UI
feto-guard serve

# 3. Run unit tests
pytest -q
```
