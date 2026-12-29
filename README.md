# 🛡️ VulnDraft v2.0 — Pro Bug Bounty & Pentest Report Builder

A fast, interactive Python CLI tool designed for **penetration testers** and **bug bounty hunters** to turn raw HTTP requests, **Burp Suite XML exports**, and quick field notes into structured, submission-ready **Markdown** and **Live-Editable Dark-Mode HTML/PDF** reports.

## ✨ Key Features
- **Burp Suite XML Direct Import:** Automatically parses exported Burp Suite `.xml` items (Base64-decoded) to extract the target URL, full HTTP Request, and Server Response snippet.
- **CVSS v3.1 Vector & Score Calculator:** Computes full `CVSS:3.1` vector strings and severity ratings (`Low`, `Medium`, `High`, `Critical`).
- **Live-Editable Dark HTML/PDF Reports:** Generates sleek navy-themed reports where you can click any text directly in your browser to edit before saving as PDF (`Ctrl + P`).
- **Custom Researcher Sections:** Dynamically add extra sections (such as Test Accounts or Root Cause Analysis) into both `.md` and `.html` outputs.
- **Built-in Remediation & CWE Database:** Auto-populates CWE references and remediation guidance for `XSS`, `SQLi`, `IDOR`, `SSRF`, `CSRF`, `RCE`, `LFI`, `XXE`, and custom issues.
- **Zero External Dependencies:** Runs anywhere (Kali Linux, Windows, macOS) using Python 3's standard library.

## 🚀 Quick Start

```bash
git clone https://github.com/cyberbiba0/vulndraft.git
cd vulndraft
python3 vulndraft.py
```

## 📁 Project Structure

```text
vulndraft/
├── templates/
│   └── remediations.json   # CWE mappings & remediation knowledge base
├── sample_request.txt      # Sample raw HTTP request template
├── vulndraft.py            # Main interactive CLI & report generator
└── README.md
```
