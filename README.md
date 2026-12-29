# 🛡️ VulnDraft — Automated Bug Bounty & Pentest Report Builder

A fast, interactive Python CLI tool built for **penetration testers** and **bug bounty hunters** to turn raw HTTP requests, **Burp Suite XML exports**, and field notes into submission-ready **Markdown** and **Live-Editable HTML/PDF** reports.

## ✨ Key Features
- **Platform-Specific Templates (`--format`):** Tailored report structures for **HackerOne**, **Bugcrowd** (with automatic `P1–P4` VRT priority mapping), **Intigriti**, and standard **Pentest** engagements.
- **Auto-PoC Code Generation:** Automatically converts raw HTTP requests into ready-to-run **`cURL` commands** and **`Python (requests)` reproduction scripts**.
- **Burp Suite XML Direct Import:** Parses exported Burp Suite `.xml` items (Base64-decoded) to extract the target URL, full HTTP Request, and Server Response snippet.
- **CVSS v3.1 Vector & Score Calculator:** Computes full `CVSS:3.1` vector strings and severity ratings (`Low`, `Medium`, `High`, `Critical`).
- **Live-Editable HTML/PDF Reports:** Click any section directly in your browser to refine wording on the fly before exporting to PDF (`Ctrl + P`).
- **Custom Researcher Sections & CWE Database:** Dynamically append custom notes (e.g., test accounts, root cause analysis) alongside built-in CWE references and remediation guidance.
- **Zero External Dependencies:** Runs out of the box on Kali Linux, Windows, and macOS using Python 3's standard library.

## 🚀 Quick Start

```bash
git clone https://github.com/cyberbiba0/vulndraft.git
cd vulndraft

# Default pentest report
python3 vulndraft.py

# Target a specific bug bounty platform (hackerone | bugcrowd | intigriti | pentest)
python3 vulndraft.py --format hackerone
```

## 📁 Project Structure

```text
vulndraft/
├── templates/
│   └── remediations.json   # CWE mappings & remediation knowledge base
├── sample_request.txt      # Sample raw HTTP request template
├── vulndraft.py            # Main CLI, PoC generator & report builder
├── LICENSE                 # MIT License
└── README.md
```
