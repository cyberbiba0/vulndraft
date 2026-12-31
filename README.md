# 🛡️ VulnDraft — Automated Bug Bounty & Pentest Report Builder

A fast, interactive Python CLI tool built for **penetration testers** and **bug bounty hunters** to turn raw HTTP requests, **Burp Suite XML exports**, or **live Burp traffic** into submission-ready **Markdown** and **Live-Editable HTML/PDF** reports — with optional **local AI (Ollama)** assistance and **zero external dependencies**.

## ✨ Key Features

### Report building (core)
- **Platform-Specific Templates (`--format`)** — HackerOne, Bugcrowd (automatic `P1–P4` VRT mapping), Intigriti, and standard Pentest structures.
- **Auto-PoC Generation** — raw HTTP request → ready-to-run `cURL` command + `Python (requests)` script.
- **Burp Suite XML Direct Import** — parses exported `.xml` items (Base64-decoded): URL, request, response snippet.
- **CVSS v3.1 Calculator** — interactive vector builder with severity + badge color.
- **Live-Editable HTML/PDF** — click any text in the browser to edit, then `Ctrl+P` → PDF.
- **Custom Researcher Sections** — append test accounts, root-cause notes, etc.
- **Built-in Remediation & CWE references** from `templates/remediations.json`.

### v4.0 intelligence layer
- **Optional Local AI (Ollama)** — auto-detected; pre-fills title, type, CWE, English summary & security impact as *defaults* you accept with Enter or override by typing. Fully offline-safe; `--no-ai` forces off.
- **Business Impact drafter (always on)** — persuasive English paragraph in every report: AI-drafted when Ollama is available, deterministic offline engine otherwise. Non-English output is auto-rejected and regenerated.
- **Smart CWE Database (always on)** — offline keyword-scoring KB suggests top-3 CWE candidates; confirm, pick, or type a custom `CWE-xxx`.
- **Auto-Redaction (default on)** — masks Bearer/Basic tokens, JWTs, AWS keys, session cookies, passwords, API keys, emails, card numbers and private keys before they reach the report or PoC. `--no-redact` disables.

### v4.0 integration layer
- **BurpBridge live listener (`--burp-listen`)** — local HTTP endpoint (default port 8787, 180 s window) accepting POSTed raw requests, Burp XML, or the extension's JSON envelope.
- **`Send to VulnDraft` Burp extension** (`extras/send_to_vulndraft.py`) — one right-click inside Burp sends URL + request + response straight into the tool.
- **Platform adapters scaffold** — unified HackerOne / Bugcrowd / Intigriti draft-upload interface (`--upload-to`, activation on roadmap) with tokens stored **outside the repo**.
- **Config layer** — `~/.vulndraft/config.json` + environment-variable override.

- **Zero External Dependencies** — Python 3.8–3.14 standard library only. Runs on Kali, Windows, macOS.

## 🚀 Quick Start

```bash
git clone https://github.com/cyberbiba0/vulndraft.git
cd vulndraft

# Windows
python vulndraft.py

# Linux / macOS / Kali
python3 vulndraft.py
```

> **Windows note:** if `python3` opens the Microsoft Store, use `python` or `py -3` — the `python3.exe` alias is a Store stub unless Python was installed from the Store.

### Optional: enable local AI
```bash
ollama serve
ollama pull qwen2.5:3b     # default model (~2 GB, CPU-friendly)
```

## 📸 Preview

![VulnDraft live-editable HTML report (PENTEST template)](assets/report_preview.png)


## ⚙️ CLI Flags

| Flag | Purpose |
| :--- | :--- |
| `--format {pentest,hackerone,bugcrowd,intigriti}` | Report template (default: `pentest`) |
| `--no-ai` | Skip Ollama even if installed (offline engines only) |
| `--no-redact` | Disable auto-redaction of sensitive values |
| `--ollama-model MODEL` | Override model (default `qwen2.5:3b`) |
| `--ollama-url URL` | Override Ollama base URL (default `http://localhost:11434`) |
| `--burp-listen [PORT]` | Start BurpBridge listener (default port `8787`, 180 s window) |
| `--upload-to {bugcrowd,hackerone,intigriti}` | Scaffolded platform draft-upload (roadmap) |
| `--integrations-status` | Print integration & token status, then exit |

## 🔌 Burp Suite Integration

Three intake paths (pick any):

1. **File import** — at the prompt, give a Burp `.xml` export or raw `.txt` request.
2. **Live listener** — run `python vulndraft.py --burp-listen`, then from a second terminal:
   ```bash
   curl -X POST --data-binary @request.txt http://127.0.0.1:8787/
   ```
3. **`Send to VulnDraft` button inside Burp** (one-time setup per machine):
   1. Download `jython-standalone-2.7.3.jar` (~46 MB) from Maven Central and keep it in a permanent folder.
   2. Burp → **Extensions** → **Extensions settings** → **Python environment** → *Location of Jython standalone JAR file* → select the jar.
   3. Burp → **Extensions** → **Installed** → **+** → in the *Load Burp extension* dialog press **Select files…** (or drag & drop) → choose `extras/send_to_vulndraft.py` from this repo → **Load**.
      *(Modern Burp detects the extension type from the `.py` suffix automatically — there is no "Extension type" dropdown anymore.)*
   4. Verify: entry **VulnDraft Bridge** loaded, Output shows `[VulnDraft Bridge] loaded -> 127.0.0.1:8787`, Details show *Context menu providers: 1*.
   5. Use: run `python vulndraft.py --burp-listen`, then right-click any request (Proxy → HTTP history / Repeater) → **Send to VulnDraft** (under the *Extensions* submenu on some builds).

The extension file ships inside this repository, so cloning the repo is enough to obtain it; only the Jython jar path is a per-machine Burp setting.

## 🔐 Config & Tokens (stored outside the repo)

Auto-created file: `~/.vulndraft/config.json` (`C:\Users\<you>\.vulndraft\config.json` on Windows).

Environment variables **override** the file; the file overrides built-in defaults:

```bash
# Linux / macOS
export VULNDRAFT_OLLAMA_MODEL=mistral:7b
export VULNDRAFT_HACKERONE_TOKEN=***

# Windows PowerShell
$env:VULNDRAFT_OLLAMA_MODEL = "mistral:7b"
```

Supported: `VULNDRAFT_OLLAMA_URL`, `VULNDRAFT_OLLAMA_MODEL`, `VULNDRAFT_HACKERONE_TOKEN`, `VULNDRAFT_BUGCROWD_TOKEN`, `VULNDRAFT_INTIGRITI_TOKEN`.

## 📁 Project Structure

```
vulndraft/
├── extras/
│   └── send_to_vulndraft.py   # Burp context-menu bridge (Jython)
├── templates/
│   └── remediations.json      # CWE mappings & remediation knowledge base
├── reports/                   # generated output (git-ignored)
├── sample_request.txt         # sample raw HTTP request
├── vulndraft.py               # single-file CLI (all engines inside)
├── .gitignore                 # keeps __pycache__/ and reports/ out of git
├── LICENSE                    # MIT
└── README.md
```

## 🧪 Sanity Checks

```bash
python -m py_compile vulndraft.py        # silent = syntax OK
python vulndraft.py --integrations-status
```

## 🩺 Troubleshooting

| Symptom | Cause & fix |
| :--- | :--- |
| `python3` → "Python was not found … Microsoft Store" (Windows) | Store alias stub. Use `python` / `py -3`, or disable the alias in Settings → Apps → Advanced app settings → App execution aliases. |
| `Unable to connect to the remote server` when POSTing to 8787 | Listener not running or its 180 s window expired. Start `--burp-listen` first and send within 3 minutes. |
| Your POST text appears inside a tool prompt | You pasted into the listener's terminal. Send from a **second, idle** terminal only. |
| `Ollama is up but model 'qwen2.5:3b' is missing` | Run `ollama pull qwen2.5:3b`, or use your model: `--ollama-model <name>` (see `ollama list`). |
| Red squiggles on `burp` / `javax` imports in VS Code | Expected: those modules exist only inside Burp's Jython runtime. Ignore. |
| `__pycache__/` reappears | Harmless bytecode cache; already git-ignored. |
| Pause after the CVSS questions | Normal: the local AI is drafting the Business Impact paragraph (20–60 s on CPU). |


## Future plans & contribution targets: see [ROADMAP.md](ROADMAP.md).

## 📝 License

MIT — see [LICENSE](LICENSE).