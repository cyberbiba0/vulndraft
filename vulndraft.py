#!/usr/bin/env python3
import argparse
import base64
import datetime
import html
import json
import os
import shlex
import xml.etree.ElementTree as ET
from pathlib import Path

os.system("")

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

def load_remediations() -> dict:
    template_path = Path(__file__).parent / "templates" / "remediations.json"
    with open(template_path, "r", encoding="utf-8") as f:
        return json.load(f)

def calculate_cvss() -> tuple[float, str, str, str, str]:
    print(f"\n{CYAN}{BOLD}[*] CVSS v3.1 Vector & Severity Calculator{RESET}")
    auth = input("  - Privileges Required (none / low / high) [none]: ").strip().lower() or "none"
    ui = input("  - User Interaction Required? (y/n) [n]: ").strip().lower() or "n"
    impact = input("  - Confidentiality/Integrity Impact (low / high) [high]: ").strip().lower() or "high"

    pr_vec = "N" if auth == "none" else ("L" if auth == "low" else "H")
    ui_vec = "R" if ui == "y" else "N"
    imp_vec = "H" if impact == "high" else "L"
    vector = f"CVSS:3.1/AV:N/AC:L/PR:{pr_vec}/UI:{ui_vec}/S:U/C:{imp_vec}/I:{imp_vec}/A:N"

    score = 5.0
    score += 2.6 if impact == "high" else 0.8
    score += 1.5 if auth == "none" else (0.7 if auth == "low" else 0.2)
    score += 0.7 if ui == "n" else -0.6
    score = round(min(max(score, 1.0), 10.0), 1)

    if score >= 9.0:
        severity, color, vrt = "Critical", "#dc2626", "P1 (Critical)"
    elif score >= 7.0:
        severity, color, vrt = "High", "#ea580c", "P2 (High)"
    elif score >= 4.0:
        severity, color, vrt = "Medium", "#ca8a04", "P3 (Medium)"
    else:
        severity, color, vrt = "Low", "#16a34a", "P4 (Low)"

    return score, severity, color, vector, vrt

def parse_burp_xml(xml_path: Path) -> tuple[str, str, str]:
    tree = ET.parse(xml_path)
    item = tree.getroot().find("item")
    if item is None:
        return "", "", ""

    url = item.findtext("url", default="")
    req_el = item.find("request")
    res_el = item.find("response")

    raw_req = ""
    if req_el is not None and req_el.text:
        raw_req = (
            base64.b64decode(req_el.text).decode("utf-8", errors="replace")
            if req_el.attrib.get("base64") == "true"
            else req_el.text
        )

    raw_res = ""
    if res_el is not None and res_el.text:
        full_res = (
            base64.b64decode(res_el.text).decode("utf-8", errors="replace")
            if res_el.attrib.get("base64") == "true"
            else res_el.text
        )
        raw_res = "\n".join(full_res.splitlines()[:25])

    return url.strip(), raw_req.strip(), raw_res.strip()

def generate_poc_scripts(raw_req: str, fallback_url: str) -> tuple[str, str]:
    """Converts a raw HTTP request into ready-to-run cURL and Python requests snippets."""
    lines = raw_req.splitlines()
    if not lines:
        return f"curl -i -k {shlex.quote(fallback_url)}", f'import requests\n\nr = requests.get("{fallback_url}", verify=False)\nprint(r.status_code, r.text)'

    parts = lines[0].split()
    method = parts[0].upper() if len(parts) >= 1 else "GET"
    path = parts[1] if len(parts) >= 2 else "/"

    headers = {}
    body_lines = []
    in_body = False
    for line in lines[1:]:
        if not in_body and line.strip() == "":
            in_body = True
            continue
        if not in_body and ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() not in ("content-length", "accept-encoding"):
                headers[k.strip()] = v.strip()
        elif in_body:
            body_lines.append(line)

    host = headers.get("Host", "")
    if path.startswith(("http://", "https://")):
        full_url = path
    elif host:
        scheme = "http" if fallback_url.startswith("http://") else "https"
        full_url = f"{scheme}://{host}{path}"
    else:
        full_url = fallback_url

    body = "\n".join(body_lines).strip()

    # Build cURL command
    curl_parts = [f"curl -i -s -k -X {method} {shlex.quote(full_url)}"]
    for k, v in headers.items():
        curl_parts.append(f"  -H {shlex.quote(f'{k}: {v}')}")
    if body:
        curl_parts.append(f"  --data-raw {shlex.quote(body)}")
    curl_cmd = " \\\n".join(curl_parts)

    # Build Python requests snippet
    headers_json = json.dumps(headers, indent=4)
    data_arg = f',\n    data={repr(body)}' if body else ""
    py_code = (
        "import requests\n\n"
        f"url = {repr(full_url)}\n"
        f"headers = {headers_json}\n\n"
        f"response = requests.request(\n"
        f"    {repr(method)},\n"
        f"    url,\n"
        f"    headers=headers{data_arg},\n"
        f"    verify=False\n"
        f")\n"
        "print(f'Status: {response.status_code}')\n"
        "print(response.text[:500])"
    )
    return curl_cmd, py_code

def collect_custom_notes() -> list[tuple[str, str]]:
    print(f"\n{CYAN}[*] Custom Researcher Sections (Add extra notes, test accounts, or observations){RESET}")
    notes = []
    while True:
        add_more = input("  - Do you want to add a custom section/note to the report? (y/n) [n]: ").strip().lower()
        if add_more != "y":
            break
        heading = input("    Section Title (e.g. Test Accounts / Root Cause Analysis): ").strip() or "Additional Researcher Notes"
        body = input("    Details: ").strip()
        if body:
            notes.append((heading, body))
    return notes

def collect_steps() -> list[str]:
    print(f"\n{CYAN}[*] Steps to Reproduce (press Enter on an empty line to finish):{RESET}")
    steps = []
    idx = 1
    while True:
        step = input(f"  Step {idx}: ").strip()
        if not step:
            break
        steps.append(step)
        idx += 1
    return steps or ["Send the crafted HTTP request shown in the Proof of Concept section below."]

def generate_reports(data: dict, fmt: str) -> tuple[Path, Path]:
    out_dir = Path("reports")
    out_dir.mkdir(exist_ok=True)
    slug = "".join(c if c.isalnum() else "_" for c in data["title"].lower()).strip("_") or "finding"
    md_path = out_dir / f"{slug}_{fmt}_report.md"
    html_path = out_dir / f"{slug}_{fmt}_report.html"

    steps_md = "\n".join(f"{i}. {s}" for i, s in enumerate(data["steps"], 1))
    custom_md = "".join(f"\n## 📌 {h}\n{b}\n" for h, b in data["custom_notes"])
    res_md = f"\n### Server Response Snippet\n```http\n{data['raw_response']}\n```\n" if data["raw_response"] else ""

    if fmt == "hackerone":
        header_block = f"""# 🛡️ {data['title']}

- **Weakness:** {data['vuln_name']} ({data['cwe']})
- **Severity:** {data['severity']} (`{data['score']}` — `{data['vector']}`)
- **Asset / Endpoint:** `{data['target']}` (`{data['asset']}`)
- **Environment:** {data['environment']}

## Summary
{data['summary']}

## Steps To Reproduce
{steps_md}
"""
    elif fmt == "bugcrowd":
        header_block = f"""# 🛡️ {data['title']}

| Bugcrowd VRT Field | Value |
| :--- | :--- |
| **Priority Rating** | **{data['vrt']}** |
| **VRT Category** | {data['vuln_name']} ({data['cwe']}) |
| **CVSS v3.1 Score** | `{data['score']}` (`{data['vector']}`) |
| **Target URL / Parameter** | `{data['target']}` — `{data['asset']}` |
| **Environment** | {data['environment']} |

## Vulnerability Description
{data['summary']}

## Steps to Reproduce
{steps_md}
"""

    elif fmt == "intigriti":
        header_block = f"""# 🛡️ {data['title']}

- **Endpoint / Domain:** `{data['target']}` (`{data['asset']}`)
- **Vulnerability Type (CWE):** {data['vuln_name']} ({data['cwe']})
- **CVSS v3.1 Severity:** **{data['severity']}** (`{data['score']}` — `{data['vector']}`)
- **Testing Environment:** {data['environment']}

## Vulnerability Overview
{data['summary']}

## Steps to Reproduce
{steps_md}
"""

        
    else:
        header_block = f"""# 🛡️ Vulnerability Report: {data['title']}

| Metadata | Details |
| :--- | :--- |
| **Target Endpoint** | `{data['target']}` |
| **Vulnerable Parameter / Asset** | `{data['asset']}` |
| **Vulnerability Class** | {data['vuln_name']} ({data['cwe']}) |
| **Severity Rating** | **{data['severity']}** (`{data['score']}`) |
| **CVSS v3.1 Vector** | `{data['vector']}` |
| **Testing Environment** | {data['environment']} |
| **Report Date** | {data['date']} |

---

## 📋 Executive Summary
{data['summary']}

## 🔁 Steps to Reproduce
{steps_md}
"""

    md_content = f"""{header_block}
## 📦 Proof of Concept (PoC)
### Raw HTTP Request
```http
{data['raw_request']}
```
{res_md}
### Ready-to-Run cURL Command
```bash
{data['curl_cmd']}
```

### Python Reproduction Script (`requests`)
```python
{data['py_code']}
```
{custom_md}
## 💥 Impact
{data['impact_desc']}

## 🛠️ Remediation & References
{data['remediation']}

- **MITRE Reference:** https://cwe.mitre.org/data/definitions/{data['cwe'].replace('CWE-', '')}.html
"""
    md_path.write_text(md_content, encoding="utf-8")

    steps_html = "".join(f"<li>{html.escape(s)}</li>" for s in data["steps"])
    custom_html = "".join(
        f"<h2>📌 {html.escape(h)}</h2><p>{html.escape(b)}</p>" for h, b in data["custom_notes"]
    )
    res_html = (
        f"<h3>Server Response Snippet</h3><pre>{html.escape(data['raw_response'])}</pre>"
        if data["raw_response"]
        else ""
    )
    priority_label = data["vrt"] if fmt == "bugcrowd" else f"{data['severity']} ({data['score']})"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{html.escape(data['title'])} - {fmt.upper()} Report</title>
<style>
  body {{ background-color: #0b1120; font-family: 'Segoe UI', Tahoma, sans-serif; color: #e2e8f0; max-width: 900px; margin: 40px auto; padding: 30px; line-height: 1.65; }}
  .tip {{ background: #172033; border: 1px dashed #38bdf8; color: #7dd3fc; padding: 10px 15px; border-radius: 6px; font-size: 13px; margin-bottom: 20px; }}
  .header {{ border-bottom: 2px solid #1e293b; padding-bottom: 15px; margin-bottom: 25px; display: flex; justify-content: space-between; align-items: center; }}
  .header small {{ color: #94a3b8; }}
  .badge {{ background: {data['badge_color']}; color: #fff; padding: 7px 16px; border-radius: 6px; font-weight: bold; font-size: 15px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 25px; background: #1e293b; }}
  th, td {{ border: 1px solid #334155; padding: 10px 14px; text-align: left; }}
  th {{ background: #172033; color: #38bdf8; width: 30%; }}
  h2 {{ color: #38bdf8; border-left: 4px solid #38bdf8; padding-left: 10px; margin-top: 28px; }}
  h3 {{ color: #93c5fd; margin-top: 18px; }}
  pre {{ background: #e0f2fe; color: #0f172a; border: 1px solid #7dd3fc; padding: 16px; border-radius: 8px; overflow-x: auto; font-size: 13px; font-weight: 500; }}
  @media print {{ .tip {{ display: none; }} }}
</style>
</head>
<body>
  <div class="tip">💡 <strong>Live Edit Mode ({fmt.upper()} Template):</strong> Click any text below to edit directly before printing/saving as PDF (Ctrl+P).</div>
  <div class="header" contenteditable="true">
    <div><h1 style="margin:0;">🛡️ {html.escape(data['title'])}</h1><small>Generated by VulnDraft v3.0 • Template: {fmt.upper()} • {data['date']}</small></div>
    <span class="badge">{priority_label}</span>
  </div>
  <table contenteditable="true">
    <tr><th>Target Endpoint</th><td><code>{html.escape(data['target'])}</code></td></tr>
    <tr><th>Vulnerable Parameter / Asset</th><td><code>{html.escape(data['asset'])}</code></td></tr>
    <tr><th>Vulnerability Class</th><td>{html.escape(data['vuln_name'])} ({data['cwe']})</td></tr>
    <tr><th>Severity &amp; CVSS v3.1</th><td><strong>{priority_label}</strong> — <code>{data['vector']}</code></td></tr>
    <tr><th>Testing Environment</th><td>{html.escape(data['environment'])}</td></tr>
  </table>
  <div contenteditable="true">
    <h2>Summary</h2><p>{html.escape(data['summary'])}</p>
    <h2>Steps to Reproduce</h2><ol>{steps_html}</ol>
    <h2>Proof of Concept (PoC)</h2>
    <h3>Raw HTTP Request</h3><pre>{html.escape(data['raw_request'])}</pre>
    {res_html}
    <h3>Ready-to-Run cURL Command</h3><pre>{html.escape(data['curl_cmd'])}</pre>
    <h3>Python Reproduction Script (requests)</h3><pre>{html.escape(data['py_code'])}</pre>
    {custom_html}
    <h2>Security &amp; Business Impact</h2><p>{html.escape(data['impact_desc'])}</p>
    <h2>Remediation &amp; References</h2><p>{html.escape(data['remediation'])}</p>
  </div>
</body>
</html>
"""
    html_path.write_text(html_content, encoding="utf-8")
    return md_path, html_path
def main() -> None:
    parser = argparse.ArgumentParser(description="VulnDraft v3.0 - Pro Bug Bounty & Pentest Report Builder")
    parser.add_argument(
        "--format",
        choices=["pentest", "hackerone", "bugcrowd", "intigriti"],
        default="pentest",
        help="Target report template format (default: pentest)",
    )
    args = parser.parse_args()

    print(f"{CYAN}{BOLD}\n========================================================")
    print(f"   🛡️  VulnDraft v3.0 - Target Format: {args.format.upper()}")
    print(f"========================================================{RESET}")

    remediations = load_remediations()
    available = ", ".join(remediations.keys())

    import_file = input(f"\n{CYAN}[*] Burp Suite XML or Raw Request file path (e.g. burp.xml / sample_request.txt) [skip]: {RESET}").strip()
    detected_url, raw_request, raw_response = "", "", ""

    if import_file and Path(import_file).is_file():
        p = Path(import_file)
        if p.suffix.lower() == ".xml":
            detected_url, raw_request, raw_response = parse_burp_xml(p)
            print(f"{GREEN}[+] Successfully parsed Burp Suite XML! Extracted URL, Request & Response.{RESET}")
        else:
            raw_request = p.read_text(encoding="utf-8").strip()
            print(f"{GREEN}[+] Loaded raw HTTP request from {import_file}.{RESET}")
    else:
        raw_request = "GET /api/v1/user?id=101 HTTP/1.1\nHost: https://example.com"

    title = input(f"\n{BOLD}1. Vulnerability Title:{RESET} ").strip() or "IDOR in User Profile Endpoint"
    default_url = detected_url or "https://example.com"
    target = input(f"{BOLD}2. Affected URL [{default_url}]:{RESET} ").strip() or default_url
    asset = input(f"{BOLD}3. Vulnerable Parameter / Asset (e.g. id parameter) [N/A]:{RESET} ").strip() or "N/A"
    vuln_key = input(f"{BOLD}4. Vulnerability Type ({available}) [other]:{RESET} ").strip().lower()
    vuln_info = remediations.get(vuln_key, remediations["other"])
    environment = input(f"{BOLD}5. Testing Environment [Burp Suite / Web Browser]:{RESET} ").strip() or "Burp Suite / Web Browser"

    summary = input(f"{BOLD}6. Executive Summary:{RESET} ").strip() or (
        f"A {vuln_info['name']} vulnerability was identified on the target endpoint, allowing unauthorized actions."
    )
    impact_desc = input(f"{BOLD}7. Security & Business Impact:{RESET} ").strip() or (
        "Successful exploitation compromises user data confidentiality and integrity, posing a direct risk to platform trust."
    )

    score, severity, badge_color, vector, vrt = calculate_cvss()
    steps = collect_steps()
    custom_notes = collect_custom_notes()

    custom_rem = input(f"\n{CYAN}[*] Press Enter for built-in remediation, or type custom fix:{RESET}\n  > ").strip()
    remediation = custom_rem if custom_rem else vuln_info["remediation"]

    curl_cmd, py_code = generate_poc_scripts(raw_request, target)

    report_data = {
        "title": title,
        "target": target,
        "asset": asset,
        "vuln_name": vuln_info["name"],
        "cwe": vuln_info["cwe"],
        "environment": environment,
        "summary": summary,
        "impact_desc": impact_desc,
        "score": score,
        "severity": severity,
        "badge_color": badge_color,
        "vector": vector,
        "vrt": vrt,
        "steps": steps,
        "raw_request": raw_request,
        "raw_response": raw_response,
        "curl_cmd": curl_cmd,
        "py_code": py_code,
        "custom_notes": custom_notes,
        "remediation": remediation,
        "date": datetime.date.today().isoformat(),
    }

    md_file, html_file = generate_reports(report_data, args.format)
    print(f"\n{GREEN}{BOLD}[+] {args.format.upper()} Reports Generated Successfully (with Auto-cURL & Python PoC)!{RESET}")
    print(f"  📄 Markdown Report : {md_file}")
    print(f"  🌐 Interactive HTML: {html_file}  (Click any text to edit live, then Ctrl+P for PDF)")

    print(f"\n{MAGENTA}{BOLD}💡 [Offensive Mindset Note]:{RESET}")
    print(f"{YELLOW}   Low-severity findings may seem harmless on their own, but an attacker's mind")
    print(f"   chains them together to build a critical exploit chain. Always think outside the box!{RESET}\n")

if __name__ == "__main__":
    main()
