# 🗺️ VulnDraft Roadmap

Planned, not yet active. Contributions welcome — open an issue before starting any item.

## v4.1 (next)
- [ ] Activate HackerOne draft upload (`--upload-to hackerone`) via the official Reports API (token from env/config only).
- [ ] `--burp-timeout SECONDS` flag to extend the 180 s listener window.
- [ ] Montoya-API (Java) twin of `extras/send_to_vulndraft.py` for Burp builds that drop Jython.
- [ ] Headless print-to-PDF helper alongside the live-editable HTML.

## v4.2+
- [ ] Activate Bugcrowd & Intigriti adapters + program scope validation.
- [ ] Burp Collaborator interactions import.
- [ ] Multi-finding sessions (queue requests → one report pack).
- [ ] Configurable redaction rules file (`~/.vulndraft/redaction_rules.json`).
- [ ] Executive-summary language packs (EN default; FR/DE/AR for internal pentests).

## Non-goals (by design)
- Cloud AI APIs — analysis stays local (privacy promise).
- External Python dependencies — single-file stdlib-only promise.
- Raw secrets inside reports or inside the repo.

## Mood items (no deadlines, ever)

- [ ] Easter egg: hidden flag `--love-me` prints: "sudo unnecessary — you are already root buddy!" (v4.1, مزاجي تماماً)