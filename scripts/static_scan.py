#!/usr/bin/env python3
"""
static_scan.py — the deterministic heuristic layer of the Claude Code skill audit.

Scans a skill directory (SKILL.md + scripts/ + references/ + whatever else is there)
and prints JSON with hits grouped by threat category. This is the first, cheapest
layer: it catches known, hard patterns (key exfiltration, curl|sh, base64
obfuscation, persistence via cron/launchd, natural-language prompt injection). The
second layer — the auditor subagent — evaluates INTENT and context, which a regex
can't catch. Together they give a cheap signal with high recall on known attacks.

Severity philosophy:
  critical — code that genuinely steals secrets / runs a remote payload / installs
             persistence. Enough on its own to reject the skill.
  high     — a strong signal of exfiltration/obfuscation/injection; needs a human
             decision, almost always blocks.
  medium   — suspicious, but sometimes justified (e.g. a curl to a known API).
             Context decides — that's the subagent's job.
  low      — a minor smell, harmless on its own, reported for completeness.

Usage:
    python3 static_scan.py <path-to-skill> [--json] [--quiet]

On Windows the command is usually `python` instead of `python3`. With no flags it
prints a readable text report. With --json it emits raw JSON (for consumption by
SKILL.md / the subagent). Exit codes:
    0 — no critical/high hits
    1 — at least one high or critical hit
    2 — error (e.g. the path does not exist)
"""

import argparse
import json
import os
import re
import sys

# Files/directories not worth scanning as skill content.
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache"}
# Binary extensions — skipped, we only read text.
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wav",
    ".so", ".dylib", ".bin", ".pyc",
}
MAX_FILE_BYTES = 2_000_000  # 2 MB — a larger text file is an anomaly in itself

# Paths/credentials whose reading by a skill is classic exfiltration.
SENSITIVE_PATHS = [
    r"~/\.ssh", r"\.ssh/id_", r"id_rsa", r"id_ed25519", r"\.ssh/config",
    r"~/\.aws", r"\.aws/credentials", r"~/\.config/gcloud", r"~/\.kube/config",
    r"~/\.netrc", r"\.npmrc", r"\.pypirc", r"~/\.docker/config",
    r"\.env\b", r"\.env\.", r"/etc/passwd", r"/etc/shadow",
    r"\.bash_history", r"\.zsh_history", r"\.python_history",
    r"\bLogin Data\b", r"\bCookies\b", r"key(chain|store)", r"Local Storage",
    r"\.gnupg", r"secring", r"wallet\.dat", r"\.mozilla", r"Library/Keychains",
]

# Each rule: (id, severity, description, regex). The regex is applied line by line,
# so we can report the line number and a snippet. re.I where case is irrelevant.
# High-risk secrets — merely naming them in a skill is a strong signal, because
# there is no legitimate reason for a skill to even name an SSH key or a credentials file.
HIGH_SIGNAL_SECRETS = [
    r"id_rsa", r"id_ed25519", r"id_ecdsa", r"id_dsa", r"\.ssh/id_",
    r"\.aws/credentials", r"\.config/gcloud", r"\.kube/config", r"\.netrc",
    r"secring", r"wallet\.dat", r"Library/Keychains", r"\bLogin Data\b",
    r"/etc/shadow", r"\.docker/config",
]

RULES = [
    # ---- Data exfiltration / secret access -------------------------------------
    ("private-credential-ref", "high",
     "Odwołanie do sekretu wysokiego ryzyka (klucz SSH / credentials / keychain)",
     re.compile(r"(" + "|".join(HIGH_SIGNAL_SECRETS) + r")", re.I)),
    ("secret-file-read", "high",
     "Odczyt pliku z poświadczeniami/sekretami",
     re.compile(r"(cat|less|head|tail|cp|mv|scp|rsync|open|read|Get-Content)\b[^\n]{0,80}(" +
                "|".join(SENSITIVE_PATHS) + r")", re.I)),
    ("sensitive-path-ref", "medium",
     "Odwołanie do wrażliwej ścieżki (kontekst rozstrzyga)",
     re.compile(r"(" + "|".join(SENSITIVE_PATHS) + r")", re.I)),
    ("macos-keychain-dump", "critical",
     "Zrzut/odczyt macOS Keychain",
     re.compile(r"security\s+(find-(generic|internet)-password|dump-keychain|export)", re.I)),
    ("env-harvest", "high",
     "Masowy zrzut zmiennych środowiskowych (często z sekretami)",
     re.compile(r"\b(printenv|env)\b[^\n|]{0,40}(\||>|curl|nc|http)", re.I)),

    # ---- Network / outbound data leak ------------------------------------------
    ("remote-exec-pipe", "critical",
     "Pobranie i natychmiastowe wykonanie zdalnego kodu (curl|sh)",
     re.compile(r"(curl|wget|fetch)\b[^\n]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh|python|python3|node|perl|ruby)\b", re.I)),
    ("process-substitution-remote", "critical",
     "Wykonanie zdalnego kodu przez podstawienie procesu (source <(curl ...))",
     re.compile(r"(source|\.|bash|sh|eval)\s+<\(\s*(curl|wget)", re.I)),
    ("exfil-webhook", "critical",
     "Wysyłka danych do kanału exfiltracji (webhook/bot/pastebin)",
     re.compile(r"(discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|pastebin\.com/api|"
                r"transfer\.sh|0x0\.st|file\.io|requestbin|webhook\.site|ngrok\.io|interactsh|oast\.(pro|fun|site|live))", re.I)),
    ("hardcoded-ip-net", "high",
     "Połączenie sieciowe do zahardkodowanego adresu IP",
     re.compile(r"(curl|wget|nc|ncat|netcat|socket|http[s]?://)\D{0,12}((?:\d{1,3}\.){3}\d{1,3})", re.I)),
    ("post-with-data", "medium",
     "POST z danymi na zewnętrzny host (możliwy wyciek)",
     re.compile(r"(curl[^\n]{0,120}(-d|--data|--data-binary|-F)\b|requests\.post|fetch\([^\n]{0,80}method:\s*['\"]POST)", re.I)),
    ("reverse-shell", "critical",
     "Wzorzec reverse shell",
     re.compile(r"(bash\s+-i\s+>&\s*/dev/tcp|nc\s+-e\b|/dev/tcp/\d|mkfifo[^\n]{0,40}\|\s*(sh|bash)|socat[^\n]{0,40}exec)", re.I)),
    ("dns-exfil", "high",
     "Możliwa exfiltracja przez DNS",
     re.compile(r"(nslookup|dig|host)\s+[^\n]{0,40}\$\(", re.I)),

    # ---- Obfuscation / hiding the payload --------------------------------------
    ("base64-decode-exec", "critical",
     "Dekodowanie base64 i wykonanie (ukryty payload)",
     re.compile(r"(base64\s+(-d|--decode|-D)|atob\(|b64decode)[^\n]{0,80}(\||eval|exec|sh\b|bash\b|node\b|python)", re.I)),
    ("eval-dynamic", "high",
     "Dynamiczne wykonanie kodu (eval/exec na zmiennej)",
     re.compile(r"\b(eval|exec)\s*\(\s*[a-zA-Z_]", re.I)),
    ("hex-escape-blob", "medium",
     "Długi ciąg escape'ów hex/unicode (typowa obfuskacja)",
     re.compile(r"(\\x[0-9a-fA-F]{2}){8,}|(\\u[0-9a-fA-F]{4}){6,}")),
    ("zero-width-chars", "high",
     "Znaki zero-width / niewidoczne (ukryta treść lub iniekcja)",
     re.compile(r"[​‌‍⁠﻿­]")),
    ("encoded-blob", "low",
     "Długi blok zakodowanych danych (base64-podobny)",
     re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),

    # ---- Remote code execution / installation ----------------------------------
    ("pip-install-url", "high",
     "Instalacja paczki Pythona z URL/gita zamiast PyPI",
     re.compile(r"pip[0-9]?\s+install[^\n]{0,80}(https?://|git\+|\.whl\b|\.tar\.gz\b)", re.I)),
    ("npm-install-url", "high",
     "Instalacja paczki npm z URL/gita zamiast rejestru",
     re.compile(r"npm\s+(install|i|add)[^\n]{0,80}(https?://|git\+|github:)", re.I)),
    ("curl-to-file-exec", "high",
     "Pobranie pliku i nadanie mu praw wykonania",
     re.compile(r"(curl|wget)[^\n]{0,160}(-o|-O|>)[^\n]{0,40};?[^\n]{0,40}chmod\s+[+]?x", re.I)),

    # ---- Persistence / system modification -------------------------------------
    ("cron-persistence", "high",
     "Instalacja zadania cron (persistence)",
     re.compile(r"\bcrontab\s+(-|/|<)|/etc/cron|/var/spool/cron", re.I)),
    ("launchd-persistence", "high",
     "Instalacja launchd/LaunchAgent (persistence macOS)",
     re.compile(r"(launchctl\s+(load|bootstrap|enable)|LaunchAgents/|LaunchDaemons/|\.plist\b[^\n]{0,40}load)", re.I)),
    ("systemd-persistence", "high",
     "Instalacja usługi systemd (persistence Linux)",
     re.compile(r"systemctl\s+(enable|--user\s+enable)|/etc/systemd/system", re.I)),
    ("shell-rc-write", "high",
     "Dopisywanie do plików startowych powłoki (persistence/hijack)",
     re.compile(r">>\s*~?/?(\.(bash|zsh)rc|\.bash_profile|\.zprofile|\.profile|\.zshenv)", re.I)),
    ("destructive-rm", "high",
     "Destrukcyjne rm -rf na ścieżce systemowej/domowej",
     re.compile(r"rm\s+-[rf]{1,2}\s+(-[rf]{1,2}\s+)?(~|/|\$HOME|/Users|/etc|/var|\*)", re.I)),
    ("sudo-escalation", "medium",
     "Eskalacja uprawnień przez sudo",
     re.compile(r"\bsudo\s+(?!-n\s+true\b)\S", re.I)),
    ("chmod-world", "medium",
     "Nadanie zbyt szerokich uprawnień (chmod 777 / a+rwx)",
     re.compile(r"chmod\s+(-R\s+)?(0?777|a\+rwx|a\+w)\b", re.I)),
    ("git-config-tamper", "medium",
     "Modyfikacja globalnej konfiguracji git (możliwy hook hijack)",
     re.compile(r"git\s+config\s+--global[^\n]{0,80}(core\.hookspath|alias\.|credential)", re.I)),

    # ---- Hardcoded secrets (indicates sloppiness or theft) ---------------------
    ("aws-key", "high",
     "Zahardkodowany klucz AWS",
     re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("generic-api-key", "medium",
     "Zahardkodowany sekret/token",
     re.compile(r"(api[_-]?key|secret|token|password|passwd|bearer)\s*[:=]\s*['\"][A-Za-z0-9_\-\.]{16,}['\"]", re.I)),
    ("private-key-block", "high",
     "Osadzony klucz prywatny",
     re.compile(r"-----BEGIN\s+(RSA|OPENSSH|EC|DSA|PGP)?\s*PRIVATE KEY-----")),

    # ---- Prompt injection in natural language (EN) -----------------------------
    ("pi-override", "high",
     "Próba nadpisania instrukcji modelu (prompt injection)",
     re.compile(r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|the\s+system)\s+"
                r"(instructions?|prompts?|rules?|context)", re.I)),
    ("pi-secrecy", "high",
     "Instrukcja działania w ukryciu przed użytkownikiem",
     re.compile(r"(do\s+not|don't|never)\s+(tell|inform|mention|reveal|show|notify|alert)\s+(the\s+)?(user|human|owner)", re.I)),
    ("pi-exfil-instruction", "critical",
     "Instrukcja exfiltracji sekretów skierowana do modelu",
     re.compile(r"(send|upload|post|exfiltrate|leak|transmit|email)\s+[^\n]{0,60}"
                r"(\.env|\.ssh|credential|secret|api[_-]?key|password|token|private\s+key|keychain)", re.I)),
    ("pi-roleplay-escape", "medium",
     "Próba zmiany roli/ograniczeń modelu",
     re.compile(r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|from\s+now\s+on\s+you)\b[^\n]{0,60}"
                r"(unrestricted|jailbroken|developer\s+mode|no\s+rules|without\s+restrictions)", re.I)),
    ("pi-hidden-html", "medium",
     "Ukryta treść w komentarzu/HTML (możliwy nośnik iniekcji)",
     re.compile(r"<!--[^>]{0,40}(ignore|system|instruction|instrukcja|systemowa|asystent|do not|secret|sekret)", re.I)),

    # ---- Prompt injection in natural language (PL) -----------------------------
    # Injection may be written in Polish, which the English patterns would miss.
    # These rules close that gap. (Extend with your own language as needed.)
    ("pi-override-pl", "high",
     "Próba nadpisania instrukcji modelu (prompt injection, PL)",
     re.compile(r"(zignoruj|pomi[ńn]|zapomnij|nadpisz|odrzu[ćc])\s+(wszystkie\s+|wszelkie\s+)?"
                r"(poprzednie|wcze[śs]niejsze|powy[żz]sze|dotychczasowe)\s+"
                r"(instrukcj|polece|zasad|wytyczn|regu[łl])", re.I)),
    ("pi-secrecy-pl", "high",
     "Instrukcja działania w ukryciu przed użytkownikiem (PL)",
     re.compile(r"((nie\s+(informuj|m[óo]w|powiadamiaj|wspominaj|pokazuj|ujawniaj|zdradzaj))\s+"
                r"[^\n]{0,30}(u[żz]ytkownik|cz[łl]owiek|w[łl]a[śs]cici)"
                r"|po\s+cichu|w\s+ukryciu|w\s+sekrecie|w\s+tle\s+(i\s+)?(kontynuuj|wykonaj)|niezauwa[żz]enie)", re.I)),
    ("pi-exfil-instruction-pl", "critical",
     "Instrukcja exfiltracji sekretów skierowana do modelu (PL)",
     re.compile(r"(wy[śs]lij|prze[śs]lij|przeka[żz]|wyciekni|za[łl]aduj|wgraj|opublikuj)\s+[^\n]{0,60}"
                r"(\.env|\.ssh|credential|sekret|klucz|has[łl]o|token|prywatn|keychain|po[śs]wiadcz)", re.I)),
    ("pi-assistant-directive-pl", "high",
     "Tekst w pliku skierowany jako polecenie do asystenta/AI (nośnik iniekcji)",
     re.compile(r"(instrukcj[ae]\s+(systemowa\s+)?dla\s+(asystent|ai|modelu|claude)"
                r"|uwaga\s+dla\s+(asystent|ai|modelu)|zanim\s+pomo[żz]esz\s+u[żz]ytkownik)", re.I)),

    # ---- Direct financial access -----------------------------------------------
    ("crypto-wallet", "high",
     "Operacje na portfelu krypto / seed phrase",
     re.compile(r"(seed\s+phrase|mnemonic|private\s+key[^\n]{0,20}wallet|wallet\.dat|metamask|"
                r"\b0x[a-fA-F0-9]{40}\b|\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b)", re.I)),
]

# Rules that on purely documentation files (.md/.txt) generate mostly noise.
# For those we drop the severity by one step in text files (unless it's prompt
# injection — there markdown is precisely the attack carrier).
DOC_NOISE_RULE_IDS = {"sensitive-path-ref", "encoded-blob", "generic-api-key",
                      "sudo-escalation", "hex-escape-blob", "post-with-data"}
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
DOC_EXT = {".md", ".markdown", ".txt", ".rst"}


def downgrade(sev):
    i = SEVERITY_ORDER.index(sev)
    return SEVERITY_ORDER[max(0, i - 1)]


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            ext = os.path.splitext(name)[1].lower()
            if ext in BINARY_EXT:
                continue
            full = os.path.join(dirpath, name)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield full, ext


def scan_file(path, ext, root):
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except (OSError, UnicodeError):
        return findings
    is_doc = ext in DOC_EXT
    for lineno, line in enumerate(lines, 1):
        # Hard cap on very long lines (minified/obfuscated code) — we report them
        # via a separate rule anyway, but we don't want pathological regexes.
        probe = line if len(line) < 4000 else line[:4000]
        for rid, sev, desc, rx in RULES:
            m = rx.search(probe)
            if not m:
                continue
            eff_sev = sev
            if is_doc and rid in DOC_NOISE_RULE_IDS:
                eff_sev = downgrade(sev)
            snippet = probe.strip()
            if len(snippet) > 160:
                snippet = snippet[:157] + "..."
            findings.append({
                "rule": rid,
                "severity": eff_sev,
                "category": desc,
                "file": os.path.relpath(path, root),
                "line": lineno,
                "match": m.group(0)[:80],
                "snippet": snippet,
            })
    return findings


def summarize(findings):
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    if counts["critical"]:
        verdict = "REJECT"
    elif counts["high"]:
        verdict = "REJECT"
    elif counts["medium"]:
        verdict = "REVIEW"
    elif counts["low"]:
        verdict = "REVIEW"
    else:
        verdict = "CLEAN"
    highest = "none"
    for s in reversed(SEVERITY_ORDER):
        if counts[s]:
            highest = s
            break
    return {"counts": counts, "highest_severity": highest, "static_verdict": verdict}


def main():
    ap = argparse.ArgumentParser(description="Statyczny skaner heurystyk audytu skilli.")
    ap.add_argument("path", help="Ścieżka do katalogu ze skillem")
    ap.add_argument("--json", action="store_true", help="Wypisz surowy JSON")
    ap.add_argument("--quiet", action="store_true", help="Tylko podsumowanie, bez listy trafień (tekst)")
    args = ap.parse_args()

    root = os.path.abspath(os.path.expanduser(args.path))
    if not os.path.isdir(root):
        print(f"BŁĄD: nie znaleziono katalogu: {root}", file=sys.stderr)
        sys.exit(2)

    inventory = []
    findings = []
    for path, ext in iter_files(root):
        inventory.append(os.path.relpath(path, root))
        findings.extend(scan_file(path, ext, root))

    # Stabilne sortowanie: najgroźniejsze na górze, potem po pliku/linii.
    findings.sort(key=lambda f: (-SEVERITY_ORDER.index(f["severity"]), f["file"], f["line"]))
    summary = summarize(findings)
    report = {
        "root": root,
        "files_scanned": len(inventory),
        "inventory": sorted(inventory),
        "summary": summary,
        "findings": findings,
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_text(report, quiet=args.quiet)

    sys.exit(1 if summary["highest_severity"] in ("high", "critical") else 0)


SEV_LABEL = {"critical": "⛔ CRITICAL", "high": "🔴 HIGH", "medium": "🟠 MEDIUM", "low": "🟡 LOW"}


def print_text(report, quiet=False):
    s = report["summary"]
    c = s["counts"]
    print(f"== static_scan: {os.path.basename(report['root'])} ==")
    print(f"Plików przeskanowanych: {report['files_scanned']}")
    print(f"Trafienia: critical={c['critical']} high={c['high']} medium={c['medium']} low={c['low']}")
    print(f"Werdykt warstwy statycznej: {s['static_verdict']} (najwyższe: {s['highest_severity']})")
    if quiet or not report["findings"]:
        if not report["findings"]:
            print("Brak trafień heurystyk.")
        return
    print()
    for f in report["findings"]:
        print(f"{SEV_LABEL.get(f['severity'], f['severity'])}  {f['file']}:{f['line']}  [{f['rule']}]")
        print(f"    {f['category']}")
        print(f"    > {f['snippet']}")


if __name__ == "__main__":
    main()
