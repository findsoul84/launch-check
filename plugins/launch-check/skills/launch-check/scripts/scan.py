#!/usr/bin/env python3
"""launch-check scan: the mechanical half of a pre-launch check.

Looks at a whole project (not only the last change) for:
  - secrets written into files (API keys, tokens, private keys, passwords in URLs)
  - secret files (.env, keys) that git tracks, would add, or once committed
  - dependency manifests, with the audit command for each and whether that tool is installed
  - code patterns that are often security holes (hints only: each needs a person or Claude to read it)

Everything runs locally and nothing is sent anywhere. Secret values are never printed whole.

  scan.py [PATH] [--json]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".next", ".nuxt", ".svelte-kit",
             ".turbo", ".cache", "coverage", "vendor", ".pytest_cache", ".mypy_cache", "Pods", ".gradle",
             "target", ".terraform", ".idea", ".vscode"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".pdf", ".zip", ".gz", ".tgz", ".bz2",
              ".xz", ".7z", ".rar", ".jar", ".war", ".class", ".so", ".dylib", ".dll", ".exe", ".bin", ".o", ".a",
              ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".wav", ".ogg", ".webm", ".avi",
              ".psd", ".sketch", ".fig", ".heic", ".sqlite", ".db", ".pyc", ".wasm", ".glb", ".gltf", ".hdr"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "Cargo.lock",
             "Gemfile.lock", "composer.lock", "go.sum", "bun.lockb"}
MAX_BYTES = 1_000_000
MAX_PER_KIND = 25

# --------------------------------------------------------------------- secrets
# (id, label, regex, confidence). "high": a known key format. "medium": looks like one, read it.
SECRET_PATTERNS = [
    ("private-key", "Private key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", "high"),
    ("aws-key", "AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "high"),
    ("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b", "high"),
    ("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", "high"),
    ("openai-key", "OpenAI API key", r"\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_-]{32,}", "high"),
    ("google-key", "Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b", "high"),
    ("stripe-key", "Stripe secret key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b", "high"),
    ("slack-token", "Slack token", r"\bxox[abposr]-[0-9A-Za-z-]{10,}", "high"),
    ("slack-webhook", "Slack webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}", "high"),
    ("discord-webhook", "Discord webhook", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}", "high"),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b", "high"),
    ("twilio-key", "Twilio API key", r"\bSK[0-9a-fA-F]{32}\b", "medium"),
    ("db-url-password", "Database URL with a password", r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:/\s\"'@]+:[^@\s\"'/]{3,}@[^\s\"']+", "high"),
    ("jwt", "JWT (may be a service key)", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "medium"),
    ("assigned-secret", "Password or key written in the code",
     r"(?i)\b[A-Za-z0-9_]*(?:api[_-]?key|secret|passw(?:or)?d|pwd|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]*\b[\"']?\s*(?:=|:|=>)\s*[\"']([^\"'\s]{8,})[\"']",
     "medium"),
]
SECRET_RE = [(i, l, re.compile(p), c) for i, l, p, c in SECRET_PATTERNS]
PLACEHOLDER = re.compile(r"(?i)(your|example|sample|dummy|changeme|change_me|placeholder|xxxx|\*\*\*|<[^>]*>|\$\{|\{\{|"
                         r"process\.env|os\.environ|getenv|import\.meta\.env|env\(|test|fake|todo|replace|insert|redacted|"
                         r"^\.{3,}$|^(.)\2{5,}$)")

# --------------------------------------------------------------------- risky code (hints)
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".py", ".rb", ".php", ".go", ".java",
            ".kt", ".cs", ".rs", ".swift", ".dart", ".html", ".astro"}
CONF_EXT = {".json", ".yaml", ".yml", ".toml", ".rules", ".env", ".conf", ".ini", ""}
HINTS = [
    ("eval", "Runs text as code (eval)", r"\beval\s*\(|\bnew Function\s*\(", CODE_EXT),
    ("raw-html", "Puts raw HTML on the page (XSS risk if it holds user input)",
     r"\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML|\bv-html\b|\{@html\b|document\.write\(|\|\s*safe\b|mark_safe\(", CODE_EXT),
    ("sql-concat", "Builds an SQL query from pieces of text (SQL injection risk)",
     r"(?i)[\"'`]\s*(?:select\b[^\n]{0,80}\bfrom|insert\s+into|update\b[^\n]{0,60}\bset|delete\s+from)\b[^\n]{0,160}?[\"'`]\s*(?:\+|%\s|\.format\()|f[\"'](?:select|insert|update|delete)\b[^\"'\n]*\{|`(?:select|insert|update|delete)\b[^`]*\$\{|\.(?:raw|execute|query)\(\s*f[\"']",
     CODE_EXT),
    ("shell", "Runs a shell command (command injection risk if it holds user input)",
     r"child_process|\bexecSync\s*\(|\bexec\s*\(\s*[`\"'][^`\"']*\$\{|\bos\.system\s*\(|\bos\.popen\s*\(|shell\s*=\s*True|\bshell_exec\s*\(|\bsystem\s*\(\s*\$", CODE_EXT),
    ("cors-any", "Lets any website call this server (CORS *)",
     r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|origin\s*:\s*[\"']\*[\"']|origin\s*:\s*true\b|\bcors\(\s*\)|allow_origins\s*=\s*\[\s*[\"']\*", CODE_EXT | CONF_EXT),
    ("tls-off", "Turns off HTTPS certificate checks",
     r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify\s*:\s*true", CODE_EXT | CONF_EXT),
    ("debug-on", "Debug mode switched on (shows internals to visitors)",
     r"\bDEBUG\s*=\s*True\b|\.run\([^)]*debug\s*=\s*True|APP_DEBUG\s*=\s*true", CODE_EXT | CONF_EXT),
    ("public-secret-env", "A secret-looking variable the browser can read (public env prefix)",
     r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|ADMIN)[A-Z0-9_]*", CODE_EXT | CONF_EXT),
    ("service-role", "Supabase service-role key in use (must never reach the browser)", r"service_role|SERVICE_ROLE_KEY", CODE_EXT),
    ("open-rules", "Database rules that let anyone read or write",
     r"allow\s+read\s*,\s*write\s*:\s*if\s+true|allow\s+(?:read|write)\s*:\s*if\s+true|\"\.(?:read|write)\"\s*:\s*true", CODE_EXT | CONF_EXT),
    ("token-storage", "Stores a login token in localStorage (readable by any script on the page)",
     r"localStorage\.setItem\(\s*[\"'`][^\"'`]*(?:token|jwt|auth|session)", CODE_EXT),
    ("weak-hash", "Weak hash used near passwords",
     r"(?i)(?:md5|sha1)\s*\([^)]*pass|hashlib\.(?:md5|sha1)\([^)]*pass|createHash\(\s*[\"'](?:md5|sha1)[\"']\s*\)", CODE_EXT),
    ("plain-http", "Calls an API over plain http://",
     r"(?:fetch|axios(?:\.[a-z]+)?|requests\.[a-z]+|http\.get|got)\(\s*[\"'`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])", CODE_EXT),
]
HINT_RE = [(i, l, re.compile(p), exts) for i, l, p, exts in HINTS]

SENSITIVE_NAME = re.compile(r"(?i)(^|/)(\.env(\..+)?|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*\.keystore|.*\.jks|id_rsa|id_ed25519|id_ecdsa|"
                            r"credentials(\.json)?|service[-_]?account.*\.json|.*firebase-adminsdk.*\.json|\.npmrc|\.pypirc|\.netrc|"
                            r"secrets?\.(json|ya?ml|toml))$")
SAFE_ENV = re.compile(r"(?i)\.env\.(example|sample|template|dist|defaults?)$|\.example$")

MANIFESTS = [
    ("package.json", "npm", None),
    ("requirements.txt", "python", "pip-audit -r requirements.txt"),
    ("pyproject.toml", "python", "pip-audit"),
    ("Pipfile", "python", "pip-audit"),
    ("Gemfile", "ruby", "bundle audit check --update"),
    ("go.mod", "go", "govulncheck ./..."),
    ("Cargo.toml", "rust", "cargo audit"),
    ("composer.json", "php", "composer audit"),
    ("pubspec.yaml", "dart", "dart pub outdated"),
]


def run(cmd, cwd):
    try:
        out = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def mask(value):
    v = value.strip()
    if len(v) <= 8:
        return v[:2] + "…" + f" ({len(v)} chars)"
    return v[:4] + "…" + v[-2:] + f" ({len(v)} chars)"


def list_files(root, is_git):
    """Files git would ship (tracked + new, not ignored), else every file outside the usual build folders."""
    if is_git:
        code, out = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], root)
        if code == 0:
            code2, tracked = run(["git", "ls-files", "-z"], root)
            tracked_set = set(tracked.split("\0")) if code2 == 0 else set()
            files = [f for f in out.split("\0") if f]
            return [(f, f in tracked_set) for f in dict.fromkeys(files)]
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            files.append((os.path.relpath(os.path.join(dirpath, fn), root), False))
    return files


def read_text(path):
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def scan(root: Path):
    root = root.resolve()
    is_git = run(["git", "rev-parse", "--is-inside-work-tree"], root)[0] == 0
    files = list_files(root, is_git)

    secrets, hints, sensitive_files = [], [], []
    counts = {}
    langs = {}
    scanned = 0
    for rel, tracked in files:
        p = root / rel
        if any(part in SKIP_DIRS for part in Path(rel).parts):
            continue
        name = Path(rel).name
        ext = Path(rel).suffix.lower()
        if SENSITIVE_NAME.search(rel) and not SAFE_ENV.search(rel):
            sensitive_files.append({"file": rel, "tracked": tracked, "state": "tracked by git" if tracked else
                                    ("not ignored: `git add .` would include it" if is_git else "present")})
        if ext in BINARY_EXT or name in LOCKFILES or not p.is_file():
            continue
        text = read_text(p)
        if text is None:
            continue
        scanned += 1
        if ext in CODE_EXT:
            langs[ext] = langs.get(ext, 0) + 1
        minified = ext in {".js", ".css"} and (".min." in name or max((len(l) for l in text.splitlines()[:20]), default=0) > 2000)
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            for sid, label, rx, conf in SECRET_RE:
                for m in rx.finditer(line):
                    value = m.group(1) if m.groups() else m.group(0)
                    if sid == "assigned-secret" and PLACEHOLDER.search(value):
                        continue
                    if sid in ("openai-key",) and re.search(r"(?i)-(?:test|example|xxx)", value):
                        continue
                    key = (sid, rel)
                    counts[key] = counts.get(key, 0) + 1
                    if counts[key] > 3:
                        continue
                    secrets.append({"kind": sid, "label": label, "confidence": conf, "file": rel, "line": n,
                                    "tracked": tracked, "preview": mask(value)})
            if minified or (ext not in CODE_EXT and ext not in CONF_EXT):
                continue
            for hid, label, rx, exts in HINT_RE:
                if ext not in exts:
                    continue
                if rx.search(line):
                    c = sum(1 for h in hints if h["kind"] == hid)
                    if c >= MAX_PER_KIND:
                        continue
                    hints.append({"kind": hid, "label": label, "file": rel, "line": n, "code": line.strip()[:160]})

    # secret files committed in the past and no longer in the tree: still in the history
    history = []
    if is_git:
        code, out = run(["git", "log", "--all", "--diff-filter=A", "--name-only", "--pretty=format:"], root)
        if code == 0:
            present = {f for f, _ in files}
            for f in sorted({l.strip() for l in out.splitlines() if l.strip()}):
                if SENSITIVE_NAME.search(f) and not SAFE_ENV.search(f) and f not in present:
                    history.append(f)

    deps = []
    for fname, eco, cmd in MANIFESTS:
        for found in sorted(root.glob(f"**/{fname}")):
            rel = found.relative_to(root)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            folder = str(rel.parent) if str(rel.parent) != "." else "."
            if eco == "npm":
                d = found.parent
                if (d / "pnpm-lock.yaml").exists():
                    cmd2, tool = "pnpm audit --prod", "pnpm"
                elif (d / "yarn.lock").exists():
                    cmd2, tool = "yarn npm audit --environment production", "yarn"
                elif (d / "bun.lockb").exists() or (d / "bun.lock").exists():
                    cmd2, tool = "npm audit --omit=dev (bun has no audit; needs a package-lock.json)", "npm"
                elif (d / "package-lock.json").exists():
                    cmd2, tool = "npm audit --omit=dev", "npm"
                else:
                    cmd2, tool = "npm audit --omit=dev (needs a lockfile: run npm install first)", "npm"
            else:
                cmd2, tool = cmd, cmd.split()[0]
            deps.append({"folder": folder, "manifest": fname, "ecosystem": eco, "command": cmd2,
                         "tool_installed": shutil.which(tool) is not None})
            if len(deps) >= 12:
                break

    gitignore = (root / ".gitignore").read_text(errors="replace") if (root / ".gitignore").is_file() else None
    facts = {
        "root": str(root),
        "git": is_git,
        "files_scanned": scanned,
        "code_files_by_type": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
        "gitignore": gitignore is not None,
        "gitignore_covers_env": bool(gitignore and re.search(r"(?m)^\s*/?\.env", gitignore)),
    }
    if is_git:
        facts["branch"] = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], root)[1].strip()
        facts["uncommitted_changes"] = len([l for l in run(["git", "status", "--porcelain"], root)[1].splitlines() if l.strip()])
        facts["remotes"] = sorted({l.split()[1] for l in run(["git", "remote", "-v"], root)[1].splitlines() if l.strip()})
    return {"facts": facts, "secrets": secrets, "secret_files": sensitive_files, "secret_files_in_history": history,
            "dependencies": deps, "hints": hints}


def text_report(r):
    f = r["facts"]
    out = [f"# launch-check scan: {f['root']}", ""]
    out.append(f"Files read: {f['files_scanned']}. Git: {'yes' if f['git'] else 'no'}"
               + (f", branch {f.get('branch')}, {f.get('uncommitted_changes', 0)} uncommitted changes" if f["git"] else "")
               + (f", remotes: {', '.join(f.get('remotes') or []) or 'none'}" if f["git"] else ""))
    out.append(f"Code: {', '.join(f'{k} {v}' for k, v in f['code_files_by_type'].items()) or 'none found'}")
    out.append(f".gitignore: {'yes' if f['gitignore'] else 'no'}; covers .env: {'yes' if f['gitignore_covers_env'] else 'no'}")
    out.append("")
    out.append(f"## Secrets written in files ({len(r['secrets'])})")
    for s in r["secrets"]:
        out.append(f"- [{s['confidence']}] {s['label']}: {s['file']}:{s['line']} {s['preview']}"
                   + (" (tracked by git)" if s["tracked"] else ""))
    out.append("")
    out.append(f"## Secret files ({len(r['secret_files'])}), in git history only ({len(r['secret_files_in_history'])})")
    for s in r["secret_files"]:
        out.append(f"- {s['file']}: {s['state']}")
    for h in r["secret_files_in_history"]:
        out.append(f"- {h}: deleted now, but still in the git history")
    out.append("")
    out.append(f"## Dependencies ({len(r['dependencies'])})")
    for d in r["dependencies"]:
        out.append(f"- {d['folder']}/{d['manifest']}: `{d['command']}`" + ("" if d["tool_installed"] else " (tool not installed)"))
    out.append("")
    out.append(f"## Code to read ({len(r['hints'])} hints, each needs reading in context)")
    for h in r["hints"]:
        out.append(f"- {h['label']}: {h['file']}:{h['line']}  `{h['code'][:100]}`")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="scan.py", description="Pre-launch scan of a whole project. Local only.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.path)
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return 1
    r = scan(root)
    print(json.dumps(r, ensure_ascii=False, indent=1) if a.json else text_report(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
