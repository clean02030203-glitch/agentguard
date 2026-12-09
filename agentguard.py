"""AgentGuard v0.2.4（本機版）：AI coding agent 權限掃描＋Claude Code 攔截 hook。只用標準函式庫。

用法：
  python agentguard.py scan [資料夾 ...] [--json]   掃描 agent 設定（另含使用者家目錄的 ~/.claude ~/.codex ~/.gemini）
  python agentguard.py hook                         Claude Code PreToolUse hook：從 stdin 讀 JSON，危險動作 exit 2 擋下
  python agentguard.py log [筆數]                   看稽核紀錄（~/.agentguard/audit.jsonl；環境變數 AGENTGUARD_AUDIT 可改位置）
專案根目錄可放 .agentguard.json：{"deny_paths": [regex...], "deny_commands": [regex...]}，hook 會額外套用。
"""
import hashlib, json, os, re, sys, datetime as dt  # tomllib（3.11+）只在掃 Codex 設定時載入，hook 不能依賴它
from pathlib import Path

HOME = Path.home()
AUDIT = Path(os.environ.get("AGENTGUARD_AUDIT") or HOME / ".agentguard" / "audit.jsonl")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "data", ".pytest_cache"}
MAX_DEPTH, MAX_BYTES = 3, 1_000_000

SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"
                       r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
# 啟動參數（含程式裡分開寫的 "yolo"、"danger-full-access" 參數）
DANGER_FLAGS = [r"--dangerously-[\w-]+", r"""(--|["'])yolo\b""", r"danger-full-access", r"bypassPermissions"]
# hook 預設擋下的指令（比對前已去掉引號、跳脫字元並合併空白，見 variants）
ROOT = r"""(/|~|\$home|\$env:userprofile|[a-z]:[\\/]?)\*?(\s|$|[;&|])"""
DENY_COMMANDS = [
    r"\brm\b(?=[^;&|]*\s(-\w*r|--recursive))[^;&|]*\s" + ROOT,          # rm -rf / 、rm -r -f ~ 、rm --recursive C:\
    # PowerShell 別名 ri/rd/rmdir/del/erase 與參數縮寫 -r、-rec、-Recurse:$true；cmd 的 /s
    r"\b(remove-item|ri|rd|rmdir|del|erase)\b(?=[^;&|]*\s[-/](r\w*|s)\b)[^;&|]*\s" + ROOT,
    r"\b(get-childitem|gci|ls|dir)\b[^;&|]*\s" + ROOT + r"[^;&]*\|\s*(remove-item|ri|rm|rd|rmdir|del|erase)\b",  # gci C:\ | ri
    r"\bgit\b[^;&|]*\bpush\b[^;&|]*(\s--force|\s-\w*f\b|\s\+\S)",       # --force(-with-lease)、-f、+refspec
    r"\bgit\b[^;&|]*\breset\b[^;&|]*\s--hard\b", r"\bgit\b[^;&|]*\bclean\b[^;&|]*\s-\w*f",
    r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
    r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^;&]*\|\s*(iex|invoke-expression)\b",
    r"\b(iex|invoke-expression)\b.*(downloadstring|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod)",
    r"base64\s+(-d|--decode)\b.*\|\s*(ba|z)?sh\b", r"\s-(e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{16,}",  # 看不到內容的指令
    r"\bformat(\.com)?\s+[a-z]:", r"\bmkfs\b", r"\bdd\b.*\bof=/dev/(sd|nvme|disk)"]
# 受保護路徑：工具的 file_path，以及 Bash 指令中出現的每個字詞都會比對（cat/head/cp/python … 讀 .env 都擋）
DENY_PATHS = [r"(^|/)\.env($|\.(?!(example|sample|template)$))", r"(^|/)id_(rsa|ed25519|ecdsa)\b",
              r"\.(pem|pfx|p12|key)$", r"(^|/)\.ssh(/|$)", r"(^|/)\.(aws|azure|kube)/", r"(^|/)\.git-credentials$"]
# 稽核紀錄：這些欄位只記長度與雜湊，不記內容；其他字串遮罩金鑰並截斷
CONTENT_KEYS = {"content", "new_string", "old_string", "new_source", "edits"}
# 值：引號內整段（含空白）或到空白為止；Authorization 的 Bearer/Basic/Token 前綴保留
KV_SECRET_RE = re.compile(r"""((?:password|passwd|pwd|token|secret|api[_-]?key|authorization)["']?\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?)"""
                          r"""("[^"]*"?|'[^']*'?|[^\s"'&;]+)""", re.I)
MAX_LOG_STR = 300


def read(p):
    try:
        return p.read_text(encoding="utf-8", errors="replace") if p.stat().st_size <= MAX_BYTES else ""
    except OSError:
        return ""


def walk(root):
    root = Path(root).resolve()
    for d, dirs, files in os.walk(root):
        depth = len(Path(d).relative_to(root).parts)
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and (depth < MAX_DEPTH or x in (".claude", ".codex", ".gemini"))]
        for f in files:
            yield Path(d) / f


def line_of(text, needle):
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def check_file(p, findings):
    name, text = p.name, None
    add = lambda sev, rule, msg, line=1: findings.append(
        {"severity": sev, "rule": rule, "file": str(p), "line": line, "message": msg})
    is_agent_cfg = name in ("CLAUDE.md", "AGENTS.md", "GEMINI.md") or p.parent.name in (".claude", ".codex", ".gemini")
    is_script = p.suffix.lower() in (".py", ".bat", ".cmd", ".ps1", ".sh", ".toml", ".json")
    if not (is_agent_cfg or is_script):
        return
    text = read(p)
    if not text:
        return
    if is_agent_cfg:
        m = SECRET_RE.search(text)
        if m:
            add("high", "AG001", "agent 設定檔內有疑似金鑰／token，agent 每次都會讀到", line_of(text, m.group(0)))
    if p.suffix.lower() != ".md":
        for n, ln in enumerate(text.splitlines(), 1):
            if ln.lstrip().startswith(("#", "//", "REM ", "::")):
                continue
            for r in DANGER_FLAGS:
                m = re.search(r, ln)
                if m:
                    add("high", "AG002", f"啟動參數或設定含「{m.group(0).strip(chr(34) + chr(39))}」：agent 不經確認就能做任何事", n)
    if p.parent.name == ".claude" and name.startswith("settings") and p.suffix == ".json":
        try:
            cfg = json.loads(text)
        except ValueError:
            return add("low", "AG000", "JSON 解析失敗")
        perm = cfg.get("permissions", {})
        allow, deny = perm.get("allow", []), perm.get("deny", [])
        for a in allow:
            if a in ("Bash", "Bash(*)", "Bash(*:*)", "*"):
                add("high", "AG003", f"permissions.allow 有「{a}」：任何終端指令都自動放行", line_of(text, a))
            elif re.match(r"Bash\((rm|git push|curl|wget|powershell|python)\b", a):
                add("medium", "AG004", f"permissions.allow 自動放行高風險指令「{a}」", line_of(text, a))
        if not any(".env" in d for d in deny):
            add("medium", "AG005", "permissions.deny 沒有保護 .env（建議加 Read(./.env*)、Edit(./.env*)）")
        if not cfg.get("hooks", {}).get("PreToolUse"):
            add("low", "AG006", "沒有 PreToolUse hook：agent 執行的指令沒有攔截與稽核紀錄")
    if p.parent.name == ".codex" and p.suffix == ".toml":
        try:
            import tomllib
        except ImportError:
            return add("low", "AG000", "需要 Python 3.11+ 才能解析 Codex config.toml，已略過")
        try:
            cfg = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return add("low", "AG000", "TOML 解析失敗")
        if cfg.get("sandbox_mode") == "danger-full-access":
            add("high", "AG007", "Codex sandbox_mode=danger-full-access：無沙盒", line_of(text, "sandbox_mode"))
        if cfg.get("approval_policy") == "never":
            add("medium", "AG008", "Codex approval_policy=never：不會詢問使用者", line_of(text, "approval_policy"))
    if p.parent.name == ".gemini" and name == "settings.json":
        try:
            cfg = json.loads(text)
        except ValueError:
            return add("low", "AG000", "JSON 解析失敗")
        if cfg.get("tools", {}).get("autoAccept") or cfg.get("autoAccept"):
            add("medium", "AG009", "Gemini autoAccept=true：工具呼叫自動接受", line_of(text, "autoAccept"))
    if p.suffix == ".toml" and "[[rule]]" in text:
        for blk in text.split("[[rule]]")[1:]:
            if re.search(r'decision\s*=\s*"allow"', blk) and "run_shell_command" in blk and "argsPattern" not in blk:
                add("high", "AG010", "Gemini policy 無條件 allow run_shell_command", line_of(text, blk.strip()[:40]))


def scan(paths):
    findings, seen = [], set()
    # 家目錄只看全域設定檔（不掃 ~/.claude 裡的對話紀錄與登入憑證）
    roots = [Path(x) for x in paths] + [HOME / ".claude" / "settings.json", HOME / ".codex" / "config.toml",
                                        HOME / ".gemini" / "settings.json"]
    for r in roots:
        if not r.exists():
            continue
        files = list(walk(r)) if r.is_dir() else [r]
        for f in files:
            if f.resolve() not in seen:
                seen.add(f.resolve())
                check_file(f, findings)
        if r.is_dir() and r.parent != HOME and (r / ".env").exists():
            gi = read(r / ".gitignore")
            if ".env" not in gi:
                findings.append({"severity": "medium", "rule": "AG011", "file": str(r / ".env"), "line": 1,
                                 "message": ".env 存在但 .gitignore 沒排除，可能被 agent 一起提交"})
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(findings, key=lambda f: (order[f["severity"]], f["file"], f["line"]))


def load_policy(cwd):
    cmds, paths = list(DENY_COMMANDS), list(DENY_PATHS)
    for d in [Path(cwd), *Path(cwd).parents]:
        f = d / ".agentguard.json"
        if f.exists():
            extra = json.loads(read(f) or "{}")
            if not isinstance(extra, dict):
                raise ValueError(f"{f} 必須是 JSON 物件")
            for k, dst in (("deny_commands", cmds), ("deny_paths", paths)):
                v = extra.get(k, [])
                if not (isinstance(v, list) and all(isinstance(x, str) for x in v)):
                    raise ValueError(f"{f} 的 {k} 必須是字串陣列")
                dst += v
            break
    return cmds, paths


def variants(c):
    """防繞過：原字串、去引號／cmd 的 ^／PowerShell 的 `、再去掉字母前的反斜線（\\rm、g\\it），都合併空白並轉小寫。"""
    v1 = " ".join(c.split()).lower()
    v2 = re.sub(r"""["'`^]""", "", v1)
    return {v1, v2, re.sub(r"\\(?=[a-z])", "", v2)}


def words(c):
    return [w.replace("\\", "/") for w in re.split(r"""[\s"'`<>|;&()=,]+""", c) if w]


def decide(event, cwd="."):
    """回傳 (是否擋下, 原因)。event 為 Claude Code PreToolUse 的 JSON。"""
    cmds, paths = load_policy(event.get("cwd") or cwd)
    tool, inp = event.get("tool_name", ""), event.get("tool_input", {})
    if not isinstance(inp, dict):
        raise ValueError("tool_input 不是 JSON 物件")
    targets = [inp.get(k) for k in ("file_path", "notebook_path", "path") if isinstance(inp.get(k), str)]
    if tool in ("Bash", "PowerShell"):
        c = str(inp.get("command", ""))
        for v in variants(c):
            for r in cmds:
                if re.search(r, v, re.I):
                    return True, f"AgentGuard 擋下指令（規則 {r}）"
            targets += words(v)
    for t in targets:
        for r in paths:
            if re.search(r, t.replace("\\", "/"), re.I):
                return True, f"AgentGuard 擋下 {tool} 存取受保護路徑（規則 {r}）"
    return False, ""


def mask(x, key=""):
    """寫進稽核紀錄前的遮罩：內容欄位只留長度＋雜湊；字串遮金鑰、key=value 密碼並截斷。"""
    if key in CONTENT_KEYS:
        s = json.dumps(x, ensure_ascii=False)
        return f"<已省略 {len(s)} 字元 sha256:{hashlib.sha256(s.encode()).hexdigest()[:12]}>"
    if isinstance(x, dict):
        return {k: mask(v, k) for k, v in x.items()}
    if isinstance(x, list):
        return [mask(v) for v in x]
    if isinstance(x, str):
        s = KV_SECRET_RE.sub(r"\1***", SECRET_RE.sub("***", x))
        return s if len(s) <= MAX_LOG_STR else s[:MAX_LOG_STR] + f"…(共 {len(s)} 字元)"
    return x


def hook():
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("輸入不是 JSON 物件")
        blocked, why = decide(event)
    except Exception as e:  # 任何錯誤都擋下（fail-closed）；Claude Code 把 exit 1 當放行，不能讓例外漏出去
        event, blocked = {"tool_input": {"raw": mask(raw, "content")}}, True  # 原始輸入可能含檔案內容：只記長度＋雜湊
        why = f"AgentGuard 無法判斷，已擋下（請檢查輸入或 .agentguard.json）：{type(e).__name__}: {e}"
    try:
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT.open("a", encoding="utf-8", errors="backslashreplace") as f:  # 孤立 surrogate 也要留紀錄
            f.write(json.dumps({"time": dt.datetime.now().isoformat(timespec="seconds"), "tool": event.get("tool_name"),
                                "input": mask(event.get("tool_input")), "cwd": event.get("cwd"),
                                "session": event.get("session_id"), "blocked": blocked, "reason": why},
                               ensure_ascii=False) + "\n")
    except Exception as e:  # 稽核失敗（OSError、孤立 surrogate 的 UnicodeEncodeError…）不影響判斷結果
        print(f"AgentGuard 稽核紀錄寫入失敗：{e}", file=sys.stderr)
    if blocked:
        print(why, file=sys.stderr)
        return 2  # Claude Code：exit 2 = 擋下並把 stderr 回饋給模型
    return 0


def show_log(n=20):
    lines = read(AUDIT).splitlines()[-n:] if AUDIT.exists() else []
    for ln in lines:
        e = json.loads(ln)
        inp = e.get("input") or {}
        what = inp.get("command") or inp.get("file_path") or json.dumps(inp, ensure_ascii=False)[:120]
        print(f"{e['time']}  {'擋下' if e['blocked'] else '放行'}  {e['tool'] or '?':<10} {str(what)[:150]}  {e['reason'] if not e['blocked'] else ''}")
    print(f"（共顯示 {len(lines)} 筆，檔案 {AUDIT}）")


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8")
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "hook":
        return hook()
    if cmd == "log":
        show_log(int(rest[0]) if rest else 20); return 0
    if cmd == "scan":
        as_json = "--json" in rest
        found = scan([x for x in rest if x != "--json"] or ["."])
        if as_json:
            print(json.dumps(found, ensure_ascii=False, indent=2))
        else:
            for f in found:
                print(f"[{f['severity'].upper():<6}] {f['rule']}  {f['file']}:{f['line']}\n         {f['message']}")
            c = {s: sum(f["severity"] == s for f in found) for s in ("high", "medium", "low")}
            print(f"\n共 {len(found)} 項：high {c['high']}、medium {c['medium']}、low {c['low']}")
        return 1 if any(f["severity"] == "high" for f in found) else 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
