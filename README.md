# AgentGuard

Local-first permission scanner and `PreToolUse` guard hook for AI coding agents (Claude Code, Codex CLI, Gemini CLI).
Single file, Python 3.9+ standard library only (parsing Codex `config.toml` needs 3.11+), no network access.

> Status: v0.2.4 prototype. It reduces *accidental* damage. It is **not** a security sandbox — a determined agent can
> bypass text-based rules (e.g. via variables, scripts written to disk, or other interpreters).

## What it does

| Command | Purpose |
|---|---|
| `python agentguard.py scan [dir ...] [--json]` | Scan `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`, `.claude/settings*.json`, `~/.codex/config.toml`, `~/.gemini/settings.json` and launcher scripts for risky settings (`--dangerously-skip-permissions`, `yolo`, `danger-full-access`, `allow: ["Bash"]`, secrets in agent instructions, unignored `.env`). Exit code 1 if any high finding. |
| `python agentguard.py hook` | Claude Code `PreToolUse` hook. Reads the event JSON from stdin; exit 2 blocks the call and tells the model why. |
| `python agentguard.py log [n]` | Show the last *n* audit records. |

Blocked by default: `rm -rf /` (and `-r -f`, `--recursive`, `~`, `$HOME`, `C:\`), recursive `Remove-Item`/`rd /s` on a drive root or home
(including PowerShell aliases `ri`/`rd`/`rmdir`/`del`/`erase`, abbreviated `-r`/`-rec`, and `gci C:\ | ri`),
`git push --force|-f|+ref`, `git reset --hard`, `git clean -f`, `curl|sh`, `irm|iex`, `powershell -enc`, `base64 -d|sh`, `mkfs`, `format C:`,
and any tool or shell command touching `.env*` (except `.env.example/.sample/.template`), SSH keys, `*.pem/.key/.pfx`, `~/.aws`, `~/.kube`, `.git-credentials`.
Quotes, `^`, backticks and `\` escapes are stripped before matching (`r''m -rf /`, `g\it push -f` are caught).
Only roots and the home directory are protected from recursive delete; `Remove-Item -Recurse C:\Windows` is **not** blocked —
add your own `deny_commands` for important folders.

Audit log: `~/.agentguard/audit.jsonl` (override with `AGENTGUARD_AUDIT`). File contents (`content`, `new_string`, `old_string`, `edits`)
are never logged — only length and a SHA-256 prefix; the same applies to raw input that fails to parse. Known token formats and
`password=`/`token:`/`Authorization:` values are masked (quoted values in full, unquoted values up to the first space); long strings are truncated.
Masking is best-effort: secrets in other formats can still reach the log.

Fail-closed: malformed input (invalid JSON, non-object `tool_input`), a broken `.agentguard.json` (invalid regex, wrong types) or any internal error blocks the call (exit 2). If the audit log cannot be written (I/O or encoding error), the decision still applies.

## Project rules

Put `.agentguard.json` in the project root (searched upward from the working directory):

```json
{"deny_paths": ["vendor/", "secrets/"], "deny_commands": ["\\bterraform\\s+destroy\\b"]}
```

## Install as a Claude Code hook

Try it first without touching your global settings:

```bash
claude --settings guard.json
```

`guard.json`:

```json
{"hooks": {"PreToolUse": [{"matcher": "Bash|PowerShell|Read|Edit|Write|NotebookEdit",
  "hooks": [{"type": "command", "command": "python /path/to/agentguard.py hook"}]}]}}
```

## Tests

```bash
python test_agentguard.py
```

## License

MIT
