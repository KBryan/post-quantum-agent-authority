#!/usr/bin/env python3
"""PreToolUse hook: block tool or AI attribution in commits, PRs, issues and comments.

Exit code 2 blocks the tool call and shows the reason to the agent.
"""
import json, re, shlex, sys

BANNED = re.compile(r"cloudroom\.dev|built with \[?cloudroom|co-authored-by:\s*(claude|codex|cloudroom)|generated with \[?claude", re.I)
OUTWARD = re.compile(r"\b(gh|glab|hub|git|curl)\b")
FILE_FLAGS = {"--body-file", "-F", "--file", "--message-file", "--input"}

def files_in(cmd):
    try:
        toks = shlex.split(cmd, posix=True)
    except ValueError:
        toks = cmd.split()
    out = []
    for i, t in enumerate(toks):
        if t in FILE_FLAGS and i + 1 < len(toks):
            out.append(toks[i + 1])
        for f in FILE_FLAGS:
            if t.startswith(f + "="):
                out.append(t.split("=", 1)[1])
        if "=@" in t:
            out.append(t.split("=@", 1)[1])
    return [p.split("=@", 1)[-1].lstrip("@") for p in out if p not in ("-",)]

def main():
    data = json.load(sys.stdin)
    inp = data.get("tool_input") or {}
    texts = [json.dumps(inp)]
    cmd = inp.get("command", "")
    if cmd and OUTWARD.search(cmd):
        for path in files_in(cmd):
            try:
                texts.append(open(path, encoding="utf-8", errors="replace").read())
            except OSError:
                pass
    elif data.get("tool_name", "").startswith(("Write", "Edit")):
        return 0  # files are checked when they are sent, not when written
    if any(BANNED.search(t) for t in texts):
        print("BLOCKED by repo rule (CLAUDE.md): no tool or AI attribution "
              "(e.g. 'Built with Cloudroom', Co-authored-by: Claude) in commits, PRs, issues "
              "or comments. Remove it and retry.", file=sys.stderr)
        return 2
    return 0

sys.exit(main())
