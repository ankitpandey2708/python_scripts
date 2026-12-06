#!/usr/bin/env python3
"""claude-code-census: what your Claude Code setup loads, where each piece comes from,
and how the numbers line up with /reload-plugins, /reload-skills and /context.

Usage:
  python3 claude_census.py                    summary, then every report
  python3 claude_census.py --detail           the same, with each report's detail tables
  python3 claude_census.py skills mcp         only these reports (no summary)
                                              (skills, agents, hooks, mcp, env)

Reads a headless `claude -p` session's startup event (killed before the model replies)
and `/context` run the same way (no model turn, no cost), each once per run, plus
`claude plugin` commands, your settings files, recent session transcripts and the
official docs. Nothing is hardcoded. Run it from the folder whose project settings you
want included.

The env report prints values in full, secrets included: don't paste it anywhere public.
"""
import contextlib
import io
import functools
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import textwrap
import time
import urllib.request
from pathlib import Path

# ======================================================================================
# COMMON
# ======================================================================================

_CONFIG_DIR = os.environ.get("CLAUDE_CONFIG_DIR")
HOME = Path(_CONFIG_DIR or Path.home() / ".claude").expanduser()
# Claude Code's own state file; moves into CLAUDE_CONFIG_DIR when that is set (docs:
# claude-directory). Holds MCP servers and per-folder state.
CLAUDE_JSON = (HOME if _CONFIG_DIR else Path.home()) / ".claude.json"
DOCS = "https://code.claude.com/docs/en/"

def _settings_sources():
    """Settings files, lowest priority first; where a key is set twice, the later one wins.
    A file is listed once: run from your home folder, "project" settings are your own."""
    seen, out = set(), []
    for label, path in [
        ("you", HOME / "settings.json"),
        ("you (local)", HOME / "settings.local.json"),
        ("project", Path.cwd() / ".claude/settings.json"),
        ("project (local)", Path.cwd() / ".claude/settings.local.json"),
        ("org", HOME / "remote-settings.json"),
        ("managed", Path("/Library/Application Support/ClaudeCode/managed-settings.json")),
        ("managed", Path("/etc/claude-code/managed-settings.json")),
    ]:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            out.append((label, path))
    return out


SETTINGS_SOURCES = _settings_sources()


def find_claude():
    """The claude CLI: PATH first, then the usual install spots (editors often run
    scripts with a PATH that lacks ~/.local/bin)."""
    for c in [shutil.which("claude"), Path.home() / ".local/bin/claude",
              Path("/opt/homebrew/bin/claude"), Path("/usr/local/bin/claude"),
              Path.home() / ".npm-global/bin/claude"]:
        if c and Path(c).is_file():
            return str(c)
    return None


NO_CLAUDE = ("Can't find the `claude` command. Add its folder to PATH "
             "(usually ~/.local/bin) and run again.")
CLAUDE = find_claude()
# Child env with claude's folder on PATH: claude re-runs itself by name, and without
# this your org's managed plugins silently fail to load (seen when run from an editor).
CLAUDE_ENV = {**os.environ, "PATH": os.pathsep.join(
    [str(Path(CLAUDE).parent) if CLAUDE else "", os.environ.get("PATH", "")])}
# MCP servers connect in the background by default, so a headless session would report
# them before they finish. Wait for them (docs: env-vars, MCP_CONNECTION_NONBLOCKING).
CLAUDE_ENV["MCP_CONNECTION_NONBLOCKING"] = "0"
CLAUDE_ENV.setdefault("MCP_CONNECT_TIMEOUT_MS", "15000")


def session_flags():
    """Flags so a headless session loads what your terminal does. Headless ignores
    claudeInChromeDefaultEnabled in .claude.json, so pass --chrome when it is on."""
    return ["--chrome"] if load_json(CLAUDE_JSON).get("claudeInChromeDefaultEnabled") else []


def artifacts_on():
    """Whether artifacts are on for you. Headless sessions never load them (docs:
    artifacts, Availability), so scripts can only report them, not measure them."""
    env = {k: str(v) for _, p in SETTINGS_SOURCES for k, v in (load_json(p).get("env") or {}).items()}
    if (os.environ.get("CLAUDE_CODE_DISABLE_ARTIFACT") or env.get("CLAUDE_CODE_DISABLE_ARTIFACT")) == "1":
        return False
    on = True
    for _, p in SETTINGS_SOURCES:  # lowest priority first; the last one wins
        s = load_json(p)
        if s.get("disableArtifact") is True:
            on = False
        if "enableArtifact" in s:
            on = bool(s["enableArtifact"])
    return on


def run(args, timeout=60):
    """stdout of a command run with CLAUDE_ENV, or "" if it fails."""
    if args and args[0] is None:
        raise SystemExit(NO_CLAUDE)
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                              env=CLAUDE_ENV).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


@functools.lru_cache(maxsize=None)
def session_init():
    """Start a headless session, return its init event, kill it before the model answers."""
    if CLAUDE is None:
        raise SystemExit(NO_CLAUDE)
    p = subprocess.Popen(
        [CLAUDE, "-p", "--output-format", "stream-json", "--verbose",
         "--max-turns", "1", "--no-session-persistence", *session_flags()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        env=CLAUDE_ENV)
    p.stdin.write("hi")
    p.stdin.close()
    try:
        for line in p.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("type") == "system" and event.get("subtype") == "init":
                return event
    finally:
        p.kill()
    raise SystemExit("Could not read the session init event from `claude -p`.")


@functools.lru_cache(maxsize=None)
def context_usage():
    """`/context` run in a headless session (no model turn, no cost), as
    {section title: [row cells, ...]} with header rows dropped, or {} if it fails."""
    if CLAUDE is None:
        raise SystemExit(NO_CLAUDE)
    try:
        out = subprocess.run([CLAUDE, "-p", "--output-format", "json",
                              "--no-session-persistence", *session_flags()], input="/context",
                             capture_output=True, text=True, timeout=180, env=CLAUDE_ENV).stdout
        text = json.loads(out).get("result", "")
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        return {}
    sections, current = {}, None
    for line in text.splitlines():
        if line.startswith("#"):
            current = line.lstrip("# ").strip()
            sections[current] = []
        elif current and line.startswith("|") and not set(line) <= set("|-: "):
            sections[current].append([c.strip() for c in line.strip().strip("|").split("|")])
    return {k: rows[1:] for k, rows in sections.items()}


def tokens(text):
    """A /context token figure ("~330", "1.2k", "< 20") as an int."""
    m = re.search(r"([\d.]+)\s*(k?)", text or "")
    return round(float(m.group(1)) * (1000 if m.group(2) else 1)) if m else 0


def load_json(path):
    """Parsed JSON file, or {} if it is missing or invalid."""
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def fetch_docs(page):
    """Text of a Claude Code docs page (e.g. "commands.md"), or None if unreachable."""
    try:
        req = urllib.request.Request(DOCS + page, headers={"User-Agent": "claude-code-census"})
        return urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
    except Exception:
        return None


def recent_transcripts(n=50):
    """The n most recently changed session transcripts, and their date range as
    (count, "dd Mon", "dd Mon") or None."""
    import time
    files = sorted(HOME.glob("projects/*/*.jsonl"), key=lambda f: f.stat().st_mtime,
                   reverse=True)[:n]
    if not files:
        return [], None
    fmt = lambda f: time.strftime("%d %b", time.localtime(f.stat().st_mtime))
    return files, (len(files), fmt(files[-1]), fmt(files[0]))


def fill(items, width=62):
    """Comma-separated items wrapped to a cell width; returns a multi-line string."""
    lines, line = [], ""
    for n in items:
        piece = n if not line else ", " + n
        if line and len(line) + len(piece) > width:
            lines.append(line + ",")
            line = n
        else:
            line += piece
    lines.append(line or "-")
    return "\n".join(lines)


def wrap(text, width=50):
    """Plain text wrapped to a cell width on word boundaries."""
    return textwrap.fill(text, width) if text else "-"


def table(title, headers, rows, align=None):
    """Box table. Cells may hold newlines; a None row draws a separator."""
    align = align or ["<"] * len(headers)
    cells = [[str(c).split("\n") for c in r] if r else None for r in rows]
    widths = [max([len(headers[i])] + [len(x) for r in cells if r for x in r[i]])
              for i in range(len(headers))]
    bar = lambda l, m, r: l + m.join("─" * (w + 2) for w in widths) + r
    line = lambda vals: "│" + "│".join(f" {v:{a}{w}} " for v, w, a in zip(vals, widths, align)) + "│"
    print(f"\n{title}")
    print(bar("┌", "┬", "┐"))
    print(line(headers))
    print(bar("├", "┼", "┤"))
    for r in cells:
        if r is None:
            print(bar("├", "┼", "┤"))
            continue
        for k in range(max(len(c) for c in r)):
            print(line([c[k] if k < len(c) else "" for c in r]))
    print(bar("└", "┴", "┘"))


# ======================================================================================
# SKILLS
# ======================================================================================
# Skills census: how many Claude Code skills you have, and where they come from.
#
# Usage:
#   python3 claude_census.py skills            short summary (answer first)
#   python3 claude_census.py --detail skills   adds bundled-skill names and other commands
#
# Each skill is counted exactly once, by source:
#   plugins (marketplace) | built-in plugins | bundled | synced from claude.ai | your own
#
# No hardcoded skill lists. Sources:
#   - Skills, loaded plugins, slash commands: the `system/init` event of a
#     headless session (`claude -p --output-format stream-json`). The script
#     reads that first event and kills the session before the model replies.
#   - Built-in plugin skills: `claude plugin details <id>`.
#   - Built-in plugins: `claude plugin list --json`.
#   - Who enabled a plugin: enabledPlugins in every settings file (yours, project,
#     local, org, managed); the highest-priority one wins.
#   - Tokens: `/context` run headless (no model turn, no cost); the same per-skill
#     figures your terminal's /context shows.
#   - User-only skills: `disable-model-invocation: true` in a SKILL.md on disk.
#   - Official bundled-skill names (--detail only): rows marked **Skill** in
#     https://code.claude.com/docs/en/commands.md
#
# Headless vs the interactive terminal: everything matches the terminal except
# a few skills -p can't load (they show in --detail, table 4). The session is
# started with --chrome when your claudeInChromeDefaultEnabled setting is on, as
# the terminal does. "Only you can run" = loaded but missing from /context, which
# lists only skills Claude can use (falls back to SKILL.md frontmatter).

DOCS_URL = DOCS + "commands.md"


# ---------------------------------------------------------------- sources

def builtin_skills(plugin_id):
    """Skill names a built-in plugin adds, from `claude plugin details`."""
    m = re.search(r"Skills \((\d+)\)\s*(.*)", run([CLAUDE, "plugin", "details", plugin_id]))
    if not m or m.group(1) == "0":
        return []
    return [s for s in re.split(r"[,\s]+", m.group(2).strip()) if s]


def documented_bundled_skills():
    """Names of rows marked **Skill** in the official commands reference, or None."""
    text = fetch_docs("commands.md")
    if text is None:
        return None
    names = [m.group(1) for line in text.splitlines()
             if (m := re.match(r"\|\s*`/([a-z0-9][a-z0-9-]*)[^`]*`\s*\|\s*\*\*\[?Skill\b", line))]
    return names or None


def user_only(skill_md):
    try:
        text = skill_md.read_text(errors="replace")
    except OSError:
        return False
    fm = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    return bool(fm and re.search(r"^disable-model-invocation:\s*true\s*$", fm.group(1), re.M))


# ---------------------------------------------------------------- main

def report_skills():
    detail = "--detail" in sys.argv[1:]

    init = session_init()
    skills = init.get("skills", [])
    skill_set = set(skills)
    loaded = {p["source"]: p for p in init.get("plugins", [])}
    ctx = context_usage()
    skill_tok = {r[0]: tokens(r[2]) for r in ctx.get("Skills", []) if len(r) >= 3}
    ctx_skills = next((r[1] for r in ctx.get("Estimated usage by category", [])
                       if r and r[0] == "Skills"), None)

    listed = run([CLAUDE, "plugin", "list", "--json"])
    listed = json.loads(listed) if listed.strip() else []
    listed = listed if isinstance(listed, list) else listed.get("plugins", [])
    builtins = sorted((p for p in listed if p["id"].endswith("@builtin")), key=lambda p: p["id"])

    enabled_by = {}  # lowest priority first; the last one wins
    for lbl, path in SETTINGS_SOURCES:
        for pid, on in (load_json(path).get("enabledPlugins") or {}).items():
            if on:
                enabled_by[pid] = lbl
            else:
                enabled_by.pop(pid, None)
    own_dirs = {d.name for d in (HOME / "skills").glob("*") if (d / "SKILL.md").is_file()}

    who = lambda src: enabled_by.get(src, "?")
    short = lambda pid: pid.split("@")[0].replace("cc-plugin-", "")
    label = lambda src: short(src) + (" (org)" if who(src) == "org" else "")

    # Assign every skill in the session to exactly one bucket.
    market = {src: p for src, p in loaded.items() if not src.endswith("@builtin")}
    by_prefix = {p["name"]: src for src, p in market.items()}
    builtin_map = {s: p["id"] for p in builtins for s in builtin_skills(p["id"])}
    buckets = {src: [] for src in market}
    buckets.update({k: [] for k in ("builtin", "bundled", "synced", "own", "other")})
    toks = {k: {} for k in buckets}  # bucket -> {shown name: tokens or None}
    matched = set()  # /context skill names that match a loaded skill
    for s in skills:
        prefix, _, name = s.rpartition(":")
        key = (by_prefix[prefix] if prefix in by_prefix
               else "synced" if prefix == "anthropic-skills"
               else "other" if prefix
               else "own" if s in own_dirs
               else "builtin" if s in builtin_map
               else "bundled")
        shown = name if key in market or key == "synced" else s
        buckets[key].append(shown)
        hit = s if s in skill_tok else name if name in skill_tok else None
        toks[key][shown] = skill_tok.get(hit)
        matched.add(hit)

    # One entry per source, in display order:
    # (group, label, names, skill dir or None, {name: tokens}).
    plugins = sorted(market, key=lambda src: -len(buckets[src]))
    sources = [("Plugins", label(src), buckets[src], Path(market[src]["path"]) / "skills",
                toks[src]) for src in plugins]
    sources += [("Built-in", "Built-in plugin", buckets["builtin"], None, toks["builtin"]),
                ("Bundled", "Bundled", buckets["bundled"], None, toks["bundled"]),
                ("Synced", "Synced", buckets["synced"], None, toks["synced"]),
                ("Your own", "Your own", buckets["own"], HOME / "skills", toks["own"])]
    if buckets["other"]:
        sources.append(("Other", "Other", buckets["other"], None, toks["other"]))

    # Only you can run: /context lists every skill Claude can use, so a loaded skill missing
    # from it is user-only. Without /context, fall back to the SKILL.md frontmatter.
    if skill_tok:
        uo = [n for *_, names, _, tk in sources for n in names if tk.get(n) is None]
    else:
        uo = [n for _, _, names, d, _ in sources if d for n in names
              if user_only(d / n / "SKILL.md")]
    extra = sorted(set(skill_tok) - matched)  # /context skills that aren't session skills
    total = sum(len(names) for _, _, names, *_ in sources)
    group_total = lambda g: sum(len(n) for grp, _, n, *_ in sources if grp == g)
    group_tok = lambda g: sum(t or 0 for grp, *_, tk in sources if grp == g
                              for t in tk.values())
    fmt_tok = lambda n: (f"{n / 1000:.1f}k" if n >= 1000 else str(n)) if ctx else "?"
    total_a = group_total("Plugins")
    names_of = lambda g: [n for grp, _, ns, *_ in sources if grp == g for n in ns]

    problems = []
    if len(set(skills)) != len(skills):
        problems.append("duplicate skill names")
    if total != len(skills):
        problems.append(f"rows add to {total}, session reported {len(skills)}")

    # ---- Table 1: skills by source
    can_use = total - len(uo) + len(extra)
    print(f"You have {can_use} skills Claude can use ({total} loaded, {len(uo)} only you can "
          f"run" + (f", {len(extra)} more listed by /context" if extra else "") + ").")
    notes = {
        "Plugins": f"{len(market)} marketplace plugins (table 2)",
        "Built-in": ", ".join(names_of("Built-in")) + " (via built-in plugin)",
        "Bundled": "ships with Claude Code, no plugin",
        "Synced": "from your claude.ai account",
        "Your own": ", ".join(names_of("Your own")),
        "Other": ", ".join(names_of("Other")),
    }
    groups = list(dict.fromkeys(g for g, *_ in sources))
    rows = [(g, group_total(g), fmt_tok(group_tok(g)), notes[g] if names_of(g) else "-")
            for g in groups]
    all_tok = sum(group_tok(g) for g in groups)
    summary = {"plugins": len(market), "plugin_skills": total_a, "skills": total,
               "user_only": len(uo), "can_use": can_use, "skill_tokens": fmt_tok(all_tok),
               "ctx_skills": len(skill_tok), "ctx_skill_tokens": ctx_skills}
    rows += [None, ("Total", total, fmt_tok(all_tok), ""),
             ("Only you can run", -len(uo), "", fill(sorted(uo), 38) if uo else "-")]
    if extra:
        rows.append(("Commands /context\nlists as skills", len(extra), "", ", ".join(extra)))
    rows.append(("Claude can use", can_use, "", "should match /context" if skill_tok else ""))
    table("1. Skills by source", ["Source", "Skills", "Tokens", "Notes"], rows,
          ["<", ">", ">", "<"])
    if ctx:
        print(f"Tokens = what each skill adds to every session, from /context. Total "
              f"{fmt_tok(all_tok)}; /context says {ctx_skills or '?'}.")
    else:
        print("Tokens: ? = /context could not be read.")

    # ---- Table 2: all plugins (marketplace + built-in)
    rows = [(short(s), s.split("@")[1], who(s), "on", len(buckets[s])) for s in plugins]
    rows.append(None)
    rows += [(short(p["id"]), "built-in", "Claude Code", "on" if p.get("enabled") else "off",
              sum(1 for v in builtin_map.values() if v == p["id"])) for p in builtins]
    table(f"2. Plugins ({len(market)} marketplace, {len(builtins)} built-in)",
          ["Plugin", "Source", "Enabled by", "Status", "Skills"], rows,
          ["<", "<", "<", "<", ">"])

    print(f"\nCheck: {'OK' if not problems else 'FAILED - ' + '; '.join(problems)}. "
          f"Plugin skills ({total_a}) match /reload-plugins. 'Claude can use' matches\n"
          f"/context in a -p session; your terminal's /reload-skills adds the few skills -p\n"
          f"can't load (table 4 with --detail).")

    if not detail:
        print("Run with --detail for every skill name and what is not counted.")
        return summary

    # ---- Table 3: every skill, by source
    mark = lambda names, tk: [n + ("*" if n in uo else "") +
                              (f" {tk[n]}" if tk.get(n) else "") for n in sorted(names)]
    rows = []
    for _, lbl, names, _, tk in sources:
        rows += [(lbl, len(names), fill(mark(names, tk))), None]
    table(f"3. All {total} skills, with tokens (* = only you can run)",
          ["Source", "#", "Skills"], rows[:-1], ["<", ">", "<"])

    # ---- Table 4: not counted
    docs = documented_bundled_skills() or []
    bundled = buckets["bundled"]
    unseen = sorted(set(docs) - set(bundled))
    rest = sorted(c for c in init.get("slash_commands", [])
                  if c not in skill_set and c not in docs)
    note = "in docs, not loaded headless" if docs else f"docs not reachable ({DOCS_URL})"
    rows = [("Bundled skills", len(unseen), fill(unseen) + f"\n({note}: terminal-only"
             "\ntool, or feature-gated and off for you)"), None,
            ("Slash commands", len(rest), fill(rest) + "\n(not skills)")]
    table("4. Not counted in the total", ["Group", "#", "Names"], rows, ["<", ">", "<"])

    sets = [skill_set, set(unseen), set(rest)]
    clash = any(sets[i] & sets[j] for i in range(3) for j in range(i + 1, 3))
    print(f"\nDetail check: {'FAILED' if clash else 'OK'}. Each skill appears once in table 3; "
          f"table 4 overlaps with nothing.")

    return summary


# ======================================================================================
# AGENTS
# ======================================================================================
# Claude agents: every subagent Claude Code can hand work to, and where it comes from.
#
# Usage:
#   python3 claude_census.py agents
#
# Agents (subagents) are helpers Claude starts for a focused job, such as searching a
# codebase or planning, each with its own context.
#
# Sources:
#   - Agents a session loads: the `system/init` event of a headless `claude -p` session
#     (killed before the model replies).
#   - Built-in agents: the "Built-in subagents" section of
#     https://code.claude.com/docs/en/sub-agents.md (fills in ones headless mode leaves
#     out, such as claude-code-guide).
#   - Your own: ~/.claude/agents/*.md. Project: ./.claude/agents/*.md.
#   - Plugin agents: each loaded plugin's agents/*.md.
#
# The total should match the agents count of `/reload-plugins`, which includes built-ins.

LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def frontmatter(md):
    """{key: value} from a markdown file's YAML frontmatter (simple one-line values)."""
    try:
        text = md.read_text(errors="replace")
    except OSError:
        return {}
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    return dict(re.findall(r"^([A-Za-z_-]+):\s*(.*)$", m.group(1), re.M)) if m else {}


def agent_files(folder):
    """{name: description} for agent definition files in a folder."""
    out = {}
    for md in sorted(Path(folder).glob("*.md")):
        fm = frontmatter(md)
        if fm.get("name"):
            out[fm["name"].strip("'\"")] = fm.get("description", "").strip("'\"")
    return out


def documented_builtins():
    """{name: what it's for} from the docs' built-in subagents section, or {}."""
    text = fetch_docs("sub-agents.md") or ""
    start = text.find("## Built-in subagents")
    if start < 0:
        return {}
    section = text[start:text.find("\n## ", start + 5)]
    out = {}
    for name, desc in re.findall(r"> \[tab\] (.+)\n>\n> (.+)", section):
        if name != "Other":
            out[name.lower()] = LINK.sub(r"\1", desc)
    for name, _model, when in re.findall(r"> \|\s*([a-z][a-z-]+)\s*\|([^|]*)\|\s*([^|]+?)\s*\|", section):
        out[name] = LINK.sub(r"\1", when).replace("`", "")
    return out


def report_agents():
    init = session_init()
    loaded = init.get("agents", [])
    plugins = {p["name"]: Path(p.get("path") or "") for p in init.get("plugins", [])
               if not p.get("source", "").endswith("@builtin")}
    docs = documented_builtins()
    mine = agent_files(HOME / "agents")
    project = agent_files(Path.cwd() / ".claude/agents") if Path.cwd() != Path.home() else {}
    from_plugins = {f"{name}:{a}": d for name, root in plugins.items()
                    for a, d in agent_files(root / "agents").items()}

    # One entry per agent name: (source, description)
    agents = {}
    for name, desc in from_plugins.items():
        agents[name] = ("plugin", desc)
    for name, desc in mine.items():
        agents[name] = ("yours", desc)
    for name, desc in project.items():
        agents[name] = ("project", desc)
    lower = {a.lower(): a for a in loaded}
    for name in set(docs) | {a.lower() for a in loaded if a not in agents}:
        shown = lower.get(name, name)
        if shown not in agents:
            agents[shown] = ("built-in", docs.get(name, "(not in the docs)"))

    counts = {}
    for src, _ in agents.values():
        counts[src] = counts.get(src, 0) + 1
    print(f"{len(agents)} agents: " + ", ".join(f"{n} {s}" for s, n in counts.items()) + ".")

    order = {"built-in": 0, "plugin": 1, "yours": 2, "project": 3}
    rows = [(s, counts.get(s, 0)) for s in order] + [None, ("Total", len(agents))]
    table("1. Agents by source (total should match /reload-plugins)", ["Source", "Agents"],
          rows, ["<", ">"])

    rows = [(name, src, "yes" if name in loaded else "no", wrap(desc, 60))
            for name, (src, desc) in sorted(agents.items(),
                                            key=lambda kv: (order[kv[1][0]], kv[0].lower()))]
    table("2. Every agent", ["Agent", "Source", "Loaded headless", "What it's for"], rows)
    missing = [r[0] for r in rows if r[2] == "no"]
    if missing:
        print(f"\nNot loaded headless: {', '.join(missing)} (listed in the docs; available "
              "in the terminal).")

    return {"agents": len(agents), "not_headless": len(missing)}


# ======================================================================================
# HOOKS
# ======================================================================================
# Claude hooks: every hook Claude Code runs, where it comes from, and how fast it is.
#
# Usage:
#   python3 claude_census.py hooks            hooks by source, and speed per event
#   python3 claude_census.py --detail hooks   adds every hook with its matcher and command
#
# Hooks are scripts Claude Code runs automatically on events (session start, before or
# after a tool call, when you send a prompt, ...).
#
# Sources:
#   - Loaded plugins: the `system/init` event of a headless `claude -p` session (killed
#     before the model replies), then each plugin's hooks/hooks.json and the `hooks` key
#     of its .claude-plugin/plugin.json.
#   - Settings files: the `hooks` key of yours, project, local, org and managed settings.
#   - Speed: hook runs recorded in your ~50 most recent session transcripts. Runs whose
#     output was empty are never recorded, so silent hooks show no timing.
#
# Built-in plugins (privacy, telemetry, ...) live inside Claude Code; any hooks they add
# cannot be read here. The plugins total should match `/reload-plugins`.

TRANSCRIPTS = 50


def hook_rows(source, hooks, root=None):
    """Flatten a hooks block {event: [{matcher, hooks: [...]}]} into one row per hook."""
    rows = []
    for event, groups in (hooks or {}).items():
        for group in groups or []:
            for h in group.get("hooks", []):
                what = h.get("command") or h.get("url") or h.get("prompt") or "?"
                if root:
                    what = what.replace(str(root), "${CLAUDE_PLUGIN_ROOT}")
                rows.append({"source": source, "event": event,
                             "matcher": group.get("matcher") or "*",
                             "type": h.get("type", "command"), "runs": what,
                             "timeout": h.get("timeout"), "async": bool(h.get("async"))})
    return rows


def plugin_hooks(plugin):
    """Hooks a loaded plugin declares, from hooks/hooks.json and plugin.json."""
    root = Path(plugin.get("path") or "")
    if not root.is_dir():
        return []
    blocks = [load_json(root / "hooks/hooks.json").get("hooks")]
    declared = load_json(root / ".claude-plugin/plugin.json").get("hooks")
    if isinstance(declared, dict):
        blocks.append(declared.get("hooks", declared))
    elif isinstance(declared, str):
        blocks.append(load_json(root / declared).get("hooks"))
    return [r for b in blocks for r in hook_rows(plugin["name"], b, root)]


def hook_timings():
    """{(event, trigger): [durations ms], ...}, timeouts, and the transcript date range."""
    files, span = recent_transcripts(TRANSCRIPTS)
    runs, timeouts = {}, {}
    for f in files:
        try:
            lines = f.read_text(errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if '"hook_' not in line:
                continue
            try:
                a = json.loads(line).get("attachment") or {}
            except ValueError:
                continue
            if not str(a.get("type", "")).startswith("hook_") or a.get("durationMs") is None:
                continue
            name = str(a.get("hookName") or a.get("hookEvent") or "?")
            event, _, trigger = name.partition(":")
            key = (event, trigger or "*")
            runs.setdefault(key, []).append(a["durationMs"])
            if a.get("timedOut"):
                timeouts[key] = timeouts.get(key, 0) + 1
    return runs, timeouts, span


def secs(ms):
    return f"{ms / 1000:.1f}s" if ms >= 1000 else f"{ms:.0f}ms"


def report_hooks():
    detail = "--detail" in sys.argv[1:]
    init = session_init()

    plugins = [p for p in init.get("plugins", []) if not p.get("source", "").endswith("@builtin")]
    hooks = [r for p in plugins for r in plugin_hooks(p)]
    from_plugins = len(hooks)
    for label, path in SETTINGS_SOURCES:
        hooks += hook_rows(label, load_json(path).get("hooks"))

    # ---- Table 1: hooks by source
    by_source = {}
    for h in hooks:
        by_source.setdefault(h["source"], []).append(h)
    plugin_names = {p["name"] for p in plugins}
    print(f"{len(hooks)} hooks: {from_plugins} from plugins, "
          f"{len(hooks) - from_plugins} from settings files.")
    rows = [(src, "plugin" if src in plugin_names else "settings", len(hs),
             wrap(", ".join(sorted({h["event"] for h in hs})), 50))
            for src, hs in sorted(by_source.items(), key=lambda kv: -len(kv[1]))]
    silent = sorted(plugin_names - set(by_source))
    if silent:
        rows.append(None)
        rows.append((wrap(", ".join(silent), 30), "plugin", 0, "-"))
    rows += [None, ("Total", "", len(hooks), f"{from_plugins} from plugins (should match "
                                             "/reload-plugins)")]
    table("1. Hooks by source", ["Source", "Kind", "Hooks", "Events"], rows,
          ["<", "<", ">", "<"])

    # ---- Table 2: every hook (detail only)
    if detail:
        rows = []
        for h in sorted(hooks, key=lambda h: (h["source"], h["event"], h["matcher"])):
            flags = ", ".join(x for x in [f"timeout {h['timeout']}s" if h["timeout"] else "",
                                          "background" if h["async"] else ""] if x) or "-"
            runs = wrap(f"[{h['type']}] {h['runs']}", 56).split("\n")
            runs = "\n".join(runs[:3] + (["… (long command, see the plugin's hooks file)"]
                                         if len(runs) > 3 else []))
            rows.append((h["source"], h["event"], wrap(h["matcher"], 24), runs, flags))
        table("2. Every hook", ["Source", "Event", "Matcher", "Runs", "Options"], rows)

    # ---- Table 3: speed
    runs, timeouts, span = hook_timings()
    n = "3" if detail else "2"
    if not runs:
        print(f"\n{n}. Speed: no hook runs recorded in your recent transcripts.")
    else:
        slow = lambda ev, ms: ms > (10000 if ev in ("SessionStart", "Stop") else 2000)
        rows = []
        for (ev, trig), ds in sorted(runs.items(), key=lambda kv: -statistics.median(kv[1])):
            med = statistics.median(ds)
            rows.append((ev, wrap(trig, 40), len(ds), secs(med), secs(max(ds)),
                         timeouts.get((ev, trig), 0), "SLOW" if slow(ev, med) else "ok"))
        table(f"{n}. Speed, from your last {span[0]} sessions ({span[1]} to {span[2]})",
              ["Event", "Trigger", "Runs", "Typical", "Worst", "Timed out", "Verdict"], rows,
              ["<", "<", ">", ">", ">", ">", "<"])
        print("\nSLOW = typical run over 2s (10s for SessionStart and Stop). Hooks whose "
              "output\nis empty are never recorded, so they don't appear here.")
    if not detail:
        print("Run with --detail to see every hook's matcher and command.")

    return {"plugin_hooks": from_plugins, "hooks": len(hooks)}


# ======================================================================================
# MCP
# ======================================================================================
# Claude MCP: every MCP server and LSP server Claude Code connects to, where each comes
# from, its status, and how much you use it.
#
# Usage:
#   python3 claude_census.py mcp
#
# MCP servers are connections to external tools (Slack, a database, a browser...). LSP
# servers are code-intelligence backends that plugins can add.
#
# Sources:
#   - Servers and their status: the `system/init` event of a headless `claude -p` session
#     (killed before the model replies), run from the current folder.
#   - Turned off here: `disabledMcpServers` for the current folder in ~/.claude.json
#     (or $CLAUDE_CONFIG_DIR/.claude.json if that is set).
#     Turning a server off with /mcp applies to one folder (project) at a time.
#   - Use: MCP tool calls in your ~50 most recent session transcripts, all projects.
#   - Tools and tokens: `/context` run headless (no model turn, no cost). The script waits for
#     servers to connect first (MCP_CONNECTION_NONBLOCKING=0), as a terminal session does.
#   - LSP servers: each loaded plugin's .lsp.json or the `lspServers` key of its plugin.json.
#
# No server commands, URLs, environment values or headers are printed: they can hold
# secrets. The plugins count should match "plugin MCP server(s)" in `/reload-plugins`.

SOURCES = {"plugin": "Plugins", "dynamic": "Claude Code (e.g. Chrome)", "user": "Yours (~/.claude.json)", "local": "This folder only",
           "project": "Project (.mcp.json)", "claudeai": "claude.ai connectors",
           "managed": "Managed by your org", "terminal": "Terminal only (not measured)"}
STATUS = {"connected": "connected", "needs-auth": "needs sign-in", "pending": "not checked*",
          "failed": "failed", "disabled": "off"}


def normalize(name):
    """The server name as it appears in tool names: mcp__<normalized>__<tool>."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def usage():
    """{normalized server: (calls, last used timestamp)} from recent transcripts."""
    files, span = recent_transcripts()
    calls = {}
    for f in files:
        mtime = f.stat().st_mtime
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for server in re.findall(r'"type":\s*"tool_use"[^{}]*?"name":\s*"mcp__(.+?)__', text):
            n, last = calls.get(server, (0, 0))
            calls[server] = (n + 1, max(last, mtime))
    return calls, span


def lsp_servers(plugins):
    """[(plugin, server name)] for LSP servers that loaded plugins declare."""
    out = []
    for p in plugins:
        root = Path(p.get("path") or "")
        declared = load_json(root / ".lsp.json") or \
            load_json(root / ".claude-plugin/plugin.json").get("lspServers") or {}
        if isinstance(declared, str):
            declared = load_json(root / declared)
        out += [(p["name"], name) for name in declared] if isinstance(declared, dict) else []
    return out


def report_mcp():
    init = session_init()
    servers = init.get("mcp_servers", [])
    here = load_json(CLAUDE_JSON).get("projects", {}).get(str(Path.cwd()), {})
    off_here = set(here.get("disabledMcpServers") or [])
    calls, span = usage()
    measured = {}  # normalized server -> (tools, tokens)
    for r in context_usage().get("MCP Tools", []):
        if len(r) >= 3:
            n, t = measured.get(r[1], (0, 0))
            measured[r[1]] = (n + 1, t + tokens(r[2]))
    fmt_tok = lambda n: f"{n / 1000:.1f}k" if n >= 1000 else str(n)

    rows_all, by_source = [], {}
    for s in servers:
        name, src = s["name"], s.get("source", "?")
        status = "off here" if name in off_here else STATUS.get(s.get("status"), s.get("status"))
        n, last = calls.get(normalize(name), (0, 0))
        tools, tok = measured.get(normalize(name), (None, None))
        rows_all.append((src, name, status, n, last, tools, tok))
        by_source.setdefault(src, []).append((status, n, tok))

    if artifacts_on():  # on for you, but headless sessions never load it
        rows_all.append(("terminal", "Artifacts (claude.ai pages)", "terminal only", 0, 0, None, None))
        by_source.setdefault("terminal", []).append(("terminal only", 0, None))
    used = sum(1 for r in rows_all if r[3])
    print(f"{len(rows_all)} MCP servers: " + ", ".join(
        f"{SOURCES.get(k, k).split(' (')[0]} {len(v)}" for k, v in by_source.items())
        + f". {used} used in your last {span[0] if span else 0} sessions.")

    # ---- Table 1: by source
    rows = []
    for src, items in by_source.items():
        count = lambda st: sum(1 for s, *_ in items if s == st)
        rows.append([SOURCES.get(src, src), len(items), count("connected"),
                     count("needs sign-in"), count("off here"),
                     sum(1 for _, n, _ in items if n), sum(t or 0 for *_, t in items)])
    all_tok = sum(r[6] for r in rows)
    rows = [r[:6] + [fmt_tok(r[6]) if r[6] else "-"] for r in rows]
    rows += [None, ("Total", len(rows_all), sum(r[2] for r in rows), sum(r[3] for r in rows),
                    sum(r[4] for r in rows), used, fmt_tok(all_tok))]
    table("1. MCP servers by source", ["Source", "Servers", "Connected", "Needs sign-in",
                                       "Off here", "Used recently", "Tokens"], rows,
          ["<", ">", ">", ">", ">", ">", ">"])
    print(f"Plugins row should match \"plugin MCP server\" in /reload-plugins "
          f"({len(by_source.get('plugin', []))}).")

    # ---- Table 2: every server
    order = list(SOURCES)
    rows = [(wrap(name, 44), SOURCES.get(src, src).split(" (")[0], status, tools or "-",
             fmt_tok(tok) if tok else "-", n or "-",
             time.strftime("%d %b", time.localtime(last)) if last else "-")
            for src, name, status, n, last, tools, tok in sorted(
                rows_all, key=lambda r: (order.index(r[0]) if r[0] in order else 99, -r[3],
                                         r[1].lower()))]
    when = f"last {span[0]} sessions, {span[1]} to {span[2]}" if span else "no transcripts"
    table(f"2. Every MCP server (calls from your {when})",
          ["Server", "Source", "Status", "Tools", "Tokens", "Calls", "Last used"], rows,
          ["<", "<", "<", ">", ">", ">", "<"])
    print("'off here' = turned off with /mcp for this folder only; it may be on elsewhere.\n"
          "Tokens = size of the server's tool definitions, from /context. Most tools are\n"
          "deferred: they cost tokens only once Claude loads them. '-' = not connected.")
    if artifacts_on():
        print("'terminal only' = artifacts are on for you, but sessions started with -p never\n"
              "load them (docs: artifacts, Availability), so their tokens aren't counted here;\n"
              "see /context in your terminal.")
    if any(r[2] == STATUS["pending"] for r in rows_all):
        print("'not checked*' = still connecting after the wait (MCP_CONNECT_TIMEOUT_MS); "
              "these\nconnect normally in a real session.")

    # ---- Table 3: LSP servers
    plugins = [p for p in init.get("plugins", []) if not p.get("source", "").endswith("@builtin")]
    lsp = lsp_servers(plugins)
    if lsp:
        table("3. LSP servers", ["Plugin", "Server"], lsp)
    else:
        print(f"\n3. LSP servers: none (checked {len(plugins)} plugins; should match "
              "/reload-plugins).")

    return {"plugin_mcp": len(by_source.get("plugin", [])), "mcp": len(rows_all),
            "mcp_tokens": fmt_tok(all_tok), "lsp": len(lsp)}


# ======================================================================================
# ENV
# ======================================================================================
# Claude env: the environment variables Claude Code gets, their values, where each is
# set, and what it does.
#
# Usage:
#   python3 claude_census.py env
#
# Values are printed in full, including tokens and auth headers: don't paste the
# output anywhere public.
#
# Sources:
#   - The `env` block of each settings file, lowest to highest priority:
#     user (~/.claude/settings.json), project (./.claude/settings.json),
#     local (./.claude/settings.local.json), org (~/.claude/remote-settings.json),
#     managed (managed-settings.json). Where a key is set twice, the later one wins.
#   - Your shell: any documented Claude Code variable present in the environment.
#   - What each one does: https://code.claude.com/docs/en/env-vars.md (optional).

def documented_vars():
    """{name: first sentence of its description} from the docs, or {} if unreachable."""
    text = fetch_docs("env-vars.md") or ""
    out = {}
    for line in text.splitlines():
        m = re.match(r"\|\s*`([A-Z][A-Z0-9_]+)`\s*\|\s*(.+?)\s*\|\s*$", line)
        if m:
            desc = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", m.group(2)).replace("`", "")
            out[m.group(1)] = re.split(r"(?<=\.)\s", desc, maxsplit=1)[0]
    return out


def report_env():
    docs = documented_vars()
    fallback = lambda k: ("Standard OpenTelemetry setting (see the monitoring docs)."
                          if k.startswith("OTEL_") else "(not in the docs)")
    what = lambda k: wrap(docs.get(k) or (fallback(k) if docs else "(docs not reachable)"))

    # key -> [(label, value)] in priority order; the last entry wins
    found = {}
    for label, path in SETTINGS_SOURCES:
        for k, v in (load_json(path).get("env") or {}).items():
            found.setdefault(k, []).append((label, v))
    shell = {k: v for k, v in os.environ.items() if k in docs and k not in found}

    print(f"{len(found) + len(shell)} env vars set for Claude Code: {len(found)} in settings "
          f"files, {len(shell)} in your shell. Values are shown in full, secrets included.")

    rows = []
    for k in sorted(found):
        setters = found[k]
        by = setters[-1][0] + (f" (overrides {', '.join(s for s, _ in setters[:-1])})"
                               if len(setters) > 1 else "")
        rows.append((k, wrap(str(setters[-1][1]), 40), by, what(k)))
    if rows:
        table("1. Set in settings files", ["Variable", "Value", "Set by", "What it does"], rows)
    else:
        print("\n1. Set in settings files: none")

    rows = [(k, wrap(str(v), 40), what(k)) for k, v in sorted(shell.items())]
    if rows:
        table("2. Set in your shell (Claude Code variables only)",
              ["Variable", "Value", "What it does"], rows)
    else:
        print("\n2. Set in your shell: none")
    if os.environ.get("CLAUDECODE"):
        print("\nNote: run from inside Claude Code, so some shell variables above were set "
              "by Claude Code itself.")
    print(f"\n{len(docs)} variables are documented in all: {DOCS}env-vars")

    return {"env": len(found) + len(shell)}





# ==========================================================================================
# CENSUS: summary first, then the reports
# ==========================================================================================

REPORTS = {"skills": ("Skills", report_skills), "agents": ("Agents", report_agents),
           "hooks": ("Hooks", report_hooks), "mcp": ("MCP and LSP servers", report_mcp),
           "env": ("Environment variables", report_env)}


def summary(s):
    """Each headline count next to the /reload-plugins or /context figure it should match."""
    cat = {r[0]: r[1] for r in context_usage().get("Estimated usage by category", []) if r}
    ctx_mcp = tokens(cat.get("MCP tools")) + tokens(cat.get("MCP tools (deferred)"))
    fmt = lambda n: f"{n / 1000:.1f}k" if n >= 1000 else str(n)
    rows = [
        ("Plugins (marketplace)", s["plugins"], "/reload-plugins: plugins", ""),
        ("Plugin skills", s["plugin_skills"], "/reload-plugins: skills",
         "includes skills only you can run"),
        ("Agents", s["agents"], "/reload-plugins: agents",
         f"{s['not_headless']} not loaded by -p" if s["not_headless"] else ""),
        ("Plugin hooks", s["plugin_hooks"], "/reload-plugins: hooks",
         f"+{s['hooks'] - s['plugin_hooks']} from settings files"),
        ("Plugin MCP servers", s["plugin_mcp"], "/reload-plugins: MCP servers", ""),
        ("Plugin LSP servers", s["lsp"], "/reload-plugins: LSP servers", ""),
        None,
        ("Skills Claude can use", s["can_use"], f"/context in -p: {s['ctx_skills']}",
         f"{s['skills']} loaded, {s['user_only']} only you can run; terminal\n"
         "/reload-skills adds a few -p can't load"),
        ("Skill tokens", s["skill_tokens"], f"/context: {s['ctx_skill_tokens'] or '?'}", ""),
        ("MCP servers", s["mcp"], "/mcp", "incl. not signed in and off here"),
        ("MCP tool tokens", s["mcp_tokens"], f"/context in -p: {fmt(ctx_mcp)}",
         "terminal adds artifacts (-p can't load them)"),
        None,
        ("Env variables", s["env"], "-", "settings files and shell"),
    ]
    table("Summary: each count next to what it should match",
          ["What", "Script", "Should match", "Notes"], rows, ["<", ">", "<", "<"])


def main():
    picked = [a for a in sys.argv[1:] if not a.startswith("-")]
    unknown = [a for a in picked if a not in REPORTS]
    if unknown:
        raise SystemExit(f"Unknown report: {', '.join(unknown)}. Pick from: {', '.join(REPORTS)}.")
    out, s = [], {}
    for key in picked or REPORTS:  # run each report, keeping its output for after the summary
        title, report = REPORTS[key]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            s.update(report() or {})
        out.append((title, buf.getvalue()))
    if not picked:
        summary(s)
    for title, text in out:
        print(f"\n\n{'═' * 80}\n{title.upper()}\n{'═' * 80}\n{text.rstrip()}")


if __name__ == "__main__":
    main()
