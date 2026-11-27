#!/usr/bin/env python3
"""
Snitch CLI — scan a path for committed secrets from the terminal or in CI.

    python cli.py scan .
    python cli.py scan . --git-history
    python cli.py scan . --format sarif --output snitch.sarif
    python cli.py scan . --fail-on high          # non-zero exit for CI
    python cli.py patterns

Exit codes:
    0  clean, or nothing at or above --fail-on
    1  findings at or above the --fail-on threshold
    2  the scan could not run
"""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from engine import build_report, scan_directory, scan_file          # noqa: E402
from engine.exporters import risk_score, to_csv, to_markdown, to_sarif  # noqa: E402
from engine.git_scanner import GIT_AVAILABLE, scan_git_history      # noqa: E402
from engine.patterns import PATTERNS                                # noqa: E402

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


# ── terminal colour ──────────────────────────────────────────────────────────

def _colour_enabled(flag: str) -> bool:
    if flag == "never":
        return False
    if flag == "always":
        return True
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


class C:
    """Filled in by _init_colour(); every attribute is '' when colour is off."""
    RESET = BOLD = DIM = RED = YELLOW = ORANGE = BLUE = GREEN = GREY = ""


def _init_colour(enabled: bool) -> None:
    if not enabled:
        return
    C.RESET, C.BOLD, C.DIM = "\033[0m", "\033[1m", "\033[2m"
    C.RED, C.ORANGE, C.YELLOW = "\033[38;5;203m", "\033[38;5;215m", "\033[38;5;186m"
    C.BLUE, C.GREEN, C.GREY = "\033[38;5;110m", "\033[38;5;114m", "\033[38;5;245m"


def _sev_colour(sev: str) -> str:
    return {"CRITICAL": C.RED, "HIGH": C.ORANGE, "MEDIUM": C.YELLOW, "LOW": C.BLUE}.get(sev, "")


# ── scanning ─────────────────────────────────────────────────────────────────

def _progress(quiet: bool):
    if quiet or not sys.stderr.isatty():
        return None
    state = {"n": 0}

    def cb(**kw):
        done, total = kw.get("files_done"), kw.get("files_total")
        if not total:
            return
        state["n"] += 1
        if state["n"] % 25 and done != total:
            return
        pct = int(done / total * 100)
        print(f"\r  scanning {done}/{total} files ({pct}%)", end="", file=sys.stderr, flush=True)
        if done == total:
            print("\r" + " " * 48 + "\r", end="", file=sys.stderr, flush=True)

    return cb


def run_scan(target: Path, include_git: bool, quiet: bool) -> dict:
    if target.is_file():
        findings = scan_file(target, target.parent)
        report = build_report(
            findings=findings, files_scanned=1, files_skipped=0,
            files_total=1, bytes_scanned=target.stat().st_size, source=str(target),
        )
    else:
        report = scan_directory(target, progress_callback=_progress(quiet))

    report["git_history_scanned"] = False
    if include_git:
        if not GIT_AVAILABLE:
            print(f"{C.YELLOW}GitPython is not installed, skipping history scan.{C.RESET}",
                  file=sys.stderr)
        elif not (target / ".git").exists():
            print(f"{C.YELLOW}{target} is not a git repository, skipping history scan.{C.RESET}",
                  file=sys.stderr)
        else:
            seen = {f.get("fingerprint") for f in report.get("findings", [])}
            extra = scan_git_history(target, already_found_fingerprints=seen)
            if extra:
                merged = build_report(
                    findings=report["findings"] + extra,
                    files_scanned=report["stats"]["files_scanned"],
                    files_skipped=report["stats"]["files_skipped"],
                    files_total=report["stats"].get("files_total", 0),
                    bytes_scanned=report["stats"].get("bytes_scanned", 0),
                    source=report["source"],
                )
                merged["git_history_scanned"] = True
                return merged
            report["git_history_scanned"] = True
    return report


# ── output ───────────────────────────────────────────────────────────────────

def render_text(report: dict, show_all: bool) -> str:
    s = report.get("summary") or {}
    findings = report.get("findings") or []
    st = report.get("stats") or {}
    out: list[str] = []

    out.append("")
    out.append(f"  {C.BOLD}Snitch{C.RESET} {C.GREY}·{C.RESET} {report.get('source', '')}")
    out.append(f"  {C.GREY}{st.get('files_scanned', 0)} files scanned, "
               f"{st.get('files_skipped', 0)} skipped"
               f"{', git history included' if report.get('git_history_scanned') else ''}{C.RESET}")
    out.append("")

    if not findings:
        out.append(f"  {C.GREEN}No secrets found.{C.RESET}")
        out.append("")
        return "\n".join(out)

    shown = findings if show_all else findings[:40]
    for f in shown:
        sev = str(f.get("severity", "LOW")).upper()
        col = _sev_colour(sev)
        loc = f"{f.get('file')}" + (f":{f['line']}" if f.get("line") else "")
        ent = (f.get("entropy") or {}).get("score")
        ent_txt = f"H {float(ent):.2f}" if isinstance(ent, (int, float)) else ""
        tags = " ".join(filter(None, [
            "git-history" if f.get("in_git_history") else "",
            "in-comment" if f.get("in_comment") else "",
        ]))
        out.append(f"  {col}{C.BOLD}{sev:<8}{C.RESET} {f.get('name', '')}")
        out.append(f"           {C.GREY}{loc}{C.RESET}  {C.DIM}{ent_txt} {tags}{C.RESET}")
        out.append(f"           {C.DIM}{f.get('redacted_value', '')}{C.RESET}")
        out.append("")

    if len(findings) > len(shown):
        out.append(f"  {C.GREY}... and {len(findings) - len(shown)} more. "
                   f"Use --all to list every finding.{C.RESET}")
        out.append("")

    parts = []
    for name, key in (("critical", "critical"), ("high", "high"),
                      ("medium", "medium"), ("low", "low")):
        n = s.get(key, 0)
        if n:
            parts.append(f"{_sev_colour(name.upper())}{n} {name}{C.RESET}")
    out.append(f"  {C.BOLD}{s.get('total', 0)} findings{C.RESET}  "
               + C.GREY + " · " + C.RESET + (" · ".join(parts) if parts else ""))
    out.append(f"  {C.BOLD}Risk score {risk_score(s)}/100{C.RESET}")
    out.append("")
    return "\n".join(out)


def worst_rank(report: dict) -> int:
    return min((SEV_RANK.get(str(f.get("severity", "")).upper(), 9)
                for f in report.get("findings") or []), default=9)


# ── commands ─────────────────────────────────────────────────────────────────

def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"{C.RED}Path not found:{C.RESET} {target}", file=sys.stderr)
        return 2

    try:
        report = run_scan(target, args.git_history, args.quiet)
    except Exception as exc:
        print(f"{C.RED}Scan failed:{C.RESET} {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        text = json.dumps(report, indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        text = json.dumps(to_sarif(report), indent=2, ensure_ascii=False)
    elif args.format == "md":
        text = to_markdown(report)
    elif args.format == "csv":
        text = to_csv(report)
    else:
        text = render_text(report, args.all)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        if not args.quiet:
            print(f"{C.GREEN}Wrote {args.format} report to {args.output}{C.RESET}", file=sys.stderr)
    else:
        print(text)

    if args.fail_on == "none":
        return 0
    return 1 if worst_rank(report) <= SEV_RANK[args.fail_on.upper()] else 0


def cmd_patterns(args: argparse.Namespace) -> int:
    by_cat: dict[str, list] = {}
    for p in PATTERNS:
        by_cat.setdefault(p["category"], []).append(p)

    if args.format == "json":
        print(json.dumps(
            [{"id": p["id"], "name": p["name"], "category": p["category"],
              "severity": p["severity"]} for p in PATTERNS], indent=2))
        return 0

    print(f"\n  {C.BOLD}{len(PATTERNS)} detection patterns"
          f"{C.RESET} across {len(by_cat)} categories\n")
    for cat in sorted(by_cat, key=lambda c: -len(by_cat[c])):
        print(f"  {C.BOLD}{cat}{C.RESET} {C.GREY}({len(by_cat[cat])}){C.RESET}")
        for p in sorted(by_cat[cat], key=lambda x: SEV_RANK.get(x["severity"], 9)):
            col = _sev_colour(p["severity"])
            print(f"    {col}{p['severity']:<8}{C.RESET} {p['name']} "
                  f"{C.DIM}{p['id']}{C.RESET}")
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="snitch", description="Scan a codebase for committed secrets.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a file or directory")
    scan.add_argument("path", help="file or directory to scan")
    scan.add_argument("--format", choices=["text", "json", "sarif", "md", "csv"],
                      default="text", help="output format (default: text)")
    scan.add_argument("--output", "-o", metavar="FILE", help="write to a file instead of stdout")
    scan.add_argument("--fail-on", choices=SEVERITIES + ["none"], default="none",
                      metavar="LEVEL",
                      help="exit 1 if a finding at or above this severity exists "
                           "(critical|high|medium|low|none, default: none)")
    scan.add_argument("--git-history", action="store_true",
                      help="also walk commit history for removed secrets")
    scan.add_argument("--all", action="store_true", help="list every finding, not just the first 40")
    scan.add_argument("--quiet", "-q", action="store_true", help="suppress progress output")
    scan.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    scan.set_defaults(func=cmd_scan)

    pats = sub.add_parser("patterns", help="list what Snitch can detect")
    pats.add_argument("--format", choices=["text", "json"], default="text")
    pats.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    pats.set_defaults(func=cmd_patterns)

    args = parser.parse_args(argv)
    _init_colour(_colour_enabled(getattr(args, "color", "auto")))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
