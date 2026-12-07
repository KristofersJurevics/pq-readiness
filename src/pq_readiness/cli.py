"""Command line entry point: `pq-readiness domain …` and `pq-readiness repo …`.

Exit codes for `domain`: 0 all domains ready · 1 at least one partly ready or not ready · 3 at least one domain
could not be checked · 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from . import __version__, agility, baseline, joint, plan
from .cbom import build_cbom
from .deadlines import upcoming_for_algorithm, upcoming_for_key
from .keys import LEAK_FIX, find_keys
from .libraries import find_libraries
from .output import ENV_FOLDER, target
from .report import Assessment, Verdict, assess, failed, render_markdown, render_repo_markdown, render_terminal, worst
from .rules import load_rules
from .runtimes import find_runtimes
from .sarif import build_sarif
from .scanner import URGENCY_LABEL, rank, scan
from .tls import ProbeError, probe

EXIT_CODES = {
    Verdict.READY: 0,
    Verdict.ACTION_NEEDED: 1,
    Verdict.PARTLY_READY: 1,
    Verdict.NOT_READY: 1,
    Verdict.ERROR: 3,
}


def _exclude_glob(value: str) -> str:
    if not value:
        raise argparse.ArgumentTypeError("exclude pattern must not be empty")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq-readiness",
        description="Check domains and codebases for post-quantum readiness.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    domain = commands.add_parser("domain", help="check the TLS key exchange and certificates of one or more domains")
    domain.add_argument("hosts", nargs="*", metavar="HOST", help="domain name, optionally with :port")
    domain.add_argument(
        "--hosts-file",
        type=Path,
        metavar="FILE",
        help="also check the domains in FILE: one per line, blank lines and # comments ignored",
    )
    _outputs(domain)
    domain.add_argument(
        "--horizon",
        type=int,
        default=365,
        metavar="DAYS",
        help="a deadline within this many days turns 'ready' into 'ready, action needed' (default: 365)",
    )

    repo = commands.add_parser("repo", help="find cryptography and crypto libraries in a codebase")
    repo.add_argument("path", nargs="?", default=".", type=Path, help="folder to scan (default: current folder)")
    repo.add_argument("--rules", type=Path, action="append", default=[], metavar="FILE", help="extra rule file")
    repo.add_argument(
        "--exclude",
        type=_exclude_glob,
        action="append",
        default=[],
        metavar="GLOB",
        help="skip matching paths relative to the scanned folder (repeatable)",
    )
    _outputs(repo)
    repo.add_argument(
        "--sarif", nargs="?", const="", metavar="FILE", help="also write SARIF 2.1.0 for GitHub code scanning"
    )
    repo.add_argument(
        "--baseline", type=Path, metavar="FILE", help="only fail on findings that are not in this baseline"
    )
    repo.add_argument("--plan", nargs="?", const="", metavar="FILE", help="also write a migration plan made by an LLM")
    repo.add_argument("--write-baseline", type=Path, metavar="FILE", help="accept all current findings into a baseline")
    return parser


def _outputs(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--out",
        type=Path,
        metavar="DIR",
        help=f"folder for generated files (default: ${ENV_FOLDER}/YYYY-MM-DD if set, otherwise reports)",
    )
    command.add_argument("--markdown", metavar="FILE", help="where to write the Markdown report (default: in --out)")
    command.add_argument("--cbom", nargs="?", const="", metavar="FILE", help="also write a CycloneDX 1.6 CBOM")
    command.add_argument(
        "--json", nargs="?", const="", metavar="FILE", help="also write JSON for stackexpiry's joint report"
    )


PARALLEL_PROBES = 8


def assess_domains(hosts: Sequence[str], horizon: int = 365) -> list[Assessment]:
    """One assessment per host, in the given order; a few handshakes run at the same time."""

    def one(host: str) -> Assessment:
        try:
            return assess(probe(host), horizon=horizon)
        except ProbeError as error:
            return failed(host, str(error))

    with ThreadPoolExecutor(max_workers=max(1, min(PARALLEL_PROBES, len(hosts)))) as pool:
        return list(pool.map(one, hosts))


def read_hosts(path: Path) -> list[str]:
    """Hosts from a file: one per line, without blank lines and `#` comments."""
    lines = (line.split("#", 1)[0].strip() for line in path.read_text().splitlines())
    return [line for line in lines if line]


def write(path: Path, text: str, label: str) -> None:
    path.write_text(text)
    print(f"{label} written to {path}")


def write_json(path: Path, data: dict[str, object], label: str) -> None:
    write(path, json.dumps(data, indent=2) + "\n", label)


def check_domains(args: argparse.Namespace) -> int:
    hosts = list(args.hosts)
    if args.hosts_file:
        try:
            hosts += read_hosts(args.hosts_file)
        except OSError as error:
            print(f"cannot read {args.hosts_file}: {error.strerror}", file=sys.stderr)
            return 2
    hosts = list(dict.fromkeys(hosts))
    if not hosts:
        print("give at least one HOST or --hosts-file FILE", file=sys.stderr)
        return 2
    assessments = assess_domains(hosts, args.horizon)
    print(render_terminal(assessments), end="")
    write(target(args.out, args.markdown, "domains-report.md"), render_markdown(assessments), "Report")
    if args.cbom is not None:
        write_json(target(args.out, args.cbom, "domains.cbom.json"), build_cbom(assessments=assessments), "CBOM")
    if args.json is not None:
        items = joint.domain_items(assessments, date.today(), args.horizon)
        write_json(target(args.out, args.json, "domains.json"), joint.document(items), "JSON")
    return EXIT_CODES[worst(assessments)]


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "domain":
        return check_domains(args)
    return check_repo(args)


def check_repo(args: argparse.Namespace) -> int:
    """Exit code 0 when nothing needs action, 1 otherwise."""
    path, known, write_baseline = args.path, args.baseline, args.write_baseline
    if not path.is_dir():
        print(f"{path} is not a folder", file=sys.stderr)
        return 2
    findings = rank(scan(path, load_rules(args.rules), exclude=args.exclude))
    section = ""
    for f in findings:
        if f.rule.category != section:
            section = f.rule.category
            print(f"\n{URGENCY_LABEL[section]}")
        print(f"  {f.path}:{f.line}  [{f.rule.severity}] {f.rule.title} ({f.rule.algorithm}, {agility.label(f)})")
        print(f"    {f.snippet}")
        print(f"    fix: {f.rule.fix}")
        for d in upcoming_for_algorithm(f.rule.algorithm, date.today()):
            print(f"    deadline: {d.date.isoformat()} ({d.status}) {d.title}")
    if findings:
        print("\nCrypto agility:")
        for indicator in agility.indicators(findings):
            print(f"  {indicator.name}: {indicator.value}")
            print(f"    {indicator.meaning} Next: {indicator.next_step}")
    libraries = find_libraries(path, exclude=args.exclude)
    if libraries:
        print("\nCrypto libraries:")
    for lib in libraries:
        print(f"  {lib.ecosystem:6} {lib.name} {lib.version}  {lib.status}  ({lib.file}) {lib.note}")
        if lib.needs_action:
            print(f"         action: {lib.action}  source: {lib.source}")
    runtimes = find_runtimes(path, exclude=args.exclude)
    if runtimes:
        print("\nRuntimes:")
    for r in runtimes:
        print(f"  {r.label} {r.version}  {r.status}  ({r.file})")
        if r.needs_action:
            print(f"    action: {r.action}  source: {r.source}")
    old = [r for r in runtimes if r.needs_action]
    keys = find_keys(path, exclude=args.exclude)
    if keys:
        print("\nKeys and certificates in the repository:")
    for k in keys:
        print(f"  {k.path}  {k.label}{'  LEAK' if k.leak else ''}")
        if k.leak:
            print(f"    fix: {LEAK_FIX}")
        for d in upcoming_for_key(k.algorithm, k.detail, date.today()):
            print(f"    deadline: {d.date.isoformat()} ({d.status}) {d.title}")
    leaks = [k for k in keys if k.leak]
    action = [lib for lib in libraries if lib.needs_action]
    name = path.resolve().name or "repo"
    write(
        target(args.out, args.markdown, f"{name}-report.md"),
        render_repo_markdown(name, findings, libraries, keys=keys, runtimes=runtimes),
        "Report",
    )
    if args.cbom is not None:
        write_json(target(args.out, args.cbom, f"{name}.cbom.json"), build_cbom(findings, libraries, keys=keys), "CBOM")
    if args.sarif is not None:
        write_json(
            target(args.out, args.sarif, f"{name}.sarif"), build_sarif(findings, libraries, keys, runtimes), "SARIF"
        )
    if args.json is not None:
        items = joint.repo_items(str(path), findings, libraries, keys, runtimes, date.today())
        write_json(target(args.out, args.json, f"{name}.json"), joint.document(items), "JSON")
    if args.plan is not None:
        plan_file = target(args.out, args.plan, f"{name}-plan.md")
        try:
            items = plan.inventory(findings, libraries, keys, runtimes)
            text, grounded = plan.with_grounding_note(plan.generate(items, plan.openai_compatible()), items)
            plan_file.write_text(text)
            note = "" if grounded else " (with a coverage note: the model missed or invented items)"
            print(f"Migration plan written to {plan_file}{note}")
        except OSError as error:
            print(
                f"Migration plan failed: {error}. Is the model endpoint running? See PQ_LLM_BASE_URL.", file=sys.stderr
            )
    if write_baseline:
        baseline.write(write_baseline, findings, libraries, keys, runtimes)
        count = len(findings) + len(action) + len(leaks) + len(old)
        print(f"Baseline with {count} item(s) written to {write_baseline}")
        return 0
    if known:
        accepted = baseline.read(known)
        new = [f for f in findings if baseline.fingerprint(f) not in accepted]
        new_libs = [lib for lib in action if baseline.fingerprint(lib) not in accepted]
        new_keys = [k for k in leaks if baseline.fingerprint(k) not in accepted]
        new_runtimes = [r for r in old if baseline.fingerprint(r) not in accepted]
        for f in new:
            print(f"NEW  {f.path}:{f.line}  {f.rule.title}")
        for lib in new_libs:
            print(f"NEW  {lib.file}  {lib.name} {lib.version} ({lib.status})")
        for k in new_keys:
            print(f"NEW  {k.path}  {k.label}")
        for r in new_runtimes:
            print(f"NEW  {r.file}  {r.label} {r.version} (upgrade to {r.target})")
        total = len(new) + len(new_libs) + len(new_keys) + len(new_runtimes)
        print(f"{total} new item(s) compared with the baseline")
        return 1 if total else 0
    keys_note = f", {len(keys)} key(s) and certificate(s) stored ({len(leaks)} private)" if keys else ""
    runtimes_note = f", {len(old)} of {len(runtimes)} runtime(s) need an upgrade" if runtimes else ""
    print(
        f"{len(findings)} finding(s) in code{keys_note}, "
        f"{len(action)} of {len(libraries)} crypto librar(ies) need action{runtimes_note}"
    )
    return 1 if findings or action or leaks or old else 0


if __name__ == "__main__":
    raise SystemExit(main())
