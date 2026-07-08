from __future__ import annotations

import argparse
from pathlib import Path

from .core import build_detection, critique_rule


def main() -> None:
    parser = argparse.ArgumentParser(prog="detection-forge")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("--technique", required=True)
    build.add_argument("--platform", default="generic")
    build.add_argument("--out", required=True)
    critique = sub.add_parser("critique")
    critique.add_argument("rule")
    args = parser.parse_args()

    if args.command == "build":
        kit = build_detection(args.technique, args.platform)
        out = Path(args.out)
        (out / "tests").mkdir(parents=True, exist_ok=True)
        (out / "rule.yml").write_text(kit.rule_yml)
        (out / "tests" / "events.jsonl").write_text(kit.events_jsonl + "\n")
        (out / "coverage.md").write_text(kit.coverage_md)
    elif args.command == "critique":
        for finding in critique_rule(Path(args.rule).read_text()):
            print(f"- {finding}")


if __name__ == "__main__":
    main()

