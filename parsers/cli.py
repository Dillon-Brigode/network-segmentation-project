"""Configuration parser: python3 -m parsers <command> [options].

Commands:
  import   map an export to a Netfish bundle (network.json, links.json, policies.json)
           plus import_report.json
  detect   print the platform of an export
  check-unifi    compare a collected UniFi export's fields with what the parser reads
  collect-unifi  log in to a UniFi controller and save the export the unifi format reads
  formats  list the supported platforms

Exit codes for import: 0 complete, 1 partial bundle written with --allow-partial,
2 refused or unusable.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .common import ParseError, load_deployment, write_import
from .registry import FORMATS, detect_format, parse_config

ALL_DEPLOYMENT_KEYS = frozenset().union(*(keys for _, _, keys in FORMATS.values()))


def _import(args, prog: str) -> int:
    try:
        deployment = load_deployment(args.deployment, ALL_DEPLOYMENT_KEYS)
        try:
            bundle, report = parse_config(args.source, deployment, args.format)
        except ParseError as exc:
            print(f"{prog}: {exc}", file=sys.stderr)
            return 2
        partial = bool(report.unsupported)
        if partial and not args.allow_partial:
            report.warnings.append("bundle not written: unsupported constructs would change the modeled policy; "
                                   "review them or pass --allow-partial")
            write_import(None, report, args.output)
            for item in report.unsupported:
                print(f"unsupported: {item}", file=sys.stderr)
            print(f"Report: {args.output / 'import_report.json'}")
            return 2
        write_import(bundle, report, args.output)
        services = report.protocol_services
        print(f"Mapped {len(report.networks)} networks, {len(report.devices)} devices, {len(report.hosts)} hosts, "
              f"{len(report.rules)} rules ({report.format}, {report.firewall_model}); "
              f"skipped {len(report.skipped_rules)} out-of-scope rules, {len(report.skipped_clients)} clients; "
              f"{len(services['mapped'])} protocol services mapped, {len(services['skipped'])} skipped; "
              f"{len(report.unsupported)} unsupported constructs")
        for item in report.unsupported:
            print(f"unsupported: {item}", file=sys.stderr)
        print(f"Bundle: {args.output}  Report: {args.output / 'import_report.json'}")
        return 1 if partial else 0
    except (ValueError, OSError) as exc:
        print(f"{prog}: {exc}", file=sys.stderr)
        return 2


def main(argv=None, prog: str = "parsers") -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["collect-unifi"]:
        from .unifi_collect import main as collect_main
        return collect_main(argv[1:], prog=f"{prog} collect-unifi")
    if argv[:1] == ["check-unifi"]:
        from .unifi_check import main as check_main
        return check_main(argv[1:], prog=f"{prog} check-unifi")
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    importing = commands.add_parser("import", help="map an export to a Netfish bundle")
    importing.add_argument("source", type=Path, help="UniFi export directory, or pfSense config.xml or its directory")
    importing.add_argument("-o", "--output", type=Path, required=True, help="new or empty directory for the bundle")
    importing.add_argument("--format", choices=["auto", *FORMATS], default="auto", help="platform (default: detect)")
    importing.add_argument("--deployment", type=Path, help="deployment manifest with services, client selection, names")
    importing.add_argument("--allow-partial", action="store_true",
                           help="write the bundle even when unsupported constructs were skipped")
    detecting = commands.add_parser("detect", help="print the platform of an export")
    detecting.add_argument("source", type=Path)
    commands.add_parser("formats", help="list the supported platforms")
    args = parser.parse_args(argv)
    if args.command == "formats":
        for name, (description, _, _) in FORMATS.items():
            print(f"{name:8} {description}")
        return 0
    if args.command == "detect":
        try:
            print(detect_format(args.source))
            return 0
        except (ParseError, OSError) as exc:
            print(f"{prog}: {exc}", file=sys.stderr)
            return 2
    return _import(args, prog)


if __name__ == "__main__":
    raise SystemExit(main())
