"""Netfish scanner v3: explicit intent, distributed endpoints, portable evidence."""
import argparse
import asyncio
import json
from pathlib import Path
import signal
import sys
import tempfile
import zipapp

from .catalog import CLASS_KINDS
from .engine import exit_code, run
from .model import load, write_json


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    sub.add_parser("classes", help="show 30 classes and compatible behavioral probes")
    child = sub.add_parser("validate", help="validate intent without starting helpers or sending traffic")
    child.add_argument("intent", type=Path)
    child = sub.add_parser("scan", help="scan existing endpoints; never creates a network")
    child.add_argument("intent", type=Path)
    child.add_argument("-o", "--output", type=Path, required=True)
    child = sub.add_parser("bundle", help="build a self-contained Python 3.10+ zipapp")
    child.add_argument("-o", "--output", type=Path, required=True)
    child = sub.add_parser("import-config", help="freeze Netfish JSON policy as actual-endpoint service checks")
    child.add_argument("config", type=Path)
    child.add_argument("--endpoints", type=Path, required=True, help="JSON map of host names to transport objects")
    child.add_argument("--udp-echo", action="store_true", help="assert declared UDP services are nonce echo witnesses")
    child.add_argument("-o", "--output", type=Path, required=True)
    sub.add_parser("agent", help=argparse.SUPPRESS)
    child = sub.add_parser("serve", help="run a cooperative nonce/identity witness on a lab endpoint")
    child.add_argument("--ip", required=True)
    child.add_argument("--ports", type=int, nargs="+", required=True)
    child.add_argument("--identity", required=True)
    child.add_argument("--protocol", choices=("tcp", "udp"), default="tcp")
    child.add_argument("--ready", type=Path)
    return cli


async def run_with_signals(plan, output):
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, task.cancel)
    loop.add_signal_handler(signal.SIGINT, task.cancel)
    try:
        return await run(plan, output)
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        loop.remove_signal_handler(signal.SIGINT)


def bundle(output):
    import importlib.resources
    if output.exists():
        raise ValueError("Bundle output already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        package = root / "netfish" / "scanner"
        package.mkdir(parents=True)
        (root / "netfish" / "__init__.py").write_text("")
        files = importlib.resources.files("netfish.scanner")
        for source in files.iterdir():
            if source.name.endswith(".py"):
                (package / source.name).write_bytes(source.read_bytes())
        (root / "__main__.py").write_text("from netfish.scanner.cli import main\nraise SystemExit(main())\n")
        zipapp.create_archive(root, target=output, interpreter="/usr/bin/env python3")
    return output


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "import-config":
            from .importer import from_config
            if args.output.exists():
                raise ValueError("Intent output already exists")
            plan = from_config(args.config, json.loads(args.endpoints.read_text()), args.udp_echo)
            write_json(args.output, plan)
            print(f"Prepared {len(plan['checks'])} checks. {args.output}")
            return 0
        if args.command == "classes":
            print(json.dumps(CLASS_KINDS, indent=2))
            return 0
        if args.command == "bundle":
            print(bundle(args.output))
            return 0
        if args.command == "validate":
            plan = load(args.intent)
            print(f"Valid: {len(plan['endpoints'])} endpoints, {len(plan['checks'])} checks")
            return 0
        if args.command == "scan":
            result = asyncio.run(run_with_signals(load(args.intent), args.output))
            print(f"Scanner: {result['status']} {result['counts']}. {args.output / 'results.json'}")
            return exit_code(result)
        from .agent import agent_main, serve, udp_serve
        if args.command == "agent":
            asyncio.run(agent_main())
        else:
            from .model import address, number, text
            address(args.ip)
            text(args.identity, "identity")
            for port in args.ports:
                number(port, 1, 65535, "port", True)
            asyncio.run(serve(args) if args.protocol == "tcp" else udp_serve(args.ip, args.ports, args.identity))
        return 0
    except KeyboardInterrupt:
        return 130
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"scanner v3: {exc}", file=sys.stderr)
        return 2
