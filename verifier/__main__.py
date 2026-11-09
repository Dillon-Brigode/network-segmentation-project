"""Offline verification tools: python3 -m verifier <command> [options].

Commands:
  experiment  verify one saved scanner run against preserved intent
  label       predict each mutation's expected observable effect from configuration
  diff        difference two verification reports cell by cell
  campaign    aggregate a saved batch or suite into detection tables
  import-unifi  map a saved UniFi Network export to a Netfish configuration bundle
                (same as python3 -m parsers import --format unifi; see parsers/README.md)
"""
from __future__ import annotations

import sys

from parsers import unifi

from . import campaign, diff, experiment, labels

COMMANDS = {"experiment": experiment.main, "label": labels.main, "diff": diff.main, "campaign": campaign.main,
            "import-unifi": unifi.main}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else 2
    command = argv[0]
    if command not in COMMANDS:
        print(f"verifier: unknown command {command!r}; choose from {', '.join(COMMANDS)}", file=sys.stderr)
        return 2
    return COMMANDS[command](argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
