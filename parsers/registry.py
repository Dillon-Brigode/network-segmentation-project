"""Format registry: detect an export's platform and dispatch to its backend."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from permutation_engine import ConfigBundle

from . import pfsense, unifi
from .common import ImportReport, ParseError

# name -> (description, import function, extra deployment manifest keys)
FORMATS = {
    "unifi": ("UniFi Network API export (directory of saved JSON responses)", unifi.import_unifi, frozenset()),
    "pfsense": ("pfSense configuration backup (config.xml)", pfsense.import_pfsense, pfsense.DEPLOYMENT_KEYS),
}


def detect_format(source: str | Path) -> str:
    """Identify the platform of an export from its files, without mapping it."""
    source = Path(source)
    if source.is_file():
        head = source.read_text(encoding="utf-8-sig", errors="replace")[:4096]
        if "<pfsense" in head:
            return "pfsense"
        if "<opnsense" in head:
            raise ParseError(f"{source} is an OPNsense configuration; only pfSense backups are supported")
        raise ParseError(f"{source} is not a recognized configuration export")
    if not source.is_dir():
        raise ParseError(f"{source} is not a file or directory")
    found = []
    if (source / "networkconf.json").is_file() or (source / "device.json").is_file():
        found.append("unifi")
    if any("<pfsense" in path.read_text(encoding="utf-8-sig", errors="replace")[:4096] for path in source.glob("*.xml")):
        found.append("pfsense")
    if len(found) != 1:
        reason = "holds more than one platform's export" if found else "holds no recognized export"
        raise ParseError(f"{source} {reason}; expected UniFi JSON responses or a pfSense config.xml")
    return found[0]


def parse_config(source: str | Path, deployment: dict[str, Any] | None = None,
                 format: str = "auto") -> tuple[ConfigBundle, ImportReport]:
    """Map an export to a Netfish bundle and its import report."""
    name = detect_format(source) if format == "auto" else format
    if name not in FORMATS:
        raise ParseError(f"unknown format {name!r}; choose from {', '.join(FORMATS)}")
    extra = set(deployment or {}) & (frozenset().union(*(keys for _, _, keys in FORMATS.values())) - FORMATS[name][2])
    if extra:
        raise ParseError(f"deployment keys {sorted(extra)} do not apply to the {name} format")
    return FORMATS[name][1](source, deployment)
