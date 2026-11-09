"""Parsers that turn a real platform's configuration export into a Netfish bundle.

    python3 -m parsers import SOURCE -o OUT [--format auto|unifi|pfsense] [--deployment FILE]

``parse_config`` is the programmatic entry point; ``detect_format`` identifies
an export. See ``parsers/README.md`` for what each backend maps.
"""
from .common import ImportReport, ParseError, decision_matrix, load_deployment, write_import
from .registry import FORMATS, detect_format, parse_config

__all__ = ["FORMATS", "ImportReport", "ParseError", "decision_matrix", "detect_format", "load_deployment",
           "parse_config", "write_import"]
