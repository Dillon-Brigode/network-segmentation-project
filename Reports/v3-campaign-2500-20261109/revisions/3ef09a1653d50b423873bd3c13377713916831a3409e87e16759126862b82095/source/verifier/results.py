"""Typed results and JSON/CSV serialization for offline verification."""
from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ProbeResult:
    source: str
    source_vlan: int
    destination: str
    destination_vlan: int
    protocol: str
    port: int
    expected: str
    outcome: str
    local_service_observed: bool
    verdict: str
    category: str
    reason: str
    observed_at: str | None = None
    duration_ms: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    baseline_hash: str
    scope: str
    records: list[ProbeResult]
    metrics: dict[str, Any]
    errors: list[str]
    limitations: list[str]
    mutation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"format_version": 1, **asdict(self)}

    def write(self, directory: str | Path) -> None:
        """Write a new report directory; refuse to overwrite earlier experiments."""
        directory = Path(directory)
        if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
            raise ValueError("Use a new or empty output directory to preserve earlier results")
        directory.mkdir(parents=True, exist_ok=True)
        for name, value in (("report.json", self.to_dict()), ("metrics.json", self.metrics)):
            (directory / name).write_text(
                json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8"
            )
        with (directory / "results.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=[field.name for field in fields(ProbeResult)])
            writer.writeheader()
            writer.writerows(record.to_dict() for record in self.records)
