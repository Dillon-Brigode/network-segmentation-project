"""Expected observable effects of a mutation in the dedicated-observer TCP scope.

A label is derived by applying the mutation to the preserved baseline and
predicting every planned probe cell with ``topology.ForwardingModel`` for both
the baseline and the mutated configuration. Cells whose predicted verdict
changes are the mutation's expected effect. Expected violations give the
ground truth that a detection must match; a mutation with no changed cell is
unobservable from dedicated observers, which is not a detector miss.

Labels never read scanner observations or verifier verdicts. Their only
inputs are the baseline bundle, the frozen plan, and the mutation patch.

    python3 -m verifier label BATCH_DIR -o labels.json
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import sys
from typing import Any, Iterable

from permutation_engine import ConfigBundle, Mutation
from permutation_engine.engine import GenerationResult
from permutation_engine.patch import PatchError

from .classify import classify
from .compare import _validate_plan, expected_action
from .topology import ASSUMPTIONS, PASS_VERDICTS, ForwardingModel, Observer

FORMAT_VERSION = 1
SCOPE = "dedicated_observer_ipv4_tcp"
TCP_SCOPE_CATEGORIES = frozenset({"firewall", "layer2", "layer3"})
OBSERVABILITIES = ("observable", "control_loss_only", "unobservable", "unsupported", "error")
VIOLATION_VERDICTS = frozenset({"unexpected_reachability", "unexpected_unreachability"})


@dataclass(frozen=True)
class ExpectedRecord:
    source: str
    source_vlan: int
    destination: str
    destination_vlan: int
    port: int
    expected: str
    predicted_outcome: str
    predicted_local_control: bool
    predicted_verdict: str
    baseline_verdict: str
    changed: bool
    reasons: tuple[str, ...]

    def key(self) -> tuple[str, str, int]:
        return (self.source, self.destination, self.port)


@dataclass
class MutationLabel:
    mutation_id: str
    rule: str
    category: str
    description: str
    baseline_hash: str
    scope: str = SCOPE
    observability: str = "unobservable"
    expected_violations: list[dict[str, Any]] = field(default_factory=list)
    expected_inconclusive: list[dict[str, Any]] = field(default_factory=list)
    records: list[ExpectedRecord] = field(default_factory=list)
    basis: list[str] = field(default_factory=lambda: list(ASSUMPTIONS))
    limitations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["records"] = [dict(asdict(record), reasons=list(record.reasons)) for record in self.records]
        return value


def plan_cells(plan: dict[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any], int]]:
    """Declared cross-VLAN TCP cells in the frozen plan, in verifier order."""
    cells = []
    for source in plan["sources"]:
        for target in plan["targets"]:
            if target["vlan"] != source["vlan"]:
                for port in target["tcp_ports"]:
                    cells.append((source, target, port))
    cells.sort(key=lambda cell: (cell[0]["name"], cell[1]["vlan"], cell[1]["ip"], cell[2]))
    return cells


def _cell_dict(record: ExpectedRecord) -> dict[str, Any]:
    return {"source": record.source, "source_vlan": record.source_vlan, "destination": record.destination,
            "destination_vlan": record.destination_vlan, "port": record.port, "verdict": record.predicted_verdict,
            "reasons": list(record.reasons)}


def _predict(model: ForwardingModel, plan: dict[str, Any]):
    observers = {source["name"]: Observer.from_plan(source, plan) for source in plan["sources"]}
    predictions = {}
    for source, target, port in plan_cells(plan):
        observer = observers[source["name"]]
        local = next(observers[s["name"]] for s in plan["sources"] if s["vlan"] == target["vlan"])
        path = model.cross_vlan(observer, target["ip"], port)
        control = model.local_control(local, target["ip"])
        predictions[(source["name"], target["ip"], port)] = (path, control)
    return predictions


def label_mutation(baseline: ConfigBundle, plan: dict[str, Any], mutation: Mutation) -> MutationLabel:
    """Predict the mutation's effect on every planned cell without observations."""
    _validate_plan(plan, None)
    label = MutationLabel(mutation.id, mutation.rule, mutation.category, mutation.description, mutation.baseline_hash)
    if plan.get("baseline_hash") != mutation.baseline_hash or baseline.baseline_hash() != mutation.baseline_hash:
        label.errors.append("mutation baseline hash does not match the plan and preserved intent")
        label.observability = "error"
        return label
    if mutation.category not in TCP_SCOPE_CATEGORIES:
        label.observability = "unsupported"
        label.limitations.append(f"{mutation.category} rules change daemons outside the dedicated-observer TCP "
                                 "scope; evaluate them with v3 protocol evidence")
        return label
    try:
        mutated = mutation.apply(baseline)
    except (PatchError, ValueError) as exc:
        label.errors.append(f"mutation does not apply to the preserved baseline: {exc}")
        label.observability = "error"
        return label
    baseline_model, mutated_model = ForwardingModel(baseline), ForwardingModel(mutated)
    for target in plan["targets"]:
        problem = mutated_model.target_consistent(target["name"], target["ip"])
        if problem is not None:
            label.errors.append(f"{problem}; the lab would refuse to start the planned services")
    before, after = _predict(baseline_model, plan), _predict(mutated_model, plan)
    for source, target, port in plan_cells(plan):
        key = (source["name"], target["ip"], port)
        expected = expected_action(plan["policy"], source["vlan"], target["vlan"], port)
        path_b, control_b = before[key]
        path_a, control_a = after[key]
        baseline_verdict = classify(expected, "connected" if path_b.reachable else "timeout", control_b.reachable).verdict
        if baseline_verdict not in PASS_VERDICTS:
            label.errors.append(f"baseline model predicts {baseline_verdict} for {source['name']} -> {target['ip']}:{port}: "
                                + "; ".join(path_b.reasons + control_b.reasons))
        verdict = classify(expected, "connected" if path_a.reachable else "timeout", control_a.reachable).verdict
        reasons = tuple(path_a.reasons) if not path_a.reachable else ()
        if not control_a.reachable:
            reasons += tuple(f"local control: {reason}" for reason in control_a.reasons)
        record = ExpectedRecord(source["name"], source["vlan"], target["ip"], target["vlan"], port, expected,
                                "connected" if path_a.reachable else "failed", control_a.reachable, verdict,
                                baseline_verdict, verdict != baseline_verdict, reasons)
        label.records.append(record)
        if verdict in VIOLATION_VERDICTS:
            label.expected_violations.append(_cell_dict(record))
        elif verdict == "inconclusive" and record.changed:
            label.expected_inconclusive.append(_cell_dict(record))
    if label.errors:
        label.observability = "error"
    elif label.expected_violations:
        label.observability = "observable"
    elif label.expected_inconclusive:
        label.observability = "control_loss_only"
        label.limitations.append("The only predicted effect is a lost local service control, which the verifier "
                                 "reports as inconclusive rather than as a policy mismatch")
    else:
        label.observability = "unobservable"
        label.limitations.append("No planned dedicated-observer cell changes; the mutation may still affect "
                                 "named-host, same-VLAN, UDP, ICMP, or unscanned traffic")
    return label


def label_manifest(baseline: ConfigBundle, plan: dict[str, Any],
                   mutations: Iterable[Mutation]) -> list[MutationLabel]:
    return [label_mutation(baseline, plan, mutation) for mutation in mutations]


def load_batch_inputs(directory: str | Path) -> tuple[ConfigBundle, dict[str, Any], GenerationResult]:
    """Read the preserved intent, frozen plan, and manifest written by the v2 batch runner."""
    directory = Path(directory)
    baseline = ConfigBundle.load(directory / "intent")
    plan = json.loads((directory / "plan.json").read_text(encoding="utf-8-sig"))
    manifest = GenerationResult.load(directory / "mutations.json")
    return baseline, plan, manifest


def labels_document(labels: list[MutationLabel], plan: dict[str, Any]) -> dict[str, Any]:
    return {"format_version": FORMAT_VERSION, "scope": SCOPE, "baseline_hash": plan["baseline_hash"],
            "planned_cells": len(plan_cells(plan)),
            "observability_counts": dict(Counter(label.observability for label in labels)),
            "labels": [label.to_dict() for label in labels],
            "basis": list(ASSUMPTIONS),
            "limitations": [
                "Labels describe the dedicated-observer IPv4 TCP scope of the frozen plan only.",
                "A label is a model prediction from configuration, not an observation; disagreement with a "
                "live run is evidence to investigate on both sides.",
                "Unobservable means no planned cell changes; it does not mean the mutation is harmless.",
            ]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="verifier label", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("batch_directory", type=Path, help="v2 batch output with intent/, plan.json, mutations.json")
    parser.add_argument("-o", "--output", type=Path, help="write labels JSON here (must not exist)")
    parser.add_argument("--mutation", action="append", help="label only these mutation IDs")
    args = parser.parse_args(argv)
    try:
        baseline, plan, manifest = load_batch_inputs(args.batch_directory)
        mutations = manifest.mutations
        if args.mutation:
            mutations = [manifest.find(identifier) for identifier in args.mutation]
        labels = label_manifest(baseline, plan, mutations)
        document = labels_document(labels, plan)
        if args.output is not None:
            if args.output.exists():
                raise ValueError(f"refusing to overwrite {args.output}")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(document, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        for label in labels:
            print(f"{label.observability:18} {label.rule:32} {label.mutation_id}  "
                  f"violations={len(label.expected_violations)} control_loss={len(label.expected_inconclusive)}")
        print(json.dumps(document["observability_counts"], sort_keys=True))
        if args.output is not None:
            print(f"Labels: {args.output}")
        return 0 if not any(label.observability == "error" for label in labels) else 2
    except (ValueError, OSError, KeyError) as exc:
        print(f"verifier label: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
