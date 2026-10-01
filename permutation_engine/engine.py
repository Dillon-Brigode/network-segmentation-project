from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .model import ConfigBundle, SemanticModel
from .mutation import Mutation, MutationDraft
from .rules import RULES, RULES_BY_NAME, RuleDefinition
from .validator import ConfigValidationError, validate_bundle


@dataclass
class GenerationResult:
    baseline_hash: str
    source_name: str
    mutations: list[Mutation]
    rejected_candidates: int

    def to_dict(self) -> dict:
        return {
            "format_version": 1,
            "baseline_hash": self.baseline_hash,
            "source_name": self.source_name,
            "mutation_count": len(self.mutations),
            "rejected_candidates": self.rejected_candidates,
            "mutations": [mutation.to_dict() for mutation in self.mutations],
        }

    @classmethod
    def from_dict(cls, value: dict) -> "GenerationResult":
        return cls(
            baseline_hash=value["baseline_hash"],
            source_name=value.get("source_name", ""),
            mutations=[Mutation.from_dict(item) for item in value["mutations"]],
            rejected_candidates=value.get("rejected_candidates", 0),
        )

    @classmethod
    def load(cls, path: str | Path) -> "GenerationResult":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def write(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n")

    def find(self, mutation_id: str) -> Mutation:
        for mutation in self.mutations:
            if mutation.id == mutation_id:
                return mutation
        raise KeyError(f"mutation id not found: {mutation_id}")


class PermutationEngine:
    def __init__(self, baseline: ConfigBundle):
        validate_bundle(baseline)
        self.baseline = baseline
        self.model = SemanticModel.build(baseline)
        self.baseline_hash = baseline.baseline_hash()

    @classmethod
    def from_directory(cls, directory: str | Path) -> "PermutationEngine":
        return cls(ConfigBundle.load(directory))

    def generate(
        self,
        rule_names: Iterable[str] | None = None,
        max_per_rule: int | None = None,
    ) -> GenerationResult:
        selected = self._select_rules(rule_names)
        mutations: list[Mutation] = []
        rejected = 0
        signatures = set()
        for rule in selected:
            accepted_for_rule = 0
            for draft in rule.generator(self.model):
                mutation = Mutation.from_draft(draft, self.baseline_hash)
                signature = self._signature(mutation)
                if signature in signatures:
                    continue
                try:
                    mutated = mutation.apply(self.baseline)
                    validate_bundle(mutated)
                except (ConfigValidationError, ValueError):
                    rejected += 1
                    continue
                signatures.add(signature)
                mutations.append(mutation)
                accepted_for_rule += 1
                if max_per_rule is not None and accepted_for_rule >= max_per_rule:
                    break
        source_name = self.baseline.network.get("name", "")
        return GenerationResult(
            self.baseline_hash,
            source_name,
            mutations,
            rejected,
        )

    def apply(self, mutation: Mutation) -> ConfigBundle:
        mutated = mutation.apply(self.baseline)
        validate_bundle(mutated)
        return mutated

    def _select_rules(
        self,
        rule_names: Iterable[str] | None,
    ) -> list[RuleDefinition]:
        if rule_names is None:
            return list(RULES)
        names = list(rule_names)
        unknown = [name for name in names if name not in RULES_BY_NAME]
        if unknown:
            raise KeyError(f"unknown mutation rule(s): {', '.join(unknown)}")
        return [RULES_BY_NAME[name] for name in names]

    @staticmethod
    def _signature(mutation: Mutation) -> str:
        return json.dumps(
            {
                "rule": mutation.rule,
                "operations": mutation.operations,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
