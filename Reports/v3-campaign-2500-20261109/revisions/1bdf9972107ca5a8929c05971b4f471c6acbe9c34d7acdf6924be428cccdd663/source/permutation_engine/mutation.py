from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from .model import ConfigBundle
from .patch import apply_operations


@dataclass
class MutationDraft:
    rule: str
    category: str
    description: str
    operations: list[dict[str, Any]]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Mutation:
    id: str
    rule: str
    category: str
    description: str
    baseline_hash: str
    operations: list[dict[str, Any]]
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_draft(cls, draft: MutationDraft, baseline_hash: str) -> "Mutation":
        identity = {
            "baseline_hash": baseline_hash,
            "rule": draft.rule,
            "operations": draft.operations,
        }
        canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
        suffix = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
        mutation_id = f"{draft.rule.lower().replace('_', '-')}-{suffix}"
        return cls(
            mutation_id,
            draft.rule,
            draft.category,
            draft.description,
            baseline_hash,
            draft.operations,
            draft.metadata,
        )

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Mutation":
        return cls(
            id=value["id"],
            rule=value["rule"],
            category=value["category"],
            description=value["description"],
            baseline_hash=value["baseline_hash"],
            operations=value["operations"],
            metadata=value.get("metadata", {}),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "category": self.category,
            "description": self.description,
            "baseline_hash": self.baseline_hash,
            "operations": self.operations,
            "metadata": self.metadata,
        }

    def apply(self, baseline: ConfigBundle) -> ConfigBundle:
        actual_hash = baseline.baseline_hash()
        if actual_hash != self.baseline_hash:
            raise ValueError(
                f"baseline hash mismatch: mutation expects {self.baseline_hash}, "
                f"found {actual_hash}"
            )
        return apply_operations(baseline, self.operations)
