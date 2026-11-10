from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from .model import ConfigBundle


class PatchError(ValueError):
    pass


def _decode(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _tokens(path: str) -> list[str]:
    if not path.startswith("/"):
        raise PatchError(f"patch path must start with '/': {path}")
    if path == "/":
        return [""]
    return [_decode(token) for token in path[1:].split("/")]


def _resolve_parent(document: Any, path: str) -> tuple[Any, str]:
    tokens = _tokens(path)
    if not tokens:
        raise PatchError("patch path cannot be empty")
    current = document
    for token in tokens[:-1]:
        if isinstance(current, list):
            try:
                current = current[int(token)]
            except (ValueError, IndexError) as exc:
                raise PatchError(f"invalid list path component: {token}") from exc
        elif isinstance(current, dict):
            if token not in current:
                raise PatchError(f"missing object path component: {token}")
            current = current[token]
        else:
            raise PatchError(f"cannot traverse path through {type(current).__name__}")
    return current, tokens[-1]


def _get_value(document: Any, path: str) -> Any:
    parent, token = _resolve_parent(document, path)
    if isinstance(parent, list):
        try:
            return parent[int(token)]
        except (ValueError, IndexError) as exc:
            raise PatchError(f"invalid list index: {token}") from exc
    if isinstance(parent, dict):
        if token not in parent:
            raise PatchError(f"missing object key: {token}")
        return parent[token]
    raise PatchError(f"cannot read value from {type(parent).__name__}")


def apply_operation(bundle: ConfigBundle, operation: dict[str, Any]) -> None:
    filename = operation.get("file")
    op = operation.get("op")
    path = operation.get("path")
    if not isinstance(filename, str) or not isinstance(path, str):
        raise PatchError("patch operation requires string file and path fields")
    document = bundle.document(filename)
    if op in ("replace", "remove"):
        current = _get_value(document, path)
        if "expect" in operation and current != operation["expect"]:
            raise PatchError(
                f"patch precondition failed for {filename}{path}: "
                f"expected {operation['expect']!r}, found {current!r}"
            )

    parent, token = _resolve_parent(document, path)
    if op == "replace":
        value = copy.deepcopy(operation.get("value"))
        if isinstance(parent, list):
            try:
                parent[int(token)] = value
            except (ValueError, IndexError) as exc:
                raise PatchError(f"invalid list index: {token}") from exc
        elif isinstance(parent, dict):
            if token not in parent:
                raise PatchError(f"missing object key: {token}")
            parent[token] = value
        else:
            raise PatchError(f"cannot replace value in {type(parent).__name__}")
        return

    if op == "remove":
        if isinstance(parent, list):
            try:
                del parent[int(token)]
            except (ValueError, IndexError) as exc:
                raise PatchError(f"invalid list index: {token}") from exc
        elif isinstance(parent, dict):
            if token not in parent:
                raise PatchError(f"missing object key: {token}")
            del parent[token]
        else:
            raise PatchError(f"cannot remove value from {type(parent).__name__}")
        return

    if op == "add":
        value = copy.deepcopy(operation.get("value"))
        if isinstance(parent, list):
            if token == "-":
                parent.append(value)
            else:
                try:
                    parent.insert(int(token), value)
                except ValueError as exc:
                    raise PatchError(f"invalid list index: {token}") from exc
        elif isinstance(parent, dict):
            if token in parent:
                raise PatchError(f"object key already exists: {token}")
            parent[token] = value
        else:
            raise PatchError(f"cannot add value to {type(parent).__name__}")
        return

    raise PatchError(f"unsupported patch operation: {op}")


def apply_operations(
    baseline: ConfigBundle,
    operations: list[dict[str, Any]],
) -> ConfigBundle:
    mutated = baseline.clone()
    for operation in operations:
        apply_operation(mutated, operation)
    return mutated
