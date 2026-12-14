"""Leitura limitada de contratos e políticas confiáveis, sem aliases YAML."""

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent, CollectionEndEvent, CollectionStartEvent
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from security_pipeline.models import Policy, PolicyReference

ASSETS = Path(__file__).parent / "assets"
MAX_INPUT_BYTES = 2 * 1024 * 1024


def read_bytes(path: Path) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("input_too_large")
    return raw


def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def read_json(path: Path) -> Any:
    return json.loads(read_bytes(path), object_pairs_hook=unique_pairs)


def check_mapping(node: Node) -> None:
    if isinstance(node, MappingNode):
        keys: set[str] = set()
        for key, value in node.value:
            if not isinstance(key, ScalarNode) or key.value in keys:
                raise ValueError("invalid_mapping")
            keys.add(key.value)
            check_mapping(value)
    elif isinstance(node, SequenceNode):
        for item in node.value:
            check_mapping(item)


def load_policy(path: Path) -> Policy:
    raw = read_bytes(path).decode("utf-8")
    depth = 0
    for count, event in enumerate(yaml.parse(raw)):
        if isinstance(event, AliasEvent) or getattr(event, "anchor", None) is not None:
            raise ValueError("yaml_alias_forbidden")
        if isinstance(event, CollectionStartEvent):
            depth += 1
        if isinstance(event, CollectionEndEvent):
            depth -= 1
        if depth > 20 or count > 10000:
            raise ValueError("yaml_limit")
    node = yaml.compose(raw, Loader=yaml.SafeLoader)
    if node is None:
        raise ValueError("empty_policy")
    check_mapping(node)
    policy = Policy.model_validate(yaml.safe_load(raw))
    if len(set(policy.required_scanners)) != len(policy.required_scanners):
        raise ValueError("duplicate_scanner")
    if not {"semgrep", "sca", "gitleaks"}.issubset(policy.required_scanners):
        raise ValueError("required_scanner_removed")
    ids = [item.id for item in policy.exceptions]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate_exception")
    return policy


def policy_reference(policy: Policy) -> PolicyReference:
    raw = json.dumps(policy.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return PolicyReference(
        id=policy.id,
        version=policy.version,
        digest="sha256:" + hashlib.sha256(raw.encode()).hexdigest(),
    )
