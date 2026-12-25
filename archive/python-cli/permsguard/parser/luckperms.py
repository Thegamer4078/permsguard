"""Parser for LuckPerms permission data (JSON / YAML).

Accepts three input shapes:
  1. a combined export file:  {"groups": {...}, "users": {...}}      (.json/.yaml)
  2. a storage *directory* with  groups/  and  users/  sub-folders
     (LuckPerms yaml-storage / json-storage layout, one file per object)
  3. a directory holding  groups.yaml|json  and  users.yaml|json

Node entries are read tolerantly: both the dict form
``{"nodes": {"key": {"value": true, "contexts": {...}, "expiry": 0}}}``
and the list form
``{"permissions": [{"key": "x", "value": true}, ...]}`` are supported, with
field aliases (`key`/`permission`/`permissionKey`, `contexts`/`context`,
`expiry`/`expireAt`/`expiresAt`).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import yaml

from ..models import Group, PermissionNode, ServerData, User

DATA_EXTS = (".yaml", ".yml", ".json")

_KEY_FIELDS = ("key", "permission", "permissionKey", "node")
_CONTEXT_FIELDS = ("contexts", "context")
_EXPIRY_FIELDS = ("expiry", "expireAt", "expiresAt", "expires")
_GROUP_LIST_FIELDS = ("knownGroups", "groups", "parent-groups", "parents")
_EXPLICIT_PARENT_FIELDS = ("parents", "parent-groups", "inherits")


class ParseError(Exception):
    """Raised when the input file is missing, unreadable or not an export."""


# ---------------------------------------------------------------- file input

def _load_text_file(path: Path) -> dict:
    if not path.is_file():
        raise ParseError(f"File not found: {path}")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ParseError(f"Cannot read {path}: {exc}") from exc
    if path.suffix.lower() in (".yml", ".yaml"):
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ParseError(f"Invalid YAML in {path}: {exc}") from exc
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"Export root must be a mapping/object, got {type(data).__name__} in {path}")
    return data


def _load_directory(base: Path) -> dict:
    data: dict[str, dict] = {"groups": {}, "users": {}}

    # (3) flat combined files: groups.yaml + users.yaml
    for stem, key in (("groups", "groups"), ("users", "users")):
        for ext in DATA_EXTS:
            f = base / f"{stem}{ext}"
            if f.is_file():
                content = _load_text_file(f)
                section = content.get(key, {})
                if isinstance(section, dict):
                    data[key].update(section)
                break

    # (2) per-object storage layout: groups/<name>.yaml, users/<uuid>.yaml
    gdir, udir = base / "groups", base / "users"
    if gdir.is_dir():
        for f in sorted(gdir.iterdir()):
            if f.suffix.lower() in DATA_EXTS:
                body = _load_text_file(f)
                name = body.get("name") or f.stem
                data["groups"][str(name)] = body
    if udir.is_dir():
        for f in sorted(udir.iterdir()):
            if f.suffix.lower() in DATA_EXTS:
                body = _load_text_file(f)
                uid = body.get("uniqueId") or body.get("uuid") or f.stem
                data["users"][str(uid)] = body

    if not data["groups"] and not data["users"]:
        raise ParseError(
            f"Directory '{base}' does not look like a LuckPerms storage folder: "
            "no groups/ or users/ found"
        )
    return data


def load_input(path: str | Path) -> dict:
    """Load a combined export file or a LuckPerms storage directory."""
    p = Path(path)
    if p.is_dir():
        return _load_directory(p)
    return _load_text_file(p)


# ---------------------------------------------------------------- node items

def _parse_node(raw: Any, source: str) -> PermissionNode:
    if isinstance(raw, str):
        return PermissionNode(key=raw, value=True, contexts={}, source=source)
    if not isinstance(raw, dict):
        raise ParseError(f"Unsupported permission node entry in {source}: {raw!r}")

    key = None
    for f in _KEY_FIELDS:
        if f in raw and raw[f]:
            key = str(raw[f])
            break
    if key is None:
        raise ParseError(f"Permission node without a key in {source}: {raw!r}")

    value = raw.get("value", True)
    if isinstance(value, str):
        value = value.strip().lower() == "true"

    contexts: dict = {}
    for f in _CONTEXT_FIELDS:
        if isinstance(raw.get(f), dict):
            contexts = {str(k): str(v) for k, v in raw[f].items()}
            break
        if isinstance(raw.get(f), list):  # e.g. [{"server": "survival"}, {"world": "x"}]
            for item in raw[f]:
                if isinstance(item, dict):
                    contexts.update({str(k): str(v) for k, v in item.items()})
            if contexts:
                break

    expiry: Optional[int] = None
    for f in _EXPIRY_FIELDS:
        v = raw.get(f)
        if v in (None, 0, "", "0"):
            continue
        try:
            e = int(v)
        except (TypeError, ValueError):
            continue
        if e > 0:
            expiry = e
            break

    return PermissionNode(key=key, value=bool(value), contexts=contexts, expiry=expiry, source=source)


def _parse_nodes_container(raw: Any, source: str) -> list:
    """Nodes may be a dict {key: body}, a list of entries, or a list of strings."""
    if raw is None:
        return []
    nodes: list = []
    if isinstance(raw, dict):
        for key, body in raw.items():
            key = str(key)
            if isinstance(body, dict):
                merged = dict(body)
                merged.setdefault("key", key)
                nodes.append(_parse_node(merged, source))
            elif isinstance(body, bool):
                nodes.append(PermissionNode(key=key, value=body, source=source))
            else:
                nodes.append(_parse_node({"key": key}, source))
    elif isinstance(raw, list):
        for entry in raw:
            nodes.append(_parse_node(entry, source))
    else:
        raise ParseError(f"Unsupported nodes container in {source}: {type(raw).__name__}")
    return nodes


def _body_nodes(body: Any) -> Any:
    if not isinstance(body, dict):
        return None
    for f in ("nodes", "permissions", "permissionNodes"):
        if f in body:
            return body[f]
    return None


def _extract_parents(nodes: list) -> list:
    """Group inheritance expressed as value:true `group.<name>` nodes."""
    return [n.key[6:] for n in nodes if n.value and n.key.lower().startswith("group.")]


# ------------------------------------------------------------------ exporter

def parse_export(data: dict, source_name: str = "<export>") -> ServerData:
    groups_raw = data.get("groups") or {}
    users_raw = data.get("users") or data.get("uuids") or {}
    if not isinstance(groups_raw, dict) or not isinstance(users_raw, dict):
        raise ParseError("Export must contain 'groups' and 'users' objects")

    groups: dict[str, Group] = {}
    for raw_name, body in groups_raw.items():
        name = str(raw_name)
        source = f"group:{name}"
        nodes = _parse_nodes_container(_body_nodes(body), source) if body is not None else []
        weight: Optional[int] = None
        explicit_parents: list = []
        if isinstance(body, dict):
            w = body.get("weight")
            if isinstance(w, (int, float)) and not isinstance(w, bool):
                weight = int(w)
            for f in _EXPLICIT_PARENT_FIELDS:
                v = body.get(f)
                if isinstance(v, list):
                    explicit_parents.extend(str(x) for x in v)
                    break
        parents = sorted(set(explicit_parents) | set(_extract_parents(nodes)))
        groups[name.lower()] = Group(name=name, weight=weight, nodes=nodes, parents=parents)

    users: dict[str, User] = {}
    for raw_uid, body in users_raw.items():
        if body is None:
            body = {}
        if not isinstance(body, dict):
            raise ParseError(f"Unsupported user entry for '{raw_uid}': {type(body).__name__}")
        source = f"user:{raw_uid}"
        nodes = _parse_nodes_container(_body_nodes(body), source)
        uuid = str(body.get("uniqueId") or body.get("uuid") or raw_uid)
        name = str(body.get("username") or body.get("name") or uuid)
        primary = body.get("primaryGroup") or body.get("primary_group")
        memberships: set = set()
        for f in _GROUP_LIST_FIELDS:
            v = body.get(f)
            if isinstance(v, list):
                memberships.update(str(x).lower() for x in v)
        if primary:
            memberships.add(str(primary).lower())
        memberships.update(p.lower() for p in _extract_parents(nodes))
        users[uuid.lower()] = User(
            uuid=uuid,
            name=name,
            primary_group=str(primary).lower() if primary else None,
            groups=sorted(memberships),
            nodes=nodes,
        )

    return ServerData(source_name=source_name, groups=groups, users=users)
