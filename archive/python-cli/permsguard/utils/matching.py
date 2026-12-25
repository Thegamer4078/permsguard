"""Pattern matching helpers: wildcards, regex hints and admin keywords."""
from __future__ import annotations

import fnmatch
import re


def wildcard_match(key: str, pattern: str) -> bool:
    """Match a permission key against a pattern.

    - plain patterns use fnmatch semantics ('*' = any characters, including dots)
    - a 're:' prefix switches to raw regular expressions
    """
    pattern = pattern.strip()
    if pattern.startswith("re:"):
        try:
            return re.search(pattern[3:], key) is not None
        except re.error:
            return False
    return fnmatch.fnmatchcase(key, pattern)


def matches_any(key: str, patterns) -> bool:
    """True when `key` matches at least one pattern in `patterns`."""
    return any(wildcard_match(key, p) for p in patterns)


def is_wildcard_key(key: str) -> bool:
    """True when the key itself contains a '*' wildcard anywhere."""
    return "*" in key


def keyword_in_key(keyword: str, key: str) -> bool:
    """True when `keyword` appears in `key` as a dot-separated segment.

    Examples (keyword -> key -> result):
        op      -> minecraft.command.op        -> True  (trailing segment)
        give    -> minecraft.command.give      -> True  (trailing segment)
        lp      -> lp.user.permission.set      -> True  (first segment)
        luckperms -> luckperms.user.permission.set -> True (first segment)
        ban     -> essentials.banip            -> False (segment is 'banip', not 'ban')
    """
    kw = keyword.lower().strip().strip("*").strip(".")
    if not kw:
        return key == "*"
    k = key.lower()
    segments = k.split(".")
    if kw in segments:
        return True
    if k == kw or k.endswith("." + kw):
        return True
    if segments and segments[0] == kw:
        return True
    return False
