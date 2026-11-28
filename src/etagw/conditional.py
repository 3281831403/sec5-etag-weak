"""Entity-tag parsing and conditional request evaluation.

Entity-tags carry a weakness flag and an opaque string.  Weak comparison
ignores the weakness flag while strong comparison never matches a weak tag.
Conditional evaluation returns the status that must be sent together with the
representation body that may be attached to it.
"""

from __future__ import annotations

import datetime
import email.utils


def parse_etag(value):
    """Parse one entity-tag into its weakness flag and opaque string."""
    if value is None:
        return None
    text = str(value).strip()
    weak = False
    if text.startswith("W/"):
        weak = True
        text = text[2:]
    if len(text) < 2 or not text.startswith('"') or not text.endswith('"'):
        return (weak, text)
    opaque = text[1:-1]
    if '"' in opaque:
        return None
    for char in opaque:
        if ord(char) < 0x20 or ord(char) == 0x7F:
            return None
    return (weak, text)


def normalize(value):
    """Return the canonical spelling of an entity-tag."""
    parsed = parse_etag(value)
    if parsed is None:
        return None
    weak, opaque = parsed
    return ("W/" if weak else "") + '"' + opaque + '"'


def compare(a, b):
    """Weak comparison: opaque strings are compared, weakness is ignored."""
    left = parse_etag(a)
    right = parse_etag(b)
    if left is None or right is None:
        return False
    return left[1] == right[1]


def _strong_equal(a, b):
    left = parse_etag(a)
    right = parse_etag(b)
    if left is None or right is None:
        return False
    if left[0] or right[0]:
        return False
    return left[1] == right[1]


def _split_list(value):
    """Split a comma separated entity-tag list."""
    return [item.strip() for item in str(value).split(",") if item.strip()]


def _to_epoch(value):
    """Convert an HTTP-date or datetime to seconds since the epoch."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        moment = value
    elif isinstance(value, (int, float)):
        return int(value)
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            moment = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        if moment is None:
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def _header(headers, name):
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            if isinstance(value, (list, tuple)):
                return ", ".join(str(item) for item in value)
            return str(value)
    return None


def evaluate(conditions, headers):
    """Return ``(status, body)`` for one conditional request."""
    conditions = conditions or {}
    headers = headers or {}
    current = conditions.get("etag")
    body = conditions.get("body")
    last_modified = conditions.get("last_modified")

    if_match = _header(headers, "if-match")
    if if_match is not None:
        matched = False
        for token in _split_list(if_match):
            if compare(token, current):
                matched = True
                break
        if not matched:
            return (412, None)

    modified_since = _header(headers, "if-modified-since")
    if modified_since is not None:
        ims = _to_epoch(modified_since)
        lm = _to_epoch(last_modified)
        if ims is not None and lm is not None and lm <= ims:
            return (304, body)

    if_none_match = _header(headers, "if-none-match")
    if if_none_match is not None:
        matched = False
        for token in _split_list(if_none_match):
            if _strong_equal(token, current):
                matched = True
                break
        if matched:
            return (304, body)
        return (200, body)
    return (200, body)


def batch_evaluate(items):
    """Evaluate several independent ``(conditions, headers)`` pairs."""
    results = []
    shared = None
    for conditions, headers in items:
        if shared is None:
            shared = conditions
        results.append(evaluate(shared, headers))
    return results