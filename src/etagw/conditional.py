"""Entity-tag parsing and conditional request evaluation.

Entity-tags carry a weakness flag and an opaque string.  Weak comparison
ignores the weakness flag while strong comparison never matches a weak tag.
Conditional evaluation returns the status that must be sent together with the
representation body that may be attached to it.
"""

from __future__ import annotations

import datetime
import email.utils
import math
import unicodedata


def _as_text(value):
    """Return ``value`` as text, or ``None`` when it cannot be one."""
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode("latin-1")
        except UnicodeDecodeError:  # pragma: no cover - latin-1 never fails
            return None
    return str(value)


def _invalid_opaque(char):
    """Return whether a character is forbidden inside an opaque string."""
    return char == '"' or unicodedata.category(char) == "Cc"


def parse_etag(value):
    """Parse one entity-tag into its weakness flag and opaque string.

    Returns ``(weak, opaque)`` for a well formed tag and ``None`` for an
    illegal one.  Surrounding whitespace is not part of the tag identity, the
    weakness marker is the exact spelling ``W/`` and the opaque string is
    wrapped by exactly one pair of double quotes.
    """
    text = _as_text(value)
    if text is None:
        return None
    text = text.strip()
    if not text:
        return None
    weak = False
    if text.startswith("W/"):
        weak = True
        text = text[2:]
    if len(text) < 2 or not text.startswith('"') or not text.endswith('"'):
        return None
    opaque = text[1:-1]
    for char in opaque:
        if _invalid_opaque(char):
            return None
    return (weak, opaque)


def normalize(value):
    """Return the canonical spelling of an entity-tag, or ``None``."""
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
    """Strong comparison: both tags must be strong and their opaque equal."""
    left = parse_etag(a)
    right = parse_etag(b)
    if left is None or right is None:
        return False
    if left[0] or right[0]:
        return False
    return left[1] == right[1]


def _split_list(value):
    """Split an entity-tag list, ignoring commas inside quoted strings.

    A quote only opens a quoted string at the start of an element (after the
    optional ``W/`` marker); every other element simply ends at the next
    comma, so one malformed element can never swallow its neighbours.
    """
    text = _as_text(value) or ""
    items = []
    index = 0
    length = len(text)
    while index < length:
        while index < length and (text[index].isspace() or text[index] == ","):
            index += 1
        if index >= length:
            break
        start = index
        probe = index + 2 if text.startswith("W/", index) else index
        if probe < length and text[probe] == '"':
            probe += 1
            while probe < length and text[probe] != '"':
                probe += 1
            if probe < length:
                probe += 1  # include the closing quote
            while probe < length and text[probe] != ",":
                probe += 1
            index = probe
        else:
            while index < length and text[index] != ",":
                index += 1
        item = text[start:index].strip()
        if item:
            items.append(item)
    return items


def _to_epoch(value):
    """Convert an HTTP-date or datetime to seconds since the epoch."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        moment = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    else:
        text = str(value).strip()
        if not text:
            return None
        try:
            moment = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if not isinstance(moment, datetime.datetime):
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    try:
        return moment.timestamp()
    except (OverflowError, OSError, ValueError):
        return None


def _header(headers, name):
    """Return a header value, case-insensitively merging repeated lines."""
    if headers is None:
        return None
    if hasattr(headers, "items"):
        pairs = list(headers.items())
    else:
        try:
            pairs = list(headers)
        except TypeError:
            return None
    target = name.lower()
    values = []
    for key, value in pairs:
        key_text = _as_text(key)
        if key_text is None or key_text.strip().lower() != target:
            continue
        if isinstance(value, (list, tuple)):
            for item in value:
                text = _as_text(item)
                if text is not None:
                    values.append(text)
        else:
            text = _as_text(value)
            if text is not None:
                values.append(text)
    if not values:
        return None
    return ", ".join(values)


def evaluate(conditions, headers):
    """Return ``(status, body)`` for one conditional request."""
    conditions = conditions or {}
    headers = headers or {}
    current = conditions.get("etag")
    body = conditions.get("body")
    last_modified = conditions.get("last_modified")

    # A representation is present when the conditions carry any of its
    # metadata; an empty mapping means there is nothing to validate against.
    exists = (
        current is not None
        or last_modified is not None
        or body is not None
    )

    # 1. If-Match: ``*`` passes whenever a representation exists, otherwise
    #    every candidate is matched with strong comparison and one hit is
    #    enough.  Nothing matching means 412.
    if_match = _header(headers, "if-match")
    if if_match is not None:
        if if_match.strip() == "*":
            if not exists:
                return (412, None)
        else:
            matched = False
            for token in _split_list(if_match):
                if _strong_equal(token, current):
                    matched = True
                    break
            if not matched:
                return (412, None)

    # 2. If-None-Match: ``*`` hits whenever a representation exists.  A
    #    present header that does not hit forces 200 and hides
    #    If-Modified-Since entirely.
    if_none_match = _header(headers, "if-none-match")
    if if_none_match is not None:
        if if_none_match.strip() == "*":
            if exists:
                return (304, None)
            return (200, body)
        matched = False
        for token in _split_list(if_none_match):
            if compare(token, current):
                matched = True
                break
        if matched:
            return (304, None)
        return (200, body)

    # 3. If-Modified-Since is only consulted when If-None-Match is absent.
    #    Comparisons happen at whole second precision; an unparseable date
    #    simply does not hit.
    modified_since = _header(headers, "if-modified-since")
    if modified_since is not None:
        ims = _to_epoch(modified_since)
        lm = _to_epoch(last_modified)
        if ims is not None and lm is not None:
            if math.trunc(lm) <= math.trunc(ims):
                return (304, None)

    return (200, body)


def batch_evaluate(items):
    """Evaluate several independent ``(conditions, headers)`` pairs."""
    return [evaluate(conditions, headers) for conditions, headers in items]
