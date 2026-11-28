"""Public smoke tests for conditional requests."""

from __future__ import annotations

from etagw import evaluate, normalize

LAST_MODIFIED = "Wed, 21 Oct 2015 07:28:00 GMT"


def test_matching_if_none_match_replies_without_body() -> None:
    result = evaluate({"etag": '"v1"', "body": b"hello"}, {"If-None-Match": '"v1"'})
    assert result == (304, None)


def test_if_match_rejects_a_weak_validator() -> None:
    result = evaluate({"etag": '"v1"', "body": b"hello"}, {"If-Match": 'W/"v1"'})
    assert result == (412, None)


def test_normalize_keeps_the_canonical_spelling() -> None:
    assert normalize('  W/"v1"  ') == 'W/"v1"'


def test_wildcard_if_none_match_matches_any_representation() -> None:
    result = evaluate({"etag": '"v1"', "body": b"hello"}, {"If-None-Match": "*"})
    assert result == (304, None)


def test_if_none_match_takes_priority_over_the_date() -> None:
    conditions = {"etag": '"v1"', "last_modified": LAST_MODIFIED, "body": b"hello"}
    headers = {
        "If-None-Match": '"v2"',
        "If-Modified-Since": "Thu, 22 Oct 2015 07:28:00 GMT",
    }
    assert evaluate(conditions, headers) == (200, b"hello")