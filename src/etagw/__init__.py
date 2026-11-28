"""Public interface for the sec5-etag-weak exercise."""

from .conditional import (
    batch_evaluate,
    compare,
    evaluate,
    normalize,
    parse_etag,
)

__all__ = [
    "parse_etag",
    "compare",
    "evaluate",
    "normalize",
    "batch_evaluate",
]