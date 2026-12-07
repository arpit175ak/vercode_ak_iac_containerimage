"""Local PoC strict JSON security boundary."""

import json
import math

MAX_JSON_DEPTH = 64
MAX_INTEGER_DIGITS = 128
MAX_JSON_BYTES = 100 * 1024 * 1024


class StrictJSONError(ValueError):
    pass


def reject_duplicates(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise StrictJSONError("Duplicate JSON key")

        result[key] = value

    return result


def reject_constant(value):
    raise StrictJSONError("Invalid numeric constant")


def parse_float(value):
    number = float(value)

    if not math.isfinite(number):
        raise StrictJSONError("Non-finite numeric value")

    return number


def parse_integer(value):
    if len(value.lstrip("-")) > MAX_INTEGER_DIGITS:
        raise StrictJSONError("Integer exceeds limit")

    return int(value)


def validate_depth(text, max_depth=MAX_JSON_DEPTH):
    depth = 0
    quoted = False
    escaped = False

    for char in text:

        if quoted:
            if escaped:
                escaped = False
            elif char == chr(92):
                escaped = True
            elif char == '"':
                quoted = False

            continue

        if char == '"':
            quoted = True

        elif char in "[{":
            depth += 1

            if depth > max_depth:
                raise StrictJSONError(
                    "JSON nesting exceeds limit"
                )

        elif char in "]}":
            depth -= 1


def loads(raw, max_bytes=MAX_JSON_BYTES):

    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise StrictJSONError("JSON size exceeds limit")

        text = raw.decode("utf-8", errors="strict")

    elif isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_bytes:
            raise StrictJSONError("JSON size exceeds limit")

        text = raw

    else:
        raise StrictJSONError("Unsupported JSON input")

    if not text.strip():
        raise StrictJSONError("Empty JSON input")

    validate_depth(text)

    return json.loads(
        text,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
        parse_float=parse_float,
        parse_int=parse_integer
    )
