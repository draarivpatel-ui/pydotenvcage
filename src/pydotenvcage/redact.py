"""Best-effort redaction for dotenv text and values mappings."""
from __future__ import annotations

import re
from collections.abc import Mapping as MappingABC
from typing import Dict, Mapping, Optional, Union

from .errors import ERROR_CODES, DotenvCageError

ASSIGNMENT = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$")
# Lines that this package refuses, but that other loaders read as an assignment.
LOOSE_ASSIGNMENT = re.compile(r"^(\s*)(?!\s)('[^']+'\s*|(?:[^#=:]|:(?!\s))+)((?:=|:(?=\s))\s*)(.*)$")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
DEFAULT_PLACEHOLDER = "<redacted>"


def _split_unquoted_comment(rest: str):
    for index, ch in enumerate(rest):
        if ch == "#" and (index == 0 or rest[index - 1] in (" ", "\t")):
            return rest[:index], rest[index:]
    return rest, ""


def _closing_comment(text: str, quote: str, start_index: int = 1) -> Optional[str]:
    """Return None for an open quote, or the comment after a closed value."""
    for index in range(start_index, len(text)):
        if text[index] != quote:
            continue
        slashes = 0
        cursor = index - 1
        while cursor >= 0 and text[cursor] == "\\":
            slashes += 1
            cursor -= 1
        if slashes % 2:
            if quote == "'":
                return ""
            continue
        trailing = text[index + 1:]
        # Like after a value without quotes, a comment needs a space or a tab before it.
        if quote != "`" and trailing[:1] in (" ", "\t") and trailing.lstrip(" \t").startswith("#"):
            return trailing
        return ""
    return None


def redact_dotenv(input_data: Union[str, bytes, bytearray, Mapping[str, str]], *, placeholder: str = DEFAULT_PLACEHOLDER):
    if not isinstance(placeholder, str) or not placeholder or len(placeholder) > 128:
        raise DotenvCageError(ERROR_CODES["INVALID_INPUT"], "placeholder must be 1 to 128 characters")
    if isinstance(input_data, MappingABC):
        return {key: ("" if value == "" else placeholder) for key, value in input_data.items()}
    if isinstance(input_data, (bytes, bytearray)):
        text = bytes(input_data).decode("utf-8", "replace")
    elif isinstance(input_data, str):
        text = input_data
    else:
        raise DotenvCageError(ERROR_CODES["INVALID_INPUT"], "input must be a string, bytes, or values mapping")
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    output = []
    in_private_key = False
    if lines[0].startswith("\ufeff"):
        output_prefix = "\ufeff"
        lines[0] = lines[0][1:]
    else:
        output_prefix = ""
    skip_multiline = False
    multiline_quote = ""
    skip_until = ""
    last_key_end = max((index for index, line in enumerate(lines) if _PEM_END.search(line)), default=-1)
    for index, line in enumerate(lines):
        if skip_until:
            if skip_until in line:
                skip_until = ""
            continue
        if skip_multiline:
            comment = _closing_comment(line, multiline_quote, 0)
            if comment is not None:
                output[-1] += comment
                skip_multiline = False
            continue
        if in_private_key:
            in_private_key = _PEM_END.search(line) is None
            continue
        match = ASSIGNMENT.match(line) or LOOSE_ASSIGNMENT.match(line)
        # A comment that only mentions a BEGIN marker must not swallow the file.
        closes_later = index < last_key_end or not line.lstrip().startswith("#")
        if closes_later and _PEM_BEGIN.search(line) and not _PEM_END.search(line) and not (match and match.group(4)[:1] in ("'", '"', "`")):
            in_private_key = True
        if match is None:
            output.append(line)
            continue
        prefix = match.group(1) + match.group(2) + match.group(3)
        rest = match.group(4)
        if not rest:
            output.append(line)
            continue
        first = rest[0]
        triple = rest[:3] if rest[:3] in ("\"\"\"", "'''") else ""
        if triple and triple not in rest[3:]:
            output.append(prefix + triple + placeholder + triple)
            skip_until = triple
            continue
        if first in ("'", '"', "`"):
            output.append(prefix + first + placeholder + first)
            comment = _closing_comment(rest, first)
            if comment is None:
                skip_multiline = True
                multiline_quote = first
            else:
                output[-1] += comment
            continue
        value, comment = _split_unquoted_comment(rest)
        value = value.rstrip(" \t")
        if not value:
            output.append(prefix + comment)
        else:
            output.append(prefix + placeholder + (" " + comment if comment else ""))
    return output_prefix + "\n".join(output)
