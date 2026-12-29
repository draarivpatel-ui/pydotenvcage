# pydotenvcage

Zero-dependency strict dotenv security firewall for Python 3.9 and newer.

pydotenvcage parses `.env` content as hostile input. It blocks shell command substitution, runtime loader hijacking keys, duplicate key shadowing, silent environment replacement, malformed quoting, unbounded expansion work, circular `${VAR}` references, control characters, bidirectional Unicode controls, and secret material leaked into example or committed files.

## Install

```bash
python3 -m pip install pydotenvcage
```

For a source checkout, use `python3 -m pip install .`.

## Quick start

```python
from pydotenvcage import parse_dotenv, safe_load

parsed = parse_dotenv("PORT=8080\nHOST=localhost\n")
print(parsed.values["PORT"])

result = safe_load(
    "PORT=8080\n",
    target={},
    schema={
        "required": ["PORT"],
        "keys": {"PORT": {"type": "integer", "min": 1, "max": 65535}},
    },
)
print(result.loaded, result.skipped)
```

`safe_load` is transactional. The file is parsed, security checked, expanded, and schema validated before any key is written. `override` is `False` by default, so existing environment keys are skipped and reported rather than silently replaced.

## API

### `parse_dotenv(input_data, **options)`

Parses a string or UTF-8 bytes and returns `ParseResult` with:

- `values`: first-value key mapping after bounded expansion.
- `entries`: key, value, quote style, line, and export metadata.
- `references`: variable expansion references by key.

It raises `DotenvCageError` on the first error and attaches the full `findings` tuple.

### `audit_dotenv(input_data, context="runtime", **options)`

Returns an `AuditReport` instead of raising for bad input. Contexts are `runtime`, `example`, and `committed`; any other context raises `DotenvCageError`. Secret-shaped values are warnings in runtime context because real local secrets are expected there. They are errors in example and committed contexts.

### `safe_load(input_data=None, **options)`

Loads values into `os.environ` or a caller-supplied mutable `target` mapping. Input is content by default. Pass `input_type="path"` or `path=` to read a file.

```python
safe_load(
    ".env.production",
    input_type="path",
    override=False,
    on_existing="error",
    schema=schema,
)
```

### `redact_dotenv(input_data, placeholder="<redacted>")`

Redacts assignment values while preserving comments and unassigned lines. Lines that only other loaders read as an assignment, such as `A.B=x` or `A: x`, are redacted as well. Comments are kept as they are, so check them before you share the output. String input returns a redacted string. A values mapping returns a redacted values mapping. Multiline quoted payloads and private key blocks are removed rather than partially leaked.

### `diff_dotenv(left, right, redact=True, **options)`

Compares two dotenv sources, parse results, or values mappings. Values are redacted by default without hashes, lengths, or other brute-forceable fingerprints. Pass `redact=False` only when exposing values is safe.

### `validate_schema(values, schema)`

Strict typed validation for required and optional keys. Supported types are `string`, `integer`, `number`, `boolean`, `enum`, `url`, `json`, `semver`, and `secret`. The `secret` type refuses well-known placeholders and a value that repeats one character. Unknown keys are rejected unless `allowUnknown` is true.

## Security behavior

The strict parser rejects or reports:

- `$(` and backtick shell substitution markers.
- Loader, shell, and runtime control keys such as `PATH`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `PROMPT_COMMAND`, and `IFS`. The list also covers less known keys such as `NODE_PATH`, `JAVA_TOOL_OPTIONS`, and `GIT_CONFIG_COUNT`; it cannot name every such key.
- Prototype and introspection keys such as `__proto__`, `constructor`, `prototype`, and dunder-form keys.
- Duplicate keys, including case-only variants that shadow across platforms.
- Raw control characters, NUL bytes, carriage-return smuggling, bidirectional controls, and zero-width formatting.
- Unterminated quotes, unsupported escapes, trailing content after a quote, and multiline values unless `allow_multiline=True`.
- Undefined, malformed, circular, too-deep, too-large, or too-frequent variable expansion.
- Symlinked, non-regular, oversized, or concurrently swapped dotenv files when loading from a path.
- Secret-shaped cloud keys, repository tokens, payment keys, private keys, JWTs, and database URLs with embedded passwords when auditing, including shadowed duplicate values. Comments are checked too, except for sample database URLs.

Expansion is bounded and enabled by default. Only braced `${NAME}` references expand. Use `\${NAME}` for a literal reference. The backslash is only removed when `NAME` is a valid key, so `\${100}` and a pattern like `\${1,3}` keep it. External expansion values are not read from the real process environment unless supplied through `expansion_env`.

## Parser dialect

Accepted lines are blank lines, comments, and strict assignments:

```dotenv
# comment
PORT=8080
HOST="localhost"
export MODE=production
```

Keys must match `[A-Za-z_][A-Za-z0-9_]*`. Unquoted values may contain spaces and use ` #` for an inline comment; a `#` at the very start of an unquoted value also starts a comment, so quote values such as `"#ff0000"`. Single quotes do not process backslash escapes, but `${NAME}` expansion still applies inside them, so use `\${NAME}` there too for a literal reference. Double quotes support `\\`, `\"`, `\'`, `\$`, `\n`, `\r`, and `\t` escapes, but decoded control characters are rejected unless the relevant bounded multiline behavior is explicitly enabled.

CRLF line endings are accepted as line endings. Bare carriage returns are rejected. Input is bounded to 64 KiB, 1024 lines, 256 assignments, 128-byte keys, and 8192-byte values by default. Limits can be tightened through the `limits` mapping; they cannot be disabled.

### Moving from different Python loaders

For a file shared across applications, use one assignment per key, omit spaces around `=`, quote leading hashes, and put comments on their own lines. Even a line that parses everywhere can yield different values.

These examples compare `parse_dotenv` with `python-dotenv` 1.2.4 (`dotenv_values`, interpolation off) and `django-environ` 0.14.0 (`Env.read_env`, overwrite on, default comment handling). Each example starts with `NAME` unset. The table describes parsing only, before application settings or type conversion.

| Input | pydotenvcage | python-dotenv | django-environ |
| --- | --- | --- | --- |
| `export NAME=demo` | `demo` | `demo` | `demo` |
| `NAME = demo` | `demo` | `demo` | Ignored |
| `NAME=#fff` | Empty string | `#fff` | `#fff` |
| `NAME=blue # note` | `blue` | `blue` | `blue # note` |
| `NAME` | Rejected | `None` | Ignored |
| `NAME=one` followed by `NAME=two` | Rejected | `two` | `two` |

To keep the colour literal, write `NAME="#fff"`. For a bare key, remove the line to leave it unset or write `NAME=` for an explicit empty string. Resolve duplicate definitions before loading the file. Pick the intended value explicitly instead of depending on which assignment wins.

## CLI

```sh
pydotenvcage audit .env --committed
pydotenvcage parse .env
pydotenvcage redact .env
pydotenvcage diff .env .env.production
pydotenvcage validate .env --schema schema.json
python3 -m pydotenvcage --version
```

`parse` and `diff` redact values unless `--show-values` is explicitly passed. Audit exits 1 when errors are present. Usage errors exit 2.

### Bounded semantic-version schema values

Use `{"keys": {"RELEASE": {"type": "semver"}}}` with `validate_schema`,
`safe_load(..., schema=...)`, or a JSON schema file passed to
`pydotenvcage validate config.env --schema schema.json`.

The validator accepts `major.minor.patch`, optional `-prerelease` and optional
`+build.metadata`, with a maximum of 256 ASCII characters checked before the
regular expression. Core numbers and numeric prerelease identifiers cannot have
leading zeros; build identifiers may (for example `1.2.3+001`). Prefix `v`,
whitespace, empty identifiers and incomplete versions are rejected. Values stay
strings: this validates syntax, not version precedence or dependency ranges.
As with other schema types, explicit `allowEmpty: true` permits empty values.
Validation failures happen before `safe_load` writes any target environment keys.

## Examples

See `examples/basic_load.py`, `examples/audit_and_redact.py`, and `examples/schema_and_diff.py`.

## License

MIT
