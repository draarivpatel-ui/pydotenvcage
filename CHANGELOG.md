# Changelog

## 1.2.2 - 2026-12-28

- On Windows, `read_dotenv_file_secure` and `safe_load` with a path refuse a dotenv file that is a symbolic link, as they already do on Linux and macOS. Windows has no `O_NOFOLLOW`, so the link was followed there.

## 1.2.1 - 2026-12-26

- `redact_dotenv` keeps a comment after a quoted value when a space or tab comes before `#`, including after a multiline value. Text immediately after the closing quote is still removed with the value.
- The README explains parsing differences from python-dotenv and django-environ, with migration examples for shared files.

## 1.2.0 - 2026-12-24

- `validate_schema` now refuses well-known placeholders for the `secret` type, such as `your-api-key-here`, `YourSecretHere` and `p-a-s-s-w-o-r-d`. Case, spaces, underscores and hyphens make no difference, and the list is the one of `envcage`. It also refuses a value that repeats one character, such as `0000000000000000`.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Exported `__version__` from the package root.

## 1.1.0

- `\$` inside double quotes now decodes to `$` when no `{` follows, instead of keeping the backslash. python-dotenv keeps it.
- README describes how a leading `#` and single quotes really parse.
- More keys that load or run code are rejected, for example `NODE_PATH`, `JAVA_TOOL_OPTIONS`, `DOTNET_STARTUP_HOOKS` and `GIT_CONFIG_COUNT`. Allow the ones you need with `allow_runtime_keys`.
- The secret audit covers comments, GitLab tokens, PGP private keys and more URL forms with a password, and takes linear time.
- `audit_dotenv` refuses an unknown `context`.
- `redact_dotenv` handles a byte order mark, multiline values in triple quotes or backticks, unquoted private keys, and lines that only other loaders read as assignments.
- Schema checks refuse a trailing line break in `integer`, `number` and `url` values, `NaN` and `Infinity` in `json`, HTTP URLs with a space in the host, web addresses with an invalid port, and a `protocols` rule that is not a list.
- More invisible characters are rejected.
- Text with an unpaired surrogate is a finding instead of a raw `UnicodeEncodeError`.
- One key given to `allow_runtime_keys` as a plain string allows exactly that key.

## 1.0.0

Initial local release candidate.

- Strict bounded dotenv parser with duplicate-key, quoting, control-character, Unicode, and line-ending defenses.
- Bounded `${VAR}` expansion with undefined-reference, depth, step-count, output-size, and circular-reference enforcement.
- Loader, runtime, shell substitution, prototype and introspection key, transport-command key, and process environment shadowing defenses.
- Secret-material detectors for cloud keys, repository tokens, payment keys, private keys, JWTs, and credentialed database URLs.
- Safe environment loading with `override=False` by default.
- Typed schema validation, redaction, diffing, CLI, examples, type markers, wheel, and source distribution checks.

- Fail-closed regular-file loading, fingerprint-free redacted diffs, edge-free diagnostic redaction, case-variant duplicate rejection, and byte-budgeted expansion output.
