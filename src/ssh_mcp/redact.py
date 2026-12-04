"""Opt-in masking of secrets in text returned from remote hosts.

Applied by the MCP tools to their final result string when
``Settings.redact_output`` is true (default false). This is deliberately
separate from ``ssh._redact_secrets``, which scrubs *commands* for logging and
is superlinear on large input; remote output can be up to
``max_output_bytes`` (10 MiB at most) per stream, so every pattern here must
run in time linear in the text length.

How linearity is kept (Python's ``re`` has no timeout, so this is by
construction, not by measurement alone):

* no nested quantifiers and no alternation whose branches can match the same
  characters at the same position;
* every unbounded repetition is a negated character class that stops at a
  delimiter the *next* part of the pattern needs, so a failed attempt re-scans
  at most up to that delimiter, and attempts at later start positions begin
  past it;
* the key names are plain literals, not preceded by a ``\\w*`` that every start
  position would rescan.

Deliberately NOT masked, because they are needed to diagnose problems:
logins, e-mail addresses, IP addresses and host names. Only the secret part
of a URL's userinfo is masked, never the user.

Known limits: the rules are heuristic. A secret that carries no key name
(a bare token printed on its own line), or one split across the output
truncation marker, is not recognised. Key names match as the tail of a longer
name on purpose (``PGPASSWORD``, ``dbPassword``, ``REDISPASS``), so a
harmless name that merely ends in one of them (``bypass=1``) is masked too.
The exception is ``pwd``: ``PWD=/home/x`` and ``OLDPWD=/tmp`` (a value
starting with ``/``) stay visible, so a password that begins with ``/`` after
``pwd=`` is not masked.
"""

from __future__ import annotations

import re

_FLAGS = re.IGNORECASE

# The ``[... output truncated at N bytes]`` marker ssh.py appends after a cut
# stream. Secrets are masked up to it, never across it, so the reader can still
# see why the output stopped.
_TRUNCATION = r"\n\[\.\.\. output truncated at \d+ bytes\]"

# Rule 1: PEM private key, BEGIN line through the matching END line.
# An unterminated block (output truncated mid-key) is masked up to the first
# of: the truncation marker, a blank line, a line starting ``Exit code:`` or
# the end of the text — so stderr, the exit line and later servers of a group
# result survive. The legacy encrypted layout (``Proc-Type:`` / ``DEK-Info:``
# headers, then a blank line, then the body) is skipped over explicitly so
# that blank line does not end a complete block early.
_PEM_STOP = r"\n[ \t\r]*\n|\nExit code:|" + _TRUNCATION
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
    r"(?:(?:\n(?:Proc-Type|DEK-Info):[^\n]*)+(?:\n[ \t\r]*\n)?)?"
    r"[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"
    r"|(?=" + _PEM_STOP + r")"
    r"|\Z)",
    _FLAGS,
)

# A quoted string, escape-aware (``\"`` does not close it) and single-line.
# Masked through the closing quote; when the closing quote never comes because
# the stream was truncated, through to the truncation marker / end of text —
# including a lone trailing backslash cut off right before it. Any other
# unclosed quote does not match here and falls back to an unquoted run, so a
# stray quote cannot swallow the rest of the output.
_END_OF_STREAM = r"(?=" + _TRUNCATION + r"|\Z)"
_DQ = r'"[^"\\\n]*(?:\\.[^"\\\n]*)*(?:"|\\?' + _END_OF_STREAM + r")"
_SQ = r"'[^'\\\n]*(?:\\.[^'\\\n]*)*(?:'|\\?" + _END_OF_STREAM + r")"

# Rule 3a: ``Authorization: <scheme> <value>`` — the header name and separator
# stay, everything after them (a quoted string, else the rest of the line, so
# multi-field schemes such as Digest are covered) is masked. An unquoted value
# stops at a quote that closes nothing, so ``curl -H "Authorization: Bearer x"
# https://host/`` keeps its closing ``"`` and the URL; balanced double-quoted
# segments inside it (Digest's ``username="bob", response="ff"``) are part of
# the value.
_AUTHORIZATION = re.compile(
    r"""(authorization["']?[ \t]*[:=][ \t]*)(?:"""
    + _DQ
    + "|"
    + _SQ
    + r"""|["']?[^\r\n"']+(?:"[^"\r\n]*"[^\r\n"']*)*)""",
    _FLAGS,
)

# Rule 3b: a bare ``Bearer <token>`` outside any Authorization header.
_BEARER = re.compile(
    r"(?<![A-Za-z0-9])(bearer[ \t]+)[A-Za-z0-9._~+/=-]+",
    _FLAGS,
)

# Rule 4: the password in a URL's userinfo, ``scheme://user:pass@host``; the
# user stays. Only the authority is parsed — it ends at ``/``, ``?``, ``#`` or
# whitespace — so ``host:8080?mail=a@b.com`` (port, then a query-string
# e-mail) is never read as credentials. The password runs to the LAST ``@`` of
# the authority, so one containing a raw ``@`` is masked whole. A userinfo
# without a password (``ssh://git@host``) and a plain ``host:port`` authority
# do not match. Anchored on ``://`` rather than the scheme, so no start
# position has to scan a scheme-shaped run.
_URL_CREDENTIALS = re.compile(r"(://[^\s/?#@:\"'<>]*:)[^\s/?#\"'<>]*@")

# Rule 2: ``key=value`` / ``key: value`` (also JSON/YAML ``"key": "value"``).
# Key names match anywhere, including as the tail of a longer name, so
# ``PGPASSWORD``, ``dbPassword``, ``"accessToken"`` and ``SECRET_KEY`` are
# covered. ``pass`` and ``passwd`` are too common in ordinary logs and
# ``/etc/passwd`` lines to take a ``:`` separator, so they take only ``=``.
# There is no bare ``auth`` key (``auth: user=<bob>`` is a log line, not a
# secret); ``Authorization`` is rule 3. The value is a quoted string or a run
# of characters up to whitespace or one of ``,;&`` — which covers connection
# strings (``Password=x;``) and query strings (``?token=x&``).
_KEYS_ANY_SEPARATOR = (
    r"password|passphrase|secret(?:[_-]?access)?(?:[_-]?key(?:[_-]?base)?)?"
    r"|token|api[_-]?key|access[_-]?key|client[_-]?secret"
)
# ``pwd`` is the shell's working directory as often as it is a password
# (``PWD=/home/x``, ``OLDPWD=/tmp`` in ``env`` output), so a value that starts
# with ``/`` (optionally quoted) is left alone for it alone.
_SEPARATOR = r"[\"']?[ \t]*[=:]"
_KEY_VALUE = re.compile(
    r"((?:(?:"
    + _KEYS_ANY_SEPARATOR
    + r")"
    + _SEPARATOR
    + r"|pwd"
    + _SEPARATOR
    + r"(?![ \t]*[\"']?/)"
    + r"|(?:passwd|pass)[\"']?[ \t]*=)[ \t]*)"
    # A value that is already a masked URL password (``[REDACTED]@host``, from
    # rule 4 running first) is skipped: ``https://token:pw@host/x`` must keep
    # its host, not be erased by the ``token:`` key.
    + r"(?!\[REDACTED\]@)"
    + r"(?:"
    + _DQ
    + "|"
    + _SQ
    + r"|[^\s,;&]+)",
    _FLAGS,
)


def redact_output(text: str) -> str:
    """Mask secrets in ``text`` and return the result.

    Rules, applied in this order:

    1. PEM private keys -> ``[REDACTED PRIVATE KEY]``.
    2. ``Authorization: ...`` -> ``Authorization: [REDACTED]`` and
       ``Bearer <token>`` -> ``Bearer [REDACTED]``.
    3. URL credentials ``scheme://user:pass@host`` ->
       ``scheme://user:[REDACTED]@host``.
    4. ``key=value`` / ``key: value`` for password, passphrase, pwd, secret
       (also ``secret_key`` / ``secret_access_key``), token, api_key,
       access_key and client_secret, plus ``pass`` / ``passwd`` with ``=``
       only (case-insensitive, also as the tail of a longer name) -> the key
       and separator are kept, the value becomes ``[REDACTED]``.

    Runs in time linear in ``len(text)`` and is idempotent.
    """
    text = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    text = _AUTHORIZATION.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1[REDACTED]", text)
    text = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", text)
    return _KEY_VALUE.sub(r"\1[REDACTED]", text)
