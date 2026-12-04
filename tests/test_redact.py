"""Tests for ``ssh_mcp.redact.redact_output`` and the ``redact_output`` setting."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from ssh_mcp.config import ConfigError, ServerRegistry
from ssh_mcp.models import Settings
from ssh_mcp.redact import redact_output

_MIB = 1024 * 1024
# Measured around 0.1 s for the worst case below; the bound is generous so a
# slow CI runner does not flake, yet a quadratic regression (minutes on 1 MiB)
# still fails it.
_TIME_BOUND_S = 5.0


def _pem(kind: str = "RSA ", body: str = "abc") -> str:
    """A complete (fake) PEM block, assembled from parts."""
    dashes = "-" * 5
    return (
        f"{dashes}BEGIN {kind}PRIVATE KEY{dashes}\n{body}\n"
        f"{dashes}END {kind}PRIVATE KEY{dashes}"
    )


def _begin(kind: str = "RSA ") -> str:
    """Just the BEGIN line of a PEM private key (a truncated block)."""
    dashes = "-" * 5
    return f"{dashes}BEGIN {kind}PRIVATE KEY{dashes}"


class TestPemPrivateKey:
    def test_full_block_replaced(self) -> None:
        text = f"before\n{_pem()}\nafter"

        assert redact_output(text) == "before\n[REDACTED PRIVATE KEY]\nafter"

    @pytest.mark.parametrize("kind", ["RSA ", "EC ", "DSA ", "ENCRYPTED ", ""])
    def test_header_variants(self, kind: str) -> None:
        assert redact_output(_pem(kind)) == "[REDACTED PRIVATE KEY]"

    def test_case_insensitive(self) -> None:
        assert redact_output(_pem().lower()) == "[REDACTED PRIVATE KEY]"

    def test_two_blocks_each_replaced(self) -> None:
        block = _pem()

        assert redact_output(f"{block}\nmid\n{block}") == (
            "[REDACTED PRIVATE KEY]\nmid\n[REDACTED PRIVATE KEY]"
        )

    def test_truncated_block_runs_to_end_of_text(self) -> None:
        text = "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nQ2xmZ"  # gitleaks:allow (synthetic fixture)

        assert redact_output(text) == "x\n[REDACTED PRIVATE KEY]"

    def test_truncated_block_keeps_truncation_marker(self) -> None:
        text = (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA"
            "\n[... output truncated at 1024 bytes]"
        )

        out = redact_output(text)

        assert out == "[REDACTED PRIVATE KEY]\n[... output truncated at 1024 bytes]"
        assert "MIIEow" not in out

    def test_public_key_block_untouched(self) -> None:
        text = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"

        assert redact_output(text) == text

    def test_unterminated_block_stops_at_blank_line(self) -> None:
        text = f"{_begin()}\nMIIEow\n\nSTDERR:\nerr\n\nExit code: 1 (5ms)"

        assert redact_output(text) == (
            "[REDACTED PRIVATE KEY]\n\nSTDERR:\nerr\n\nExit code: 1 (5ms)"
        )

    def test_unterminated_block_stops_at_exit_code_line(self) -> None:
        text = f"{_begin()}\nMIIEow\nExit code: 1 (5ms)"

        assert redact_output(text) == "[REDACTED PRIVATE KEY]\nExit code: 1 (5ms)"

    def test_unterminated_block_in_group_result_spares_later_servers(self) -> None:
        text = (
            "Executing on group 'g' (2 servers)...\n\n"
            f"[web1] (exit 0, 5ms)\n{_begin()}\nMIIEow\n\n"
            "[web2] (exit 0, 6ms)\ntoken=abc\n\nSummary: 2 succeeded, 0 failed"
        )

        out = redact_output(text)

        assert "MIIEow" not in out
        assert "abc" not in out
        assert "[web2] (exit 0, 6ms)\ntoken=[REDACTED]" in out
        assert out.endswith("Summary: 2 succeeded, 0 failed")

    def test_legacy_encrypted_block_with_blank_line_replaced_whole(self) -> None:
        body = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\nQUJD\nREVG"

        assert redact_output(_pem(body=body)) == "[REDACTED PRIVATE KEY]"

    def test_complete_block_then_later_text_untouched(self) -> None:
        out = redact_output(f"{_pem()}\n\nuser=bob\n\nExit code: 0 (1ms)")

        assert out == "[REDACTED PRIVATE KEY]\n\nuser=bob\n\nExit code: 0 (1ms)"


class TestKeyValue:
    @pytest.mark.parametrize(
        "key",
        [
            "password",
            "passphrase",
            "pwd",
            "secret",
            "secret_key",
            "secret-key",
            "secret_access_key",
            "token",
            "api_key",
            "api-key",
            "apikey",
            "access_key",
            "client_secret",
        ],
    )
    @pytest.mark.parametrize("sep", ["=", ": ", " = "])
    def test_each_key_and_separator(self, key: str, sep: str) -> None:
        out = redact_output(f"{key}{sep}hunter2")

        assert out == f"{key}{sep}[REDACTED]"

    @pytest.mark.parametrize("key", ["pass", "passwd"])
    def test_pass_and_passwd_take_only_equals(self, key: str) -> None:
        assert redact_output(f"{key}=hunter2") == f"{key}=[REDACTED]"
        assert redact_output(f"{key}: hunter2") == f"{key}: hunter2"

    def test_case_insensitive_and_key_case_preserved(self) -> None:
        assert redact_output("PASSWORD=Hunter2") == "PASSWORD=[REDACTED]"
        assert redact_output("Api_Key: abcDEF") == "Api_Key: [REDACTED]"

    def test_prefixed_names_match(self) -> None:
        assert redact_output("DB_PASSWORD=x") == "DB_PASSWORD=[REDACTED]"
        assert redact_output("X-Api-Key: abc") == "X-Api-Key: [REDACTED]"
        assert redact_output("github_token=abc") == "github_token=[REDACTED]"
        assert redact_output("AWS_SECRET_ACCESS_KEY=abc") == (
            "AWS_SECRET_ACCESS_KEY=[REDACTED]"
        )

    def test_connection_string_keeps_other_fields(self) -> None:
        out = redact_output("Server=db1;User Id=sa;Password=s3cr3t;Database=app")

        assert out == "Server=db1;User Id=sa;Password=[REDACTED];Database=app"

    def test_query_string_stops_at_ampersand(self) -> None:
        out = redact_output("GET /x?token=abc123&user=bob&page=2")

        assert out == "GET /x?token=[REDACTED]&user=bob&page=2"

    def test_comma_terminates_value(self) -> None:
        assert redact_output("password=abc,user=bob") == "password=[REDACTED],user=bob"

    def test_quoted_values_with_spaces(self) -> None:
        assert redact_output('password="a b c" next') == "password=[REDACTED] next"
        assert redact_output("secret: 'a b' next") == "secret: [REDACTED] next"

    def test_escaped_quote_inside_quoted_value(self) -> None:
        out = redact_output(r'password="ab\"cd ef" next=1')

        assert out == "password=[REDACTED] next=1"

    def test_escaped_quote_inside_single_quoted_value(self) -> None:
        out = redact_output(r"token: 'ab\'cd' next")

        assert out == "token: [REDACTED] next"

    def test_truncated_quoted_value_masked_to_marker(self) -> None:
        text = 'cfg password="abc def\n[... output truncated at 1024 bytes]'

        out = redact_output(text)

        assert out == "cfg password=[REDACTED]\n[... output truncated at 1024 bytes]"

    def test_truncated_quoted_value_masked_to_end_of_text(self) -> None:
        assert redact_output("token='abc def") == "token=[REDACTED]"

    @pytest.mark.parametrize(
        "text",
        [
            'password="abc\\',
            'password="abc def\\',
            "token='abc def\\",
            'password="abc def\\\n[... output truncated at 1024 bytes]',
        ],
    )
    def test_value_truncated_after_backslash_fully_masked(self, text: str) -> None:
        out = redact_output(text)

        assert "abc" not in out
        assert "def" not in out
        assert "\\" not in out.split("\n")[0]

    def test_stray_quote_does_not_swallow_later_lines(self) -> None:
        out = redact_output('password="abc\nuser=bob\n')

        assert out == "password=[REDACTED]\nuser=bob\n"

    def test_json_style(self) -> None:
        out = redact_output('{"user": "bob", "password": "hunter2", "n": 1}')

        assert out == '{"user": "bob", "password": [REDACTED], "n": 1}'

    def test_value_on_next_line_is_not_taken(self) -> None:
        text = "Password:\nnext line"

        assert redact_output(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "passphrase_hint is unset",
            "password for bob",
            "token_count=5",
            "bypass: yes",
            "authority=example",
            "dovecot: auth: passwd-file(john@ex.com,1.2.3.4)",
            "auth: user=<bob>, method=PLAIN",
            "auth=ok",
            "/etc/passwd:john:x:1000:1000::/home/john:/bin/bash",
            "passwd: john",
            "pass: 1 failed: 0",
        ],
    )
    def test_ordinary_log_lines_untouched(self, text: str) -> None:
        assert redact_output(text) == text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("PGPASSWORD=x", "PGPASSWORD=[REDACTED]"),
            ("REDISPASS=x", "REDISPASS=[REDACTED]"),
            ("dbPassword=x", "dbPassword=[REDACTED]"),
            ("userPassword: {SSHA}x", "userPassword: [REDACTED]"),
            ('"accessToken": "x"', '"accessToken": [REDACTED]'),
            ("SECRET_KEY=x", "SECRET_KEY=[REDACTED]"),
            ("secret-key: x", "secret-key: [REDACTED]"),
            ("MYSQL_PWD=x", "MYSQL_PWD=[REDACTED]"),
        ],
    )
    def test_prefixed_variable_names_masked(self, text: str, expected: str) -> None:
        assert redact_output(text) == expected

    @pytest.mark.parametrize("text", ["secret_key_base=abc", "SECRET_KEY_BASE=abc"])
    def test_secret_key_base_masked(self, text: str) -> None:
        key = text.split("=")[0]

        assert redact_output(text) == f"{key}=[REDACTED]"

    @pytest.mark.parametrize(
        "text",
        [
            "PWD=/home/x",
            "OLDPWD=/tmp",
            "pwd: /var/log",
            'PWD="/home/x"',
            "export PWD=/srv/app",
        ],
    )
    def test_pwd_with_path_value_stays_visible(self, text: str) -> None:
        assert redact_output(text) == text

    def test_pwd_with_other_value_masked(self) -> None:
        assert redact_output("PWD=hunter2") == "PWD=[REDACTED]"
        assert redact_output("MYSQL_PWD: abc") == "MYSQL_PWD: [REDACTED]"


class TestAuthorizationAndBearer:
    def test_authorization_header_redacted(self) -> None:
        out = redact_output("Authorization: Bearer abc.def.ghi\nHost: x")

        assert out == "Authorization: [REDACTED]\nHost: x"

    def test_authorization_basic_and_case(self) -> None:
        out = redact_output("authorization: Basic dXNlcjpwYXNz")

        assert out == "authorization: [REDACTED]"

    def test_authorization_digest_whole_line(self) -> None:
        out = redact_output('Authorization: Digest username="bob", response="ff"')

        assert out == "Authorization: [REDACTED]"

    def test_authorization_json_quoted(self) -> None:
        out = redact_output('{"Authorization": "Bearer abc", "x": 1}')

        assert out == '{"Authorization": [REDACTED], "x": 1}'

    def test_unquoted_authorization_stops_at_unbalanced_quote(self) -> None:
        out = redact_output('curl -H "Authorization: Bearer x" https://host/')

        assert out == 'curl -H "Authorization: [REDACTED]" https://host/'

    def test_single_quoted_header_in_curl(self) -> None:
        out = redact_output("curl -H 'Authorization: Bearer x' https://host/")

        assert out == "curl -H 'Authorization: [REDACTED]' https://host/"

    def test_authorization_with_stray_leading_quote_still_masked(self) -> None:
        out = redact_output('Authorization: "Bearer abc def\nnext')

        assert "abc" not in out
        assert out.endswith("\nnext")

    def test_bare_bearer_token(self) -> None:
        out = redact_output("curl -H 'x-up: Bearer eyJhbGci.abc_-=' http://h")

        assert "eyJhbGci" not in out
        assert "Bearer [REDACTED]" in out

    def test_bearer_without_token_untouched(self) -> None:
        assert redact_output("bearer\nbonds") == "bearer\nbonds"


class TestUrlCredentials:
    def test_password_masked_user_kept(self) -> None:
        out = redact_output("origin postgres://app:s3cr3t@db1.example.com:5432/x")

        assert out == "origin postgres://app:[REDACTED]@db1.example.com:5432/x"

    def test_empty_user(self) -> None:
        assert (
            redact_output("redis://:pw@cache:6379") == "redis://:[REDACTED]@cache:6379"
        )

    def test_other_schemes(self) -> None:
        assert redact_output("https://u:p@h/") == "https://u:[REDACTED]@h/"
        assert redact_output("ftp://u:p@h/") == "ftp://u:[REDACTED]@h/"

    def test_password_containing_at_sign_masked_whole(self) -> None:
        assert redact_output("mysql://u:p@ss@h/db") == "mysql://u:[REDACTED]@h/db"

    def test_userinfo_without_password_untouched(self) -> None:
        text = "git clone ssh://git@github.com/org/repo.git"

        assert redact_output(text) == text

    def test_host_port_untouched(self) -> None:
        text = "http://example.com:8080/path user@example.com"

        assert redact_output(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "http://host:8080?mail=ops@example.com",
            "http://host:8080#ops@example.com",
            "http://host:8080/x@y.z",
            "http://host:8080 ops@example.com",
        ],
    )
    def test_port_then_email_outside_authority_untouched(self, text: str) -> None:
        assert redact_output(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            '["http://host:8080","ops@example.com"]',
            "<http://host:8080>,ops@example.com",
            "'http://host:8080','ops@example.com'",
        ],
    )
    def test_quotes_and_angle_brackets_end_the_authority(self, text: str) -> None:
        assert redact_output(text) == text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("https://token:pw@host/x", "https://token:[REDACTED]@host/x"),
            ("postgres://password:pw@db", "postgres://password:[REDACTED]@db"),
            ("ftp://secret:pw@h:21/p", "ftp://secret:[REDACTED]@h:21/p"),
            ("<https://u:pw@h/x>", "<https://u:[REDACTED]@h/x>"),
        ],
    )
    def test_keyword_login_keeps_login_and_host(self, text: str, expected: str) -> None:
        assert redact_output(text) == expected


class TestNotMasked:
    """Owner decision: logins, e-mails, IPs and host names stay readable."""

    def test_logins_emails_ips_hosts_untouched(self) -> None:
        text = (
            "login: bob\nuser=alice\nContact ops@example.com or admin@corp.io\n"
            "ssh root@10.0.0.5 -p 2222\nlisten 192.168.1.10:443 db1.internal.example\n"
            "Accepted publickey for deploy from 203.0.113.7 port 51234"
        )

        assert redact_output(text) == text

    def test_plain_text_returned_unchanged(self) -> None:
        text = "uptime: 14:32:01 up 142 days\nExit code: 0 (150ms)"

        assert redact_output(text) == text

    def test_empty_string(self) -> None:
        assert redact_output("") == ""


class TestTruncationMarker:
    def test_secret_before_marker_masked_marker_kept(self) -> None:
        text = "log\npassword=hunter2\n[... output truncated at 1024 bytes]"

        out = redact_output(text)

        assert out == "log\npassword=[REDACTED]\n[... output truncated at 1024 bytes]"

    def test_secret_cut_by_truncation_still_masked(self) -> None:
        out = redact_output("token=abcd\n[... output truncated at 1024 bytes]")

        assert "abcd" not in out
        assert out.endswith("[... output truncated at 1024 bytes]")


class TestIdempotentAndCombined:
    def test_idempotent(self) -> None:
        text = (
            "password=x\nAuthorization: Bearer y\nredis://:z@h\n"
            "-----BEGIN PRIVATE KEY-----\nk"  # gitleaks:allow (synthetic fixture)
        )

        once = redact_output(text)

        assert redact_output(once) == once

    def test_exec_result_shape(self) -> None:
        text = (
            "[web1] $ mysql --password=hunter2 -e 'select 1'\n"
            "pass=hunter2\n\nSTDERR:\ntoken=abc\n\nExit code: 1 (10ms)"
        )

        out = redact_output(text)

        assert "hunter2" not in out
        assert "abc" not in out
        assert out.endswith("Exit code: 1 (10ms)")


class TestLinearTime:
    """1 MiB of adversarial input must finish far inside the bound."""

    _CASES = {
        "plain": "ordinary output line\n" * (_MIB // 21),
        "keys": "password=hunter2;token: abc&x=1\n" * (_MIB // 33),
        "key_repeat": "password=" * (_MIB // 9),
        "unclosed_dquote": 'password="' * (_MIB // 10),
        "unclosed_squote": "token='" * (_MIB // 7),
        "pem_begin_repeat": "-----BEGIN PRIVATE KEY-----" * (_MIB // 27),
        "pem_long_header": "-----BEGIN " + "A" * _MIB,
        "pem_unterminated": "-----BEGIN PRIVATE KEY-----\n"
        + "A" * _MIB,  # gitleaks:allow (synthetic fixture)
        "url_marker_repeat": "://a:" * (_MIB // 5),
        "url_long_host": "http://" + "a" * _MIB,
        "long_word": "a" * _MIB,
        "dash_word": "a-" * (_MIB // 2),
        "key_prefix_repeat": "token_" * (_MIB // 6),
        "key_then_spaces": "password:" + " " * _MIB + "\n",
        "authorization_repeat": "authorization:" * (_MIB // 14),
        "bearer_repeat": "bearer " * (_MIB // 7),
        "pem_blank_repeat": "-----BEGIN PRIVATE KEY-----\n\n" * (_MIB // 29),
        "pem_marker_repeat": (
            "-----BEGIN PRIVATE KEY-----\n[... output truncated at 1 bytes]"
        )
        * (_MIB // 63),
        "dq_escapes": 'password="' + "\\\\\\" * (_MIB // 3),
        "dq_backslash_run": 'password="' + "\\" * _MIB,
        "url_colon_run": "http://" + "a:" * (_MIB // 2),
        "url_at_run": "http://u:" + "@" * _MIB,
        "authorization_quote_pairs": "authorization: x" + '""' * (_MIB // 2),
        "authorization_unbalanced": 'authorization: x"' + "a" * _MIB,
        "url_quote_run": "://u:" + '"' * _MIB,
    }

    @pytest.mark.parametrize("name", sorted(_CASES))
    def test_one_mib_within_bound(self, name: str) -> None:
        text = self._CASES[name]

        start = time.perf_counter()
        redact_output(text)
        elapsed = time.perf_counter() - start

        assert elapsed < _TIME_BOUND_S, f"{name}: {elapsed:.2f}s"


class TestSettingParsing:
    _TEMPLATE = """
[settings]
{extra}

[servers.s1]
description = "one"
"""

    def _load(self, tmp_path: Path, extra: str) -> ServerRegistry:
        f = tmp_path / "redact.toml"
        f.write_text(self._TEMPLATE.format(extra=extra))
        return ServerRegistry(str(f))

    def test_default_is_off(self) -> None:
        assert Settings().redact_output is False

    def test_omitted_key_is_off(self, tmp_path: Path) -> None:
        assert self._load(tmp_path, "").settings.redact_output is False

    def test_true_parsed(self, tmp_path: Path) -> None:
        registry = self._load(tmp_path, "redact_output = true")

        assert registry.settings.redact_output is True

    def test_false_parsed(self, tmp_path: Path) -> None:
        registry = self._load(tmp_path, "redact_output = false")

        assert registry.settings.redact_output is False

    @pytest.mark.parametrize("raw", ['"true"', "1", "0", '"yes"'])
    def test_non_bool_rejected_naming_key(self, tmp_path: Path, raw: str) -> None:
        with pytest.raises(ConfigError) as exc_info:
            self._load(tmp_path, f"redact_output = {raw}")

        assert "redact_output" in str(exc_info.value)
