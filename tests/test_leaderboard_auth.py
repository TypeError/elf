import json
import logging
import traceback

import httpx
import pytest
from typer.testing import CliRunner

from elf import (
    OutputFormat,
    get_private_leaderboard,
    get_puzzle_input,
    get_user_status,
    submit_puzzle_answer,
)
from elf.cli import app
from elf.exceptions import LeaderboardFetchError, MissingSessionTokenError


@pytest.fixture
def leaderboard_http(monkeypatch, tmp_path):
    """Exercise the public entry points and cache against a recording transport."""
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("AOC_SESSION", raising=False)
    requests = []

    def install(handler=None):
        def respond(request):
            requests.append(request)
            if handler:
                return handler(request)
            return httpx.Response(
                200,
                json={
                    "event": "2025",
                    "num_days": 12,
                    "day1_ts": 1,
                    "owner_id": 1,
                    "members": {},
                },
            )

        def build_client():
            return httpx.Client(
                transport=httpx.MockTransport(respond),
                headers={"User-Agent": "elf/test (test@example.org)"},
                follow_redirects=True,
            )

        monkeypatch.setattr("elf.aoc_client._build_http_client", build_client)
        return requests

    return install


_BOARD = "https://adventofcode.com/2025/leaderboard/private/view/42"


def test_share_urls_and_numeric_calls_share_only_the_matching_cache(leaderboard_http, tmp_path):
    requests = leaderboard_http()
    key = "fake+key/one"
    query = "?view_key=fake%2Bkey%2Fone"
    assert get_private_leaderboard(_BOARD + query).event == "2025"
    assert json.loads(get_private_leaderboard(url=_BOARD + ".json" + query, fmt=OutputFormat.JSON))
    get_private_leaderboard(2025, 42, "ignored-cookie", key)
    get_private_leaderboard(2025, 42, view_key="second-fake-key")
    get_private_leaderboard(2025, 43, view_key="second-fake-key")
    get_private_leaderboard(2025, 42, session="session-only")
    assert len(requests) == 4
    assert [r.url.params.get("view_key") for r in requests] == [
        key,
        "second-fake-key",
        "second-fake-key",
        None,
    ]
    for request in requests:
        assert request.url.host == "adventofcode.com"
        assert request.url.scheme == "https"
        assert request.headers["User-Agent"] == "elf/test (test@example.org)"
    assert requests[0].url.path == "/2025/leaderboard/private/view/42.json"
    assert requests[2].url.path == "/2025/leaderboard/private/view/43.json"
    assert all("cookie" not in r.headers for r in requests[:3])
    assert requests[3].headers["cookie"] == "session=session-only"
    for path in tmp_path.rglob("*"):
        data = str(path) + (path.read_text() if path.is_file() else "")
        assert all(secret not in data for secret in (key, "second-fake-key", "session-only"))


def test_keyless_url_uses_environment_or_explicit_session(leaderboard_http, monkeypatch):
    requests = leaderboard_http()
    monkeypatch.setenv("AOC_SESSION", "ambient-cookie")
    get_private_leaderboard(url=_BOARD + ".json")
    get_private_leaderboard(url=_BOARD, session="chosen-cookie")
    get_private_leaderboard(2025, 42, "chosen-cookie")
    assert [r.headers["cookie"] for r in requests] == [
        "session=ambient-cookie",
        "session=chosen-cookie",
    ]
    assert not any(r.url.query for r in requests)


@pytest.mark.parametrize(
    "url",
    [
        "http://adventofcode.com/2025/leaderboard/private/view/42",
        "httpſ://adventofcode.com/2025/leaderboard/private/view/42",
        _BOARD.replace(".com", ".com.example.org"),
        _BOARD.replace(".com", ".com@elsewhere.example"),
        _BOARD.replace(".com", ".com:444"),
        _BOARD.replace("https://", "https://user@"),
        _BOARD.replace("https:", ""),
        _BOARD.replace("/2025/", "/2014/"),
        _BOARD.replace("/2025/", "/2025/../"),
        _BOARD.replace("/42", "/0"),
        _BOARD + ".html",
        _BOARD + "/",
        _BOARD + "#fragment",
        _BOARD + "?view_key=",
        _BOARD + "?view_kee=private-example",
        _BOARD + "?view_key=private-example&view_key=two",
        _BOARD + "?view_key=%0Aprivate-example",
        _BOARD + "?view_key=%zzprivate-example",
        _BOARD + "?view_key=%FFprivate-example",
    ],
)
def test_invalid_url_never_uses_cookie_or_cache(url, leaderboard_http, tmp_path, monkeypatch):
    requests = leaderboard_http()
    monkeypatch.setenv("AOC_SESSION", "session-only")
    with pytest.raises(ValueError) as error:
        get_private_leaderboard(url=url)
    assert "private-example" not in "".join(traceback.format_exception(error.value))
    assert requests == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "arguments",
    [
        {"year": 2025, "url": _BOARD},
        {"board_id": 42, "url": _BOARD},
        {"url": _BOARD + "?view_key=test-one", "view_key": "test-two"},
        {"url": _BOARD, "view_key": ""},
        {"year": 2025, "board_id": 42, "view_key": " "},
    ],
)
def test_ambiguous_or_empty_credentials_fail_locally(arguments, leaderboard_http):
    requests = leaderboard_http()
    with pytest.raises(ValueError) as error:
        get_private_leaderboard(session="always-valid", **arguments)
    assert "test-one" not in str(error.value) and "test-two" not in str(error.value)
    assert not requests


@pytest.mark.parametrize("mode", ["key", "session"])
@pytest.mark.parametrize("status", [200, 302, 401, 403, 429])
def test_failed_auth_never_redirects_falls_back_or_caches(
    leaderboard_http,
    monkeypatch,
    caplog,
    tmp_path,
    mode,
    status,
):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("AOC_SESSION", "private-cookie")
    key = "private-test-key"

    def failure(request):
        return httpx.Response(
            status,
            text=f"Login required: {key}",
            headers={"Location": f"https://example.org/?view_key={key}"},
        )

    requests = leaderboard_http(failure)
    url = _BOARD + ("?view_key=" + key if mode == "key" else "")
    with pytest.raises(LeaderboardFetchError) as error:
        get_private_leaderboard(url=url)
    assert len(requests) == 1
    assert ("cookie" in requests[0].headers) == (mode == "session")
    assert ("view_key" in requests[0].url.params) == (mode == "key")
    assert not list(tmp_path.rglob("*.json"))
    diagnostic = caplog.text + "".join(traceback.format_exception(error.value))
    assert key not in diagnostic and "private-cookie" not in diagnostic


@pytest.mark.parametrize("error_type", [httpx.ReadTimeout, httpx.ConnectError])
def test_transport_retry_keeps_key_and_redacts_traceback(
    leaderboard_http,
    monkeypatch,
    caplog,
    error_type,
):
    monkeypatch.setattr("elf.aoc_client.time.sleep", lambda _: None)
    caplog.set_level(logging.DEBUG)

    def timeout(request):
        raise error_type(f"Failed fetching {request.url}", request=request)

    requests = leaderboard_http(timeout)
    url = _BOARD + "?view_key=private-test-key"
    session = "private-cookie"
    with pytest.raises(LeaderboardFetchError) as error:
        get_private_leaderboard(url=url, session=session)
    assert len(requests) == 3
    assert all(r.url.params["view_key"] == "private-test-key" for r in requests)
    assert all("cookie" not in r.headers for r in requests)
    diagnostic = caplog.text + "".join(traceback.format_exception(error.value))
    assert "private-test-key" not in diagnostic and "private-cookie" not in diagnostic


def test_cli_share_link_export_and_validation(leaderboard_http):
    requests = leaderboard_http()
    runner = CliRunner()
    url = _BOARD + "?view_key=private-example"
    for arguments in [[url], ["--url", url.replace("/42", "/42.json")]]:
        result = runner.invoke(
            app,
            ["leaderboard", *arguments, "-f", "csv"],
        )
        assert result.exit_code == 0
        assert result.stdout.startswith("year,board_id,rank")
        assert "private-example" not in result.output
    error = runner.invoke(app, ["leaderboard", "--url", url.replace(".com", ".invalid")])
    assert error.exit_code != 0
    assert error.stdout == ""
    assert "private-example" not in error.stderr
    assert len(requests) == 1


def test_cli_misplaced_share_url_is_not_echoed():
    result = CliRunner().invoke(app, ["leaderboard", "2025", _BOARD + "?view_key=private-example"])
    assert result.exit_code == 2
    assert "private-example" not in result.output


def test_read_only_access_does_not_authorize_account_operations(leaderboard_http):
    requests = leaderboard_http()
    get_private_leaderboard(url=_BOARD + "?view_key=example")
    for operation, args in [
        (get_private_leaderboard, (2025, 42)),
        (get_puzzle_input, (2025, 1)),
        (get_user_status, (2025,)),
        (submit_puzzle_answer, (2025, 1, 1, 42)),
    ]:
        with pytest.raises(MissingSessionTokenError):
            operation(*args)
    assert len(requests) == 1


def test_credential_fields_and_links_are_redacted_before_export_and_cache(
    leaderboard_http, tmp_path
):
    key = "test-share-key"
    session = "cookie&secret"
    url = _BOARD + "?view_key=" + key
    payload = {
        "event": "2025",
        "num_days": 12,
        "day1_ts": 1,
        "owner_id": 1,
        "members": {
            "1": {
                "id": 1,
                "stars": 0,
                "local_score": 0,
                "last_star_ts": 0,
                "name": url,
            },
        },
        "extra": {"links": [url], "view_key": key, "session": session, "note": "keep me"},
        "cookie": f"session={session}; Secure",
    }
    requests = leaderboard_http(lambda _: httpx.Response(200, json=payload))
    exported = get_private_leaderboard(url=url, fmt=OutputFormat.JSON)
    assert json.loads(exported)["extra"]["note"] == "keep me"
    assert key not in exported and session not in exported
    (cache_file,) = tmp_path.rglob("*.json")
    cached = cache_file.read_text()
    assert key not in cached and session not in cached

    # A cache produced by an older Elf must also be safe to export during its TTL.
    cache_file.write_text(json.dumps(payload))
    csv = get_private_leaderboard(url=url, fmt=OutputFormat.CSV)
    assert key not in csv and "[redacted]" in csv
    assert len(requests) == 1
