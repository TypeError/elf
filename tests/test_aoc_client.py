import logging
import os

import httpx
import pytest

from elf.aoc_client import (
    AOCClient,
    _default_user_agent,
    _user_agent_prefix,
    _validate_user_agent,
)


@pytest.fixture
def aoc_client():
    def _make():
        return AOCClient("fake_session")

    return _make


@pytest.mark.parametrize(
    ("aoc_user_agent", "ok"),
    [("", False), ("invalid", False), ("valid@email.com", True)],
)
def test_user_agent_header_validation(monkeypatch, aoc_user_agent, ok):
    monkeypatch.setenv("AOC_USER_AGENT", aoc_user_agent)
    user_agent = os.getenv("AOC_USER_AGENT")
    assert _validate_user_agent(user_agent) == ok


def test_user_agent_set_in_AOCClient(monkeypatch, aoc_client):
    user_agent = "valid@email.com"
    monkeypatch.setenv("AOC_USER_AGENT", user_agent)
    client = aoc_client()
    httpx_client: httpx.Client = client._client
    user_agent_header = httpx_client.headers.get("User-Agent", "")
    assert user_agent in user_agent_header
    assert _user_agent_prefix in user_agent_header
    client.close()


def test_default_user_agent_set_in_AOCClient(monkeypatch, aoc_client):
    # Simulate no AOC_USER_AGENT set in the environment so we hit the default UA path
    monkeypatch.delenv("AOC_USER_AGENT", raising=False)

    with pytest.warns(RuntimeWarning):
        client = aoc_client()

    httpx_client: httpx.Client = client._client
    user_agent_header = httpx_client.headers.get("User-Agent", "")
    assert _default_user_agent in user_agent_header
    assert _user_agent_prefix in user_agent_header
    client.close()


def test_invalid_user_agent_warning_does_not_echo_value(monkeypatch, aoc_client):
    secret = "not-an-email-secret-value"
    monkeypatch.setenv("AOC_USER_AGENT", secret)

    with pytest.warns(RuntimeWarning) as warning_list:
        client = aoc_client()

    assert secret not in str(warning_list[0].message)
    client.close()


def test_context_manager_closes_owned_client(monkeypatch):
    monkeypatch.setenv("AOC_USER_AGENT", "valid@email.com")

    with AOCClient("fake_session") as client:
        assert client._client.is_closed is False

    assert client._client.is_closed is True


def test_injected_http_client_is_not_closed(monkeypatch):
    monkeypatch.setenv("AOC_USER_AGENT", "valid@email.com")
    transport = httpx.Client()

    with AOCClient("fake_session", http_client=transport):
        pass

    assert transport.is_closed is False
    transport.close()


def test_submission_does_not_follow_a_redirect():
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(307, headers={"Location": "/other"})

    with httpx.Client(transport=httpx.MockTransport(respond), follow_redirects=True) as transport:
        response = AOCClient("test-cookie", http_client=transport).submit_answer(2016, 1, "0", 1)

    assert response.status_code == 307
    assert len(requests) == 1
    assert requests[0].method == "POST"


@pytest.mark.parametrize("view_key", [None, "chosen-key"])
def test_leaderboard_auth_is_scoped_to_request_with_injected_client(view_key, caplog):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(200)

    with httpx.Client(
        transport=httpx.MockTransport(respond),
        cookies={"session": "jar-cookie"},
        params={"view_key": "client-key"},
        auth=("client-user", "client-password"),
        headers={"User-Agent": "test-user-agent", "Accept": "application/json"},
        follow_redirects=True,
    ) as transport:
        client = AOCClient("chosen-session", http_client=transport)
        with caplog.at_level(logging.DEBUG):
            client.fetch_leaderboard(2025, 42, view_key)
            transport.get("https://example.org/ordinary-request")
    assert len(requests) == 2
    request = requests[0]
    assert request.url.host == "adventofcode.com"
    assert request.headers["user-agent"] == "test-user-agent"
    assert request.headers["accept"] == "application/json"
    assert "authorization" not in request.headers
    assert request.headers.get("cookie") == (None if view_key else "session=chosen-session")
    assert dict(request.url.params) == ({"view_key": view_key} if view_key else {})
    assert "chosen-key" not in caplog.text and "chosen-session" not in caplog.text
    assert "ordinary-request" in caplog.text


def test_session_in_injected_cookie_jar_still_authorizes_leaderboard():
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(200)

    with httpx.Client(transport=httpx.MockTransport(respond)) as transport:
        transport.cookies.set("session", "jar-cookie", domain="adventofcode.com")
        client = AOCClient(None, http_client=transport)
        client.fetch_leaderboard(2025, 42)
    assert requests[0].headers["cookie"] == "session=jar-cookie"
    assert not requests[0].url.query
