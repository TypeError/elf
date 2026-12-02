import time
from concurrent.futures import ThreadPoolExecutor
from typing import ClassVar

import httpx
import pytest

from elf.cache import atomic_write_text, get_cache_input_file
from elf.exceptions import InputFetchError
from elf.input import get_input


class _FakeInputClient:
    responses: ClassVar[dict[str, httpx.Response]] = {}
    calls: ClassVar[list[str]] = []

    def __init__(self, session_token: str):
        self.session_token = session_token

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def fetch_input(self, year: int, day: int) -> httpx.Response:
        type(self).calls.append(self.session_token)
        return type(self).responses[self.session_token]


def _response(text: str, content_type: str = "text/plain") -> httpx.Response:
    return httpx.Response(
        200,
        text=text,
        headers={"Content-Type": content_type},
        request=httpx.Request("GET", "https://adventofcode.com/test"),
    )


def test_input_cache_isolated_between_accounts(monkeypatch, tmp_path):
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr("elf.input.AOCClient", _FakeInputClient)
    _FakeInputClient.calls = []
    _FakeInputClient.responses = {"account-b": _response("input-for-b\n")}
    atomic_write_text(
        get_cache_input_file(2024, 1, "account-a"),
        "input-for-a\n",
    )

    assert get_input(2024, 1, "account-a") == "input-for-a\n"
    assert get_input(2024, 1, "account-b") == "input-for-b\n"
    assert _FakeInputClient.calls == ["account-b"]


def test_login_html_is_never_returned_or_cached_as_input(monkeypatch, tmp_path):
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr("elf.input.AOCClient", _FakeInputClient)
    _FakeInputClient.calls = []
    _FakeInputClient.responses = {
        "expired": _response(
            '<html><a href="/auth/login">Log in</a></html>',
            "text/html",
        )
    }
    cache_file = get_cache_input_file(2024, 1, "expired")
    atomic_write_text(cache_file, "To play, please identify yourself")

    with pytest.raises(InputFetchError, match="invalid or expired"):
        get_input(2024, 1, "expired")

    assert cache_file.read_text() == "To play, please identify yourself"


@pytest.mark.parametrize(
    ("status", "media_type", "body"),
    [
        (206, "text/plain", b"partial"),
        (204, "text/plain", b""),
        (200, "text/html", b"<html>Maintenance</html>"),
        (200, "text/plain", b"\xff"),
    ],
)
def test_invalid_input_response_leaves_cache_empty(monkeypatch, tmp_path, status, media_type, body):
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr("elf.input.AOCClient", _FakeInputClient)
    _FakeInputClient.responses = {
        "example": httpx.Response(status, headers={"Content-Type": media_type}, content=body)
    }
    with pytest.raises(InputFetchError):
        get_input(2016, 1, "example")
    assert not get_cache_input_file(2016, 1, "example").exists()


@pytest.mark.parametrize("text", [" row \r\n\r\n", ""])
def test_concurrent_reads_preserve_exact_input(monkeypatch, tmp_path, text):
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path))

    class SlowClient(_FakeInputClient):
        def fetch_input(self, year, day):
            time.sleep(0.03)
            return super().fetch_input(year, day)

    monkeypatch.setattr("elf.input.AOCClient", SlowClient)
    SlowClient.calls = []
    SlowClient.responses = {"example": _response(text)}
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: get_input(2016, 1, "example"), range(4)))
    assert results == [text] * 4
    assert SlowClient.calls == ["example"]


def test_warm_scoped_input_still_claims_legacy_file(monkeypatch, tmp_path):
    monkeypatch.setenv("ELF_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr("elf.input.AOCClient", _FakeInputClient)
    _FakeInputClient.responses = {"account-b": _response("b")}
    _FakeInputClient.calls = []
    atomic_write_text(get_cache_input_file(2016, 1), "older a")
    atomic_write_text(get_cache_input_file(2016, 1, "account-a"), "a")

    assert get_input(2016, 1, "account-a") == "a"
    assert get_input(2016, 1, "account-b") == "b"
    assert _FakeInputClient.calls == ["account-b"]
