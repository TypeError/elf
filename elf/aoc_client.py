from __future__ import annotations

import logging
import os
import re
import time
import warnings
from collections.abc import Callable
from contextvars import ContextVar
from types import TracebackType
from typing import Self

import httpx

from .constants import VERSION
from .utils import resolve_session, validate_view_key

_user_agent_prefix = f"elf/{VERSION}"
_default_user_agent = "+https://github.com/typeerror/elf"
_leaderboard_in_flight = ContextVar("elf_leaderboard_in_flight", default=False)


def _allow_wire_log(record: logging.LogRecord) -> bool:
    # HTTPX logs the query string, and protocol traces can include response headers.
    return not _leaderboard_in_flight.get()


def _get_with_retries(send: Callable[[], httpx.Response]) -> httpx.Response:
    """Retry transport failures with backoff, leaving HTTP responses to the endpoint."""
    for delay in (0.5, 1.0):
        try:
            return send()
        except httpx.TransportError:
            time.sleep(delay)
    return send()


def _build_http_client() -> httpx.Client:
    """Create an HTTP client with elf's headers, timeouts, and limits."""
    user_agent = os.getenv("AOC_USER_AGENT")
    if user_agent is not None:
        user_agent = user_agent.replace("\r", "").replace("\n", "").strip()

    if not _validate_user_agent(user_agent):
        if user_agent is None:
            warning = (
                "User-Agent should include an email address. "
                "Please set AOC_USER_AGENT in your environment."
            )
        else:
            warning = (
                "AOC_USER_AGENT is invalid (value hidden). "
                "It should include an email address. "
                "Please set AOC_USER_AGENT in your environment."
            )
        warnings.warn(warning, RuntimeWarning, stacklevel=2)
        user_agent = _default_user_agent

    assert user_agent is not None
    return httpx.Client(
        headers={"User-Agent": _construct_user_agent(user_agent)},
        follow_redirects=True,
        timeout=httpx.Timeout(connect=5.0, read=15.0, write=10.0, pool=20.0),
        limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
    )


def _construct_user_agent(user_agent: str) -> str:
    return f"{_user_agent_prefix} ({user_agent})"


def _validate_user_agent(user_agent: str | None) -> bool:
    """
    Very minimal check that the user agent string contains something that
    looks like an email address so Eric Wastl can contact the user.
    """
    return user_agent is not None and re.search(r"[^@]+@[^.]+\..+", user_agent) is not None


class AOCClient:
    """Transport for AoC endpoints with explicit HTTP client ownership.

    Use as a context manager to close the default client. When a caller
    supplies an HTTP client, the caller owns its configuration and lifetime.
    """

    def __init__(
        self,
        session_token: str | None,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = "https://adventofcode.com"
        self.session_token = session_token
        self._client = http_client if http_client is not None else _build_http_client()
        self._owns_client = http_client is None

    def _get(self, path: str) -> httpx.Response:
        cookies = {"session": self.session_token} if self.session_token else None
        request = self._client.build_request("GET", f"{self.base_url}{path}", cookies=cookies)
        return self._client.send(request)

    def _post(self, path: str, data: dict[str, str]) -> httpx.Response:
        cookies = {"session": self.session_token} if self.session_token else None
        request = self._client.build_request(
            "POST", f"{self.base_url}{path}", data=data, cookies=cookies
        )
        return self._client.send(request, follow_redirects=False)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the internally owned HTTP client."""
        if self._owns_client and not self._client.is_closed:
            self._client.close()

    def fetch_input(self, year: int, day: int) -> httpx.Response:
        """
        Fetch the puzzle input for a specific year and day.
        """
        return _get_with_retries(lambda: self._get(f"/{year}/day/{day}/input"))

    def submit_answer(self, year: int, day: int, answer: str, part: int) -> httpx.Response:
        """
        Submit an answer for a specific year, day, and part.
        """
        # Use a single POST because a timeout can occur after AoC accepts it.
        data = {"level": str(part), "answer": answer}
        response = self._post(f"/{year}/day/{day}/answer", data=data)
        return response

    def fetch_leaderboard(
        self, year: int, board_id: int, view_key: str | None = None
    ) -> httpx.Response:
        """
        Fetch a private leaderboard for a specific year.
        If a view_key is provided, it will be included in the request.
        """
        if not isinstance(year, int) or not isinstance(board_id, int):
            raise TypeError("Year and board ID must be integers.")
        endpoint = f"https://adventofcode.com/{year}/leaderboard/private/view/{board_id}.json"
        request = self._client.build_request("GET", endpoint)
        # Keep configured headers and timeouts, but select the origin, query and
        # authentication here. build_request also merges client-wide cookies and params.
        request.headers["Host"] = "adventofcode.com"
        request.headers.pop("Authorization", None)
        if view_key is not None:
            validate_view_key(view_key)
            request.url = httpx.URL(endpoint, params={"view_key": view_key})
            request.headers.pop("Cookie", None)
        else:
            request.url = httpx.URL(endpoint)
            # An injected HTTP client's cookie jar can already authorize this URL.
            if self.session_token is not None or "Cookie" not in request.headers:
                request.headers["Cookie"] = f"session={resolve_session(self.session_token)}"
        # Logger filters apply at the emitting logger. The context variable keeps
        # unrelated requests in other threads and tasks visible to the caller.
        for name in ("httpx", "httpcore.http11", "httpcore.http2", "hpack.hpack", "hpack.table"):
            logging.getLogger(name).addFilter(_allow_wire_log)
        token = _leaderboard_in_flight.set(True)
        try:
            return _get_with_retries(
                lambda: self._client.send(request, auth=None, follow_redirects=False)
            )
        except httpx.RequestError as exc:
            # Keep the transport exception type, but strip the credential-bearing
            # request and any server-supplied diagnostic from the exception.
            safe_request = httpx.Request("GET", request.url.copy_with(query=None))
            raise type(exc)("Leaderboard request failed.", request=safe_request) from None
        except httpx.InvalidURL:
            raise httpx.InvalidURL("Invalid URL in leaderboard response.") from None
        finally:
            _leaderboard_in_flight.reset(token)

    def fetch_event(self, year: int) -> httpx.Response:
        """
        Fetch general event information for a specific year (html).
        """
        return _get_with_retries(lambda: self._get(f"/{year}"))
