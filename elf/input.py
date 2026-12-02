from pathlib import Path

import httpx

from .aoc_client import AOCClient
from .cache import (
    atomic_write_text,
    cache_file_lock,
    get_cache_input_file,
    migrate_legacy_cache_file,
)
from .events import validate_event_day
from .exceptions import InputFetchError, PuzzleLockedError
from .utils import (
    current_aoc_year,
    get_unlock_status,
    handle_http_errors,
    looks_like_login_content,
    looks_like_login_page,
    resolve_session,
)


def get_input(year: int, day: int, session: str | None) -> str:
    """
    Fetch and cache the Advent of Code puzzle input for a specific year and day.

    Args:
        year: The year of the Advent of Code challenge.
        day: The day of the Advent of Code challenge.
        session: An Advent of Code session token. None uses AOC_SESSION.

    Returns:
        The puzzle input for the specified day. Uses the cache if available.

    Raises:
        MissingSessionTokenError: If no session token was provided.
        InputFetchError: If there is an issue fetching the puzzle input.
        ValueError: If the year/day are out of range.
        PuzzleLockedError: If Advent of Code has yet to unlock the puzzle.
    """
    validate_event_day(year, day)

    session_token = resolve_session(session)
    legacy_cache_file = get_cache_input_file(year, day)
    cache_file = get_cache_input_file(year, day, session_token)

    # Claim legacy data even when this account already has a scoped copy.
    if not legacy_cache_file.is_file():
        cached = _cached_input(cache_file)
        if cached is not None:
            return cached

    try:
        with cache_file_lock(cache_file, timeout=60):
            migrate_legacy_cache_file(legacy_cache_file, cache_file)
            cached = _cached_input(cache_file)
            if cached is not None:
                return cached

            text = _fetch_input(year, day, session_token)
            atomic_write_text(cache_file, text)
            return text
    except OSError as exc:
        raise InputFetchError(f"Failed to access puzzle input cache at {cache_file}.") from exc


def _cached_input(path: Path) -> str | None:
    try:
        text = path.read_bytes().decode("utf-8")
    except (FileNotFoundError, UnicodeError):
        return None
    except OSError as exc:
        raise InputFetchError(f"Failed to read puzzle input cache at {path}.") from exc
    return None if looks_like_login_content(text) else text


def _fetch_input(year: int, day: int, session_token: str) -> str:
    if year >= current_aoc_year():
        status = get_unlock_status(year, day)
        if not status.unlocked:
            raise PuzzleLockedError(
                year=year,
                day=day,
                now=status.now,
                unlock_time=status.unlock_time,
            )

    try:
        with AOCClient(session_token=session_token) as client:
            response = client.fetch_input(year, day)

    except httpx.TimeoutException as exc:
        raise InputFetchError(
            "Timed out while fetching puzzle input. Try again or check your network."
        ) from exc

    except httpx.RequestError as exc:
        raise InputFetchError(f"Network error while connecting to Advent of Code: {exc}") from exc

    handle_http_errors(
        response,
        exc_cls=InputFetchError,
        not_found_message=f"Input not found for year={year}, day={day} (HTTP 404).",
        bad_request_message="Bad request (HTTP 400). Your session token may be invalid.",
        server_error_message=(
            "Server error from Advent of Code (HTTP {status_code}). "
            "Your session token may be invalid."
        ),
        unexpected_status_message="Unexpected HTTP error: {status_code}.",
    )

    if looks_like_login_page(response):
        raise InputFetchError(
            "Session cookie invalid or expired. "
            "Update AOC_SESSION with a valid 'session' cookie from your browser."
        )

    media_type = response.headers.get("content-type", "").partition(";")[0].strip().lower()
    if response.status_code != 200 or media_type not in ("", "text/plain"):
        raise InputFetchError("Expected a complete plain-text puzzle input from Advent of Code.")
    try:
        return response.content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputFetchError("Puzzle input is not valid UTF-8.") from exc
