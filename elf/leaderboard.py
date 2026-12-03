import csv
import json
import re
import time
import warnings
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

import httpx
from pydantic import ValidationError
from rich.table import Table
from rich.text import Text

from .aoc_client import AOCClient
from .cache import (
    CacheLockTimeoutError,
    atomic_write_text,
    cache_file_lock,
    get_cache_leaderboard_file,
)
from .exceptions import LeaderboardFetchError
from .models import Leaderboard, Member, OutputFormat
from .utils import handle_http_errors, resolve_session, validate_view_key

LEADERBOARD_CACHE_TTL = timedelta(minutes=15)
_CREDENTIAL_IN_TEXT = re.compile(r"(?<=[?&]view_key=)[^&#\s]+|(?<=\bsession=)[^;\s]+")


def _parse_leaderboard_url(url: str) -> tuple[int, int, str | None]:
    """Extract only the components of an official HTML or JSON share link."""
    match = re.fullmatch(
        r"(?ai:https://adventofcode\.com)(?::443)?/([0-9]{4})/leaderboard/private/view/"
        r"([0-9]+)(?:\.json)?(?:\?view_key=([^&#\s]+))?",
        url,
    )
    if not match:
        raise ValueError("Expected an HTTPS Advent of Code private leaderboard URL.")
    year, board_id, key = match.groups()
    if key is not None:
        if re.search(r"%(?![0-9a-fA-F]{2})", key):
            raise ValueError("Invalid encoding in leaderboard URL.")
        try:
            key = unquote_plus(key, errors="strict")
        except UnicodeDecodeError:
            raise ValueError("Invalid encoding in leaderboard URL.") from None
    return int(year), int(board_id), key


def get_leaderboard(
    year: int | str | None = None,
    session: str | None = None,
    board_id: int | None = None,
    view_key: str | None = None,
    fmt: OutputFormat = OutputFormat.MODEL,
    *,
    url: str | None = None,
) -> Leaderboard | str | Table:
    """
    Fetch a private leaderboard for a specific year.

    Args:
        year: The year of the Advent of Code challenge.
        session: Your Advent of Code session token (optional if view_key is supplied).
        board_id: The ID of the private leaderboard.
        view_key: The view key for the private leaderboard, if required.
        url: An HTML or JSON leaderboard URL supplied in place of year and board_id.
    """

    if isinstance(year, str):
        if url is not None:
            raise ValueError("Supply a single leaderboard URL.")
        url, year = year, None
    if url is not None:
        if year is not None or board_id is not None:
            raise ValueError("Supply either a leaderboard URL or a year and board ID.")
        year, board_id, url_key = _parse_leaderboard_url(url)
        if url_key is not None:
            if view_key is not None and view_key != url_key:
                raise ValueError("The URL and explicit view keys disagree.")
            view_key = url_key
    if year is None or board_id is None:
        raise TypeError("Supply a year and board ID or a leaderboard URL.")
    if year < 2015:
        raise ValueError(f"Invalid year {year!r}. Advent of Code started in 2015.")

    if board_id <= 0:
        raise ValueError("Board ID must be a positive integer.")

    # Authorize the request with the same credential used to scope its cache.
    if view_key is not None:
        validate_view_key(view_key)
    session_token = None if view_key is not None else resolve_session(session)

    cache_file = get_cache_leaderboard_file(
        year,
        board_id,
        session_token=session_token,
        view_key=view_key,
    )
    entry = _read_fresh_cache(cache_file)

    if entry is None:
        try:
            with cache_file_lock(cache_file, timeout=60.0):
                # Another process may have refreshed the cache while we waited.
                entry = _read_fresh_cache(cache_file)
                if entry is None:
                    entry = _fetch_leaderboard_payload(
                        year=year,
                        board_id=board_id,
                        session_token=session_token,
                        view_key=view_key,
                    )
                    try:
                        atomic_write_text(
                            cache_file,
                            json.dumps(entry[0], separators=(",", ":")),
                        )
                    except OSError as exc:
                        warnings.warn(
                            f"Could not write leaderboard cache {cache_file}: {exc}",
                            RuntimeWarning,
                            stacklevel=2,
                        )
        except CacheLockTimeoutError as exc:
            raise LeaderboardFetchError(
                "Timed out waiting for another elf process to refresh the leaderboard cache."
            ) from exc

    payload, leaderboard = entry

    match fmt:
        case OutputFormat.MODEL:
            return leaderboard
        case OutputFormat.JSON:
            # Preserve upstream fields beyond the subset represented by the model.
            return json.dumps(payload, indent=2)
        case OutputFormat.CSV:
            return format_leaderboard_as_csv(leaderboard, year=year, board_id=board_id)
        case OutputFormat.TABLE:
            return format_leaderboard_as_table(leaderboard)
        case _:
            raise ValueError(f"Unsupported output format: {fmt}")


def _fetch_leaderboard_payload(
    *,
    year: int,
    board_id: int,
    session_token: str | None,
    view_key: str | None,
) -> tuple[dict[str, Any], Leaderboard]:
    """Fetch and decode a private leaderboard response."""

    try:
        with AOCClient(session_token=session_token) as client:
            response = client.fetch_leaderboard(year, board_id, view_key)
    except httpx.TimeoutException:
        raise LeaderboardFetchError(
            "Timed out while fetching leaderboard. Try again or check your network."
        ) from None
    except (httpx.RequestError, httpx.InvalidURL):
        raise LeaderboardFetchError(
            "Network error while fetching the private leaderboard."
        ) from None

    if response.status_code in (401, 403):
        credential = "view key" if view_key is not None else "session cookie"
        raise LeaderboardFetchError(
            f"Leaderboard access denied (HTTP {response.status_code}). Check the {credential}."
        )
    handle_http_errors(
        response,
        exc_cls=LeaderboardFetchError,
        not_found_message=f"Leaderboard not found for year={year}, board_id={board_id} (HTTP 404).",
        bad_request_message=(
            "Bad request (HTTP 400). Your session token or view key may be invalid."
        ),
        server_error_message="Server error from Advent of Code (HTTP {status_code}).",
        unexpected_status_message="Unexpected HTTP error: {status_code}.",
    )

    try:
        payload = response.json()
    except ValueError:
        raise LeaderboardFetchError(
            "Failed to decode leaderboard JSON. Your session/view key may be invalid."
        ) from None

    if not isinstance(payload, dict):
        raise LeaderboardFetchError("Unexpected leaderboard schema from Advent of Code.")
    return _prepare_leaderboard(payload)


def _read_fresh_cache(cache_file: Path) -> tuple[dict[str, Any], Leaderboard] | None:
    """Return a valid cache entry within AoC's 15-minute request interval."""
    try:
        age_seconds = time.time() - cache_file.stat().st_mtime
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LeaderboardFetchError(f"Could not inspect leaderboard cache {cache_file}.") from exc

    if age_seconds > LEADERBOARD_CACHE_TTL.total_seconds():
        return None

    # A fresh file records a recent fetch even when its contents are damaged.
    try:
        payload = json.loads(cache_file.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Leaderboard cache must contain a JSON object.")
        return _prepare_leaderboard(payload)
    except (OSError, ValueError, ValidationError, LeaderboardFetchError) as exc:
        raise LeaderboardFetchError(
            "The fresh leaderboard cache is unreadable or malformed. "
            "Elf will not request the leaderboard again within AoC's 15-minute interval; "
            f"retry after the interval has elapsed. Cache: {cache_file}."
        ) from exc


def _redact_share_data(value: Any) -> Any:
    """Mask credential fields and links, including those in extra JSON metadata."""
    if isinstance(value, dict):
        for key, item in value.items():
            value[key] = (
                "[redacted]" if key in ("session", "view_key") else _redact_share_data(item)
            )
    elif isinstance(value, list):
        return [_redact_share_data(item) for item in value]
    elif isinstance(value, str):
        return _CREDENTIAL_IN_TEXT.sub("[redacted]", value)
    return value


def _prepare_leaderboard(payload: dict[str, Any]) -> tuple[dict[str, Any], Leaderboard]:
    _redact_share_data(payload)
    try:
        return payload, Leaderboard.model_validate(payload)
    except ValidationError:
        raise LeaderboardFetchError("Unexpected leaderboard schema from Advent of Code.") from None


def _first_star_timestamp(member: Member) -> int | None:
    """Return the member's earliest star completion timestamp, if any."""
    return min(
        (
            completion.get_star_ts
            for parts in member.completion_day_level.values()
            for completion in parts.values()
        ),
        default=None,
    )


def _format_utc_timestamp(timestamp: int | None) -> str:
    if not timestamp:
        return "-"
    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")


def _format_csv_timestamp(timestamp: int | None) -> str:
    if not timestamp:
        return ""
    return datetime.fromtimestamp(timestamp, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ranked_members(leaderboard: Leaderboard) -> list[Member]:
    return sorted(
        leaderboard.members.values(),
        key=lambda member: (-member.local_score, -member.stars, member.id),
    )


def format_leaderboard_as_csv(
    leaderboard: Leaderboard,
    *,
    year: int,
    board_id: int,
) -> str:
    """Serialize one deterministic summary row per leaderboard member."""
    output = StringIO(newline="")
    fieldnames = (
        "year",
        "board_id",
        "rank",
        "member_id",
        "name",
        "stars",
        "local_score",
        "first_star_utc",
        "last_star_utc",
    )
    writer = csv.DictWriter(output, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()

    for rank, member in enumerate(_ranked_members(leaderboard), start=1):
        writer.writerow(
            {
                "year": year,
                "board_id": board_id,
                "rank": rank,
                "member_id": member.id,
                "name": member.name or "<anonymous>",
                "stars": member.stars,
                "local_score": member.local_score,
                "first_star_utc": _format_csv_timestamp(_first_star_timestamp(member)),
                "last_star_utc": _format_csv_timestamp(member.last_star_ts),
            }
        )

    return output.getvalue()


def format_leaderboard_as_table(leaderboard: Leaderboard) -> Table:
    """Render the same member order used for CSV, with UTC timestamps."""
    table = Table(title=Text(f"Advent of Code {leaderboard.event} – Private Leaderboard"))

    table.add_column("Rank", justify="right", style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Stars", justify="right", style="yellow")
    table.add_column("Local Score", justify="right", style="green")
    table.add_column("First Star (UTC)", style="magenta")
    table.add_column("Last Star (UTC)", style="magenta")

    for rank, member in enumerate(_ranked_members(leaderboard), start=1):
        table.add_row(
            str(rank),
            Text(member.name or "<anonymous>"),
            str(member.stars),
            str(member.local_score),
            _format_utc_timestamp(_first_star_timestamp(member)),
            _format_utc_timestamp(member.last_star_ts),
        )

    return table
