from rich.table import Table

from .answer import submit_answer
from .input import get_input
from .leaderboard import get_leaderboard
from .models import Leaderboard, OutputFormat, SubmissionResult, YearStatus
from .status import get_status


def get_puzzle_input(year: int, day: int, session: str | None = None) -> str:
    """
    Retrieve the raw puzzle input for a specific Advent of Code puzzle.

    The input is specific to your Advent of Code account. Line breaks and
    surrounding whitespace are retained for parsing in your solution.

    Parameters
    ----------
    year
        The Advent of Code event year (e.g., ``2024``).
    day
        The puzzle day number (``1``–``25`` for 2015–2024; ``1``–``12``
        for reduced-format events).
    session
        An Advent of Code session token. If omitted, the value of the
        ``AOC_SESSION`` environment variable will be used instead.

    Returns
    -------
    str
        The puzzle input as provided by Advent of Code.

    Raises
    ------
    MissingSessionTokenError
        If no session token is supplied and ``AOC_SESSION`` is not set.
    InputFetchError
        If fetching or saving the input fails.
    PuzzleLockedError
        If the puzzle has yet to unlock in America/New_York.
    ValueError
        If the year or day falls outside the event format.

    Notes
    -----
    Inputs are cached by a fingerprint of the session token. A cache miss
    makes an authenticated HTTP request.

    Examples
    --------
    Fetch an archived puzzle using the session in your environment.

    >>> from elf import get_puzzle_input
    >>> lines = get_puzzle_input(2025, 1).splitlines()  # doctest: +SKIP
    """
    return get_input(year, day, session)


def submit_puzzle_answer(
    year: int,
    day: int,
    part: int,
    answer: int | str,
    session: str | None = None,
) -> SubmissionResult:
    """
    Submit an answer for a specific puzzle part.

    Local guess history can resolve duplicate answers, numeric bounds,
    completed parts, and active cooldowns before a network request.

    Parameters
    ----------
    year
        The event year (e.g., ``2024``).
    day
        The puzzle day number.
    part
        The puzzle part (``1`` or ``2``).
    answer
        The answer to submit. Strings are stripped of surrounding whitespace.
    session
        An Advent of Code session token. If omitted, ``AOC_SESSION`` is used.

    Returns
    -------
    SubmissionResult
        A structured result describing the outcome of the submission.

    Raises
    ------
    MissingSessionTokenError
        If no session token is supplied or configured.
    PuzzleLockedError
        If the puzzle has yet to unlock in America/New_York.
    SubmissionError
        If the request fails or elf cannot prepare or lock the guess cache.
    ElfError
        If elf cannot read the guess history.
    ValueError
        If the date or part is invalid, or the answer is blank.

    Notes
    -----
    Each call makes at most one submission. For a cooldown result, use
    ``retry_at`` to decide when to try again.
    """
    return submit_answer(year, day, part, answer, session)


def get_private_leaderboard(
    year: int | str | None = None,
    board_id: int | None = None,
    session: str | None = None,
    view_key: str | None = None,
    fmt: OutputFormat = OutputFormat.MODEL,
    *,
    url: str | None = None,
) -> Leaderboard | str | Table:
    """
    Retrieve a private leaderboard using a session or its read-only view key.

    Pass the year and board ID, or provide an official HTML or JSON share URL.
    A URL or explicit view key works without a session cookie. The default
    output is a structured leaderboard model.

    Parameters
    ----------
    year
        The event year, or a full leaderboard URL as the sole positional argument.
    board_id
        The numeric ID of the private leaderboard.
    session
        A session token. If omitted and no view key is provided, the value
        of ``AOC_SESSION`` is used.
    view_key
        The read-only “share code” for the leaderboard. When present, a session
        token is unused.
    fmt
        ``MODEL`` returns a Leaderboard, ``TABLE`` returns a Rich table,
        ``JSON`` preserves upstream fields with credentials redacted, and ``CSV`` produces
        one summary row per member.
    url
        An official HTML or JSON private leaderboard URL. Pass it in place of
        ``year`` and ``board_id``. A ``view_key`` in the URL authorizes this board.

    Returns
    -------
    Leaderboard | str | Table
        A structured leaderboard model, CSV or JSON string, or formatted table,
        depending on ``fmt``.

    Raises
    ------
    MissingSessionTokenError
        If no session token is available and no view key is provided.
    TypeError
        If neither a URL nor both a year and board ID are supplied.
    LeaderboardFetchError
        If fetching, decoding, validating, or reading the cache fails.
    ValueError
        If the URL is invalid, URL and explicit keys conflict, the year
        predates Advent of Code, the board ID is nonpositive, the view key
        is invalid, or the output format is unsupported.

    Notes
    -----
    Responses are cached for 15 minutes per event, board, and credential.
    A view key authorizes the request on its own and determines the cache scope.
    Session cookies and view keys are not included in cached paths or output.

    Examples
    --------
    Fetch a board using its read-only share URL.

    >>> board = get_private_leaderboard(
    ...     url="https://adventofcode.com/2025/leaderboard/private/view/123456?view_key=KEY"
    ... )  # doctest: +SKIP

    Fetch a board using a separate key.

    >>> board = get_private_leaderboard(2025, 123456, view_key="KEY")  # doctest: +SKIP
    """
    return get_leaderboard(year, session, board_id, view_key, fmt, url=url)


def get_user_status(
    year: int,
    session: str | None = None,
    fmt: OutputFormat = OutputFormat.MODEL,
) -> YearStatus | str | Table:
    """
    Retrieve the user's Advent of Code progress for the specified year.

    This includes the star count for each puzzle day, the total stars earned,
    and whether the user is an Advent of Code supporter (AoC++).

    Parameters
    ----------
    year
        The event year.
    session
        A session token. If omitted, ``AOC_SESSION`` will be used.
    fmt
        Output format: ``MODEL`` for Pydantic models, ``JSON`` for a JSON
        string, or ``TABLE`` for a Rich-rendered status table.

    Returns
    -------
    YearStatus | str | Table
        A status model, JSON string, or Rich table depending on ``fmt``.

    Raises
    ------
    MissingSessionTokenError
        If no session token can be resolved.
    StatusFetchError
        If the event page cannot be fetched, authenticated, or parsed.
    ValueError
        If the year is outside the supported range or the format is unsupported.

    Notes
    -----
    The total star count comes from the account header on the event page.
    Use ``days`` to inspect stars earned on individual puzzles in the event.
    """
    return get_status(year, session, fmt)
