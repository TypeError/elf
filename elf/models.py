from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum, StrEnum, auto

from pydantic import BaseModel, ConfigDict, Field


class StarCompletion(BaseModel):
    """Completion of one part of a puzzle by a leaderboard member."""

    model_config = ConfigDict(extra="ignore")

    get_star_ts: int = Field(
        ...,
        description="Unix timestamp when this star was acquired.",
    )
    star_index: int = Field(
        ...,
        description="Position in the leaderboard when the star was acquired.",
    )


class Member(BaseModel):
    """One participant on a private leaderboard.

    Attributes
    ----------
    id
        Numeric Advent of Code member ID.
    name
        Display name, or None for an anonymous member.
    last_star_ts
        Unix timestamp of the most recent star, or zero if there are no stars.
    stars
        Number of stars earned in this event.
    local_score
        Points awarded on this private leaderboard.
    completion_day_level
        Star completions keyed by puzzle day and then part.
    """

    model_config = ConfigDict(extra="ignore")

    id: int
    name: str | None = None
    last_star_ts: int
    stars: int
    local_score: int
    completion_day_level: dict[int, dict[int, StarCompletion]] = Field(
        default_factory=dict,
        description="Mapping of day -> part -> StarCompletion.",
    )


class Leaderboard(BaseModel):
    """Private leaderboard and its members for one Advent of Code event.

    Attributes
    ----------
    num_days
        Number of puzzle days reported for the event.
    event
        Event year as a string, as supplied by Advent of Code.
    day1_ts
        Unix timestamp for the first puzzle unlock.
    owner_id
        Advent of Code member ID of the board owner.
    members
        Members keyed by numeric ID. Each member's completions are keyed by
        puzzle day and then part.
    """

    model_config = ConfigDict(extra="ignore")

    num_days: int
    event: str
    day1_ts: int
    owner_id: int
    members: dict[int, Member]


class SubmissionStatus(StrEnum):
    """Outcomes used in submission results and cached guess history.

    CORRECT records a correct answer. COMPLETED indicates that the part was
    already solved. INCORRECT, TOO_HIGH, and TOO_LOW describe rejected guesses.
    WAIT indicates a cooldown. UNKNOWN indicates an unrecognized response or,
    within the local guardrail, insufficient information to block a guess.
    """

    CORRECT = auto()
    INCORRECT = auto()
    TOO_HIGH = auto()
    TOO_LOW = auto()
    WAIT = auto()
    COMPLETED = auto()
    UNKNOWN = auto()


@dataclass(frozen=True, slots=True)
class SubmissionResult:
    """Outcome of an answer attempt or a local submission guardrail.

    Attributes
    ----------
    guess
        The requested answer after stripping surrounding whitespace from strings.
    result
        The Advent of Code outcome or the status inferred from guess history.
    message
        Human-readable text describing the outcome.
    is_correct
        True for a correct answer, including a cached correct answer.
        An already completed part has its own result status.
    is_cached
        True when local history supplied the result without a submission.
    retry_at
        Earliest retry time for a cooldown. Elf estimates 60 seconds when the
        server does not supply a recognizable duration.
    """

    guess: int | str
    result: SubmissionStatus
    message: str
    is_correct: bool
    is_cached: bool
    retry_at: datetime | None = None

    def __repr__(self) -> str:
        """Show the guess, outcome, cache flag, and retry deadline."""
        return (
            f"SubmissionResult(\n"
            f"  guess={self.guess!r},\n"
            f"  result={self.result.name},\n"
            f"  is_correct={self.is_correct},\n"
            f"  is_cached={self.is_cached},\n"
            f"  retry_at={self.retry_at!r},\n"
            f"  message={self.message!r}\n"
            f")"
        )


@dataclass(slots=True)
class Guess:
    """One recorded answer attempt, including an optional retry deadline."""

    timestamp: datetime
    part: int
    guess: int | str
    status: SubmissionStatus
    retry_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class CachedGuessCheck:
    """Result of checking an answer against local guess history."""

    guess: int | str
    previous_guess: int | str | None
    previous_timestamp: datetime | None
    status: SubmissionStatus
    message: str
    retry_at: datetime | None = None


@dataclass(slots=True)
class UnlockStatus:
    """Puzzle unlock state and the timestamps used to determine it."""

    unlocked: bool
    now: datetime
    unlock_time: datetime


class OutputFormat(str, Enum):
    """Output formats for status and leaderboard queries.

    MODEL returns a Pydantic model, TABLE returns a Rich table, and JSON
    returns a JSON string. CSV returns one summary row per leaderboard member
    and is available only for leaderboards.
    """

    MODEL = "model"
    TABLE = "table"
    JSON = "json"
    CSV = "csv"


class OpenKind(str, Enum):
    """Type of Advent of Code page to open."""

    WEBSITE = "website"
    PUZZLE = "puzzle"
    INPUT = "input"


class DayStatus(BaseModel):
    """Calendar entry for one puzzle day.

    Attributes
    ----------
    day
        Day of December.
    stars
        Number of earned stars for this puzzle, from zero to two.
    href
        Puzzle link from the calendar, empty when no link was provided.
    aria_label
        Accessibility label from the calendar, or an empty string.
    is_locked
        True when the calendar shows the puzzle as unavailable.
    """

    day: int = Field(..., ge=1, le=31)
    stars: int = Field(..., ge=0, le=2)
    href: str
    aria_label: str
    is_locked: bool = False

    model_config = {
        "frozen": True,
        "extra": "forbid",
        "populate_by_name": True,
    }


class YearStatus(BaseModel):
    """Advent of Code calendar and account summary for an event page.

    Attributes
    ----------
    year
        Event year shown on the page.
    username
        Display name from the account header.
    is_supporter
        Whether the account header shows an AoC++ supporter badge.
    total_stars
        Star count displayed in the account header. Sum the stars in
        ``days`` to calculate the total for the selected event.
    days
        Calendar entries in ascending day order when fetched by elf.
    """

    year: int = Field(..., ge=2015)
    username: str
    is_supporter: bool
    total_stars: int = Field(..., ge=0)
    days: list[DayStatus]

    model_config = {
        "frozen": True,
        "extra": "forbid",
        "populate_by_name": True,
    }
