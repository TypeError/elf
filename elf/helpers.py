import hashlib
import re
import time
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")


def parse_input(input_str: str) -> list[str]:
    r"""Split text at line boundaries, retaining whitespace within each line.

    Internal blank lines become empty strings. A terminal newline does not
    add an extra entry.

    Examples
    --------
    >>> parse_input("a\n\n b\n")
    ['a', '', ' b']
    """
    return input_str.splitlines()


def timer(
    enabled: bool = True, logger: Callable[[str], None] | None = None
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Create a decorator that reports elapsed time on successful calls.

    Parameters
    ----------
    enabled
        Whether to measure and report elapsed time.
    logger
        Callable that receives the timing message. By default, print it to
        standard output.

    Returns
    -------
    callable
        A decorator that preserves the wrapped function's arguments and result.
    """

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            start_time: float | None = None
            if enabled:
                start_time = time.perf_counter()

            result = func(*args, **kwargs)
            if enabled:
                end_time = time.perf_counter()
                duration = end_time - start_time if start_time is not None else 0.0
                message = f"⏱️ Function '{func.__name__}' took {duration:.6f}s to complete 🎅."
                if logger:
                    logger(message)
                else:
                    print(message)
            return result

        return wrapper

    return decorator


def read_input(path: Path) -> str:
    """Read a UTF-8 input file and strip leading and trailing whitespace.

    Parameters
    ----------
    path
        Path to the input file.

    Returns
    -------
    str
        File text with surrounding whitespace removed.

    Raises
    ------
    FileNotFoundError
        If the path does not point to a file.
    UnicodeDecodeError
        If the file is not valid UTF-8.
    """
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}. Please add the missing file.")

    return path.read_text(encoding="utf-8").strip()


def md5(value: str) -> str:
    """Return the hexadecimal MD5 digest of UTF-8 text for puzzle use only."""
    return hashlib.md5(value.encode("utf-8"), usedforsecurity=False).hexdigest()


def ints(text: str) -> list[int]:
    """Extract signed ASCII decimal integers from left to right.

    A sign belongs to the digit run immediately after it, even inside a word.
    For example, "r2: 3-5, --7" gives [2, 3, -5, -7]. For a range with a
    hyphen separator, split on the separator instead. No matches gives [].
    """
    return [int(token) for token in re.findall(r"[+-]?[0-9]+", text)]


def neighbors4(point: tuple[int, int]) -> tuple[tuple[int, int], ...]:
    """Return the four adjacent (row, column) pairs in a tuple.

    Rows increase downward. Order is up, left, right, down (reading order).
    The center is excluded and coordinates are unbounded.
    """
    row, col = point
    return (row - 1, col), (row, col - 1), (row, col + 1), (row + 1, col)


def neighbors8(point: tuple[int, int]) -> tuple[tuple[int, int], ...]:
    """Return the eight surrounding (row, column) pairs in a tuple.

    Scan the three rows from top to bottom, each from left to right, skipping
    the center. Diagonals are included and coordinates are unbounded.
    """
    row, col = point
    return tuple((row + dr, col + dc) for dr in (-1, 0, 1) for dc in (-1, 0, 1) if dr or dc)


def manhattan(a: tuple[int, int], b: tuple[int, int]) -> int:
    """Return the sum of the absolute row and column differences between two points."""
    return abs(a[0] - b[0]) + abs(a[1] - b[1])
