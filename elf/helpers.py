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
