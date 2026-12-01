import webbrowser

from .events import validate_event_day
from .exceptions import ElfError
from .models import OpenKind


def open_page(year: int, day: int, kind: OpenKind) -> str:
    """Hand an Advent of Code URL to the default browser."""
    validate_event_day(year, day)

    url = "https://adventofcode.com/"

    match kind:
        case OpenKind.PUZZLE:
            url = f"https://adventofcode.com/{year}/day/{day}"
        case OpenKind.INPUT:
            url = f"https://adventofcode.com/{year}/day/{day}/input"
        case OpenKind.WEBSITE:
            url = "https://adventofcode.com/"

    try:
        opened = webbrowser.open_new_tab(url)
    except (webbrowser.Error, OSError) as exc:
        raise ElfError(f"Could not open the browser. Visit {url} directly.") from exc
    if not opened:
        raise ElfError(f"Could not open the browser. Visit {url} directly.")

    msg = f"🌟 Opened {kind.value} page: [blue underline]{url}[/blue underline]"

    return msg
