# %% Setup
from elf import get_puzzle_input, submit_puzzle_answer  # noqa: F401 (used in Submit)
from elf.helpers import parse_input

YEAR = 2025
DAY = 1
PART = 1
USE_SAMPLE = True

# Expected answers from the puzzle example. Leave as None to skip a check.
SAMPLE_ANSWERS = {1: None, 2: None}
expected = SAMPLE_ANSWERS[PART]

sample = """\
"""

data = parse_input(sample if USE_SAMPLE else get_puzzle_input(YEAR, DAY))

part1 = part2 = None

# %% Part 1
if PART == 1:
    # Solve Part 1 here.
    part1 = None

    if USE_SAMPLE and expected is not None:
        assert part1 == expected, f"Expected {expected!r}, got {part1!r}"
    print("Part 1:", part1)

# %% Part 2
if PART == 2:
    # Solve Part 2 here.
    part2 = None

    if USE_SAMPLE and expected is not None:
        assert part2 == expected, f"Expected {expected!r}, got {part2!r}"
    print("Part 2:", part2)

# %% Submit
# Rerun Setup and the selected part with USE_SAMPLE = False.
# if not USE_SAMPLE and PART == 1 and part1 is not None:
#     submit_puzzle_answer(YEAR, DAY, 1, part1)
# if not USE_SAMPLE and PART == 2 and part2 is not None:
#     submit_puzzle_answer(YEAR, DAY, 2, part2)
