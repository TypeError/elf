# %% Setup
from hashlib import sha256
from os import getenv

from elf import get_puzzle_input, submit_puzzle_answer
from elf.utils import resolve_session

YEAR = 2025
DAY = 1
PART = 1
USE_SAMPLE = False
SUBMIT = False

part1_answer = part2_answer = None
input_key = parsed_key = answer_key = None

if type(PART) is not int or PART not in (1, 2):
    raise ValueError("PART must be 1 or 2")

# %% Load Input
SUBMIT = False
part1_answer = part2_answer = None
input_key = parsed_key = answer_key = None

sample = """\
"""

input_session_key = None
if USE_SAMPLE:
    raw = sample
else:
    _session = resolve_session(None)
    try:
        raw = get_puzzle_input(YEAR, DAY, session=_session)
        input_session_key = sha256(_session.encode()).digest()
    finally:
        del _session
lines = raw.splitlines()
input_key = (YEAR, DAY, USE_SAMPLE)

# %% Parse Input
SUBMIT = False
part1_answer = part2_answer = None
parsed_key = answer_key = None

data = lines
parsed_key = input_key

# %% Part 1
if PART == 1 and parsed_key == (YEAR, DAY, USE_SAMPLE):
    SUBMIT = False
    part1_answer = answer_key = None
    part1_answer = None  # Your Part 1 answer
    if part1_answer is not None:
        answer_key = (*parsed_key, 1)
        print("Part 1:", part1_answer)

# %% Part 2
if PART == 2 and parsed_key == (YEAR, DAY, USE_SAMPLE):
    SUBMIT = False
    part2_answer = answer_key = None
    part2_answer = None  # Your Part 2 answer
    if part2_answer is not None:
        answer_key = (*parsed_key, 2)
        print("Part 2:", part2_answer)

# %% Submit
# Check the answer, then set SUBMIT = True in the console.
submit_requested, SUBMIT = SUBMIT is True, False
if (
    submit_requested
    and USE_SAMPLE is False
    and type(PART) is int
    and answer_key == (YEAR, DAY, False, PART)
):
    answer = part1_answer if PART == 1 else part2_answer
    if answer is not None:
        _session = getenv("AOC_SESSION")
        try:
            if _session and sha256(_session.encode()).digest() == input_session_key:
                submission = submit_puzzle_answer(YEAR, DAY, PART, answer, session=_session)
                print(submission)
            else:
                print("Advent of Code session changed. Rerun from Load Input before submitting.")
        finally:
            del _session
