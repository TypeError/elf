# %% Setup
from elf import get_puzzle_input, submit_puzzle_answer

YEAR = 2025
DAY = 1
PART = 1
USE_SAMPLE = False
SUBMIT = False

# After changing the puzzle or input mode, run Setup through the selected part.
# Inspect the answer, then set SUBMIT = True in the console and run Submit.

part1_answer = part2_answer = None
input_key = parsed_key = answer_key = None

if type(PART) is not int or PART not in (1, 2):
    raise ValueError("PART must be 1 or 2")

# %% Load Input
# Loading new input invalidates answers left in the interactive session.
part1_answer = part2_answer = None
input_key = parsed_key = answer_key = None

sample = """\
"""

raw = sample if USE_SAMPLE else get_puzzle_input(YEAR, DAY)
lines = raw.splitlines()
input_key = (YEAR, DAY, USE_SAMPLE)

# %% Parse Input
part1_answer = part2_answer = None
parsed_key = answer_key = None

# Replace this with any parsing the puzzle needs.
data = lines
parsed_key = input_key

# %% Part 1
if PART == 1 and parsed_key == (YEAR, DAY, USE_SAMPLE):
    part1_answer = answer_key = None
    part1_answer = None  # Replace with your Part 1 result.
    if part1_answer is not None:
        answer_key = (*parsed_key, 1)
        print("Part 1:", part1_answer)

# %% Part 2
if PART == 2 and parsed_key == (YEAR, DAY, USE_SAMPLE):
    part2_answer = answer_key = None
    part2_answer = None  # Replace with your Part 2 result.
    if part2_answer is not None:
        answer_key = (*parsed_key, 2)
        print("Part 2:", part2_answer)

# %% Submit
# The answer must come from real input for the current puzzle and part.
if (
    SUBMIT is True
    and USE_SAMPLE is False
    and type(PART) is int
    and answer_key == (YEAR, DAY, False, PART)
):
    answer = part1_answer if PART == 1 else part2_answer
    if answer is not None:
        submission = submit_puzzle_answer(YEAR, DAY, PART, answer)
        print(submission)
