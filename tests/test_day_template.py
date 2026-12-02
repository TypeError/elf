import ast
from pathlib import Path
from unittest.mock import Mock

import pytest

import elf
from elf.exceptions import TemplateCreationError
from elf.scaffold import create_day_template, render_day_template

TEMPLATE = Path(__file__).parents[1] / "elf" / "templates" / "day_template.py"
CELL_MARKERS = [
    "# %% Setup",
    "# %% Part 1",
    "# %% Part 2",
    "# %% Submit",
]


def test_template_is_valid_python_with_expected_cells():
    source = TEMPLATE.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(TEMPLATE))

    assert [line for line in source.splitlines() if line.startswith("# %%")] == CELL_MARKERS
    assert not any(isinstance(node, ast.FunctionDef) for node in ast.walk(tree))


def test_template_renderer_sets_year_and_day():
    source = render_day_template(2024, 25)

    ast.parse(source)
    assert "YEAR = 2024" in source
    assert "DAY = 25" in source


def test_template_creation_uses_default_name_and_refuses_overwrite(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    destination = create_day_template(2025, 2)

    assert destination == Path("2025/day02.py")
    assert "YEAR = 2025" in destination.read_text(encoding="utf-8")
    assert "DAY = 2" in destination.read_text(encoding="utf-8")
    with pytest.raises(TemplateCreationError, match="Refusing to overwrite"):
        create_day_template(2025, 2)


def test_template_creation_supports_nested_output_and_validates_day(tmp_path):
    destination = tmp_path / "solutions" / "day01.py"

    assert create_day_template(2025, 1, destination) == destination
    assert destination.is_file()
    with pytest.raises(TemplateCreationError, match="days 1–12"):
        create_day_template(2025, 13, tmp_path / "day13.py")


@pytest.fixture
def apis(monkeypatch):
    monkeypatch.delenv("AOC_SESSION", raising=False)
    fetch = Mock(return_value=" real \n\ninput\n")
    submit = Mock()
    monkeypatch.setattr(elf, "get_puzzle_input", fetch)
    monkeypatch.setattr(elf, "submit_puzzle_answer", submit)
    return fetch, submit


def test_default_script_is_offline(apis, capsys):
    fetch, submit = apis
    exec(render_day_template(2026, 2), {})
    fetch.assert_not_called()
    submit.assert_not_called()
    assert capsys.readouterr().out == "Part 1: None\n"


@pytest.mark.parametrize("part, answer", [(1, 0), (2, "")])
@pytest.mark.parametrize("expected_matches", [True, False])
def test_sample_solution(apis, capsys, part, answer, expected_matches):
    fetch, submit = apis
    source = (
        render_day_template(2026, 2)
        .replace("PART = 1", f"PART = {part}")
        .replace('\n"""\n', '\n padded \n\nline\n"""\n')
        .replace(f"{part}: None", f"{part}: {answer!r}")
        .replace(f"    part{3 - part} = None", "    raise RuntimeError('inactive part')")
    )
    actual = answer if expected_matches else "wrong"
    source = source.replace(
        f"    part{part} = None",
        f"    first = data[0]\n    part{part} = {actual!r}",
    )
    namespace = {}
    if expected_matches:
        exec(source, namespace)
        assert namespace["data"] == [" padded ", "", "line"]
        assert namespace["first"] == " padded "
        assert namespace[f"part{part}"] == answer
        assert capsys.readouterr().out == f"Part {part}: {answer}\n"
    else:
        with pytest.raises(AssertionError) as exc:
            exec(source, namespace)
        assert str(exc.value) == f"Expected {answer!r}, got {actual!r}"
    fetch.assert_not_called()
    submit.assert_not_called()


@pytest.mark.parametrize("part", [1, 2])
def test_missing_expected_answer_skips_check(apis, part):
    source = (
        render_day_template(2026, 2)
        .replace("PART = 1", f"PART = {part}")
        .replace(f"    part{part} = None", f"    part{part} = 42")
    )
    namespace = {}
    exec(source, namespace)
    assert namespace[f"part{part}"] == 42


@pytest.mark.parametrize("part", [1, 2])
def test_real_input_skips_sample_assertions(apis, part):
    fetch, submit = apis
    source = (
        render_day_template(2016, 15)
        .replace("USE_SAMPLE = True", "USE_SAMPLE = False")
        .replace("PART = 1", f"PART = {part}")
        .replace(f"{part}: None", f"{part}: -1")
        .replace(f"    part{part} = None", f"    part{part} = len(data)")
    )
    namespace = {}
    exec(source, namespace)
    fetch.assert_called_once_with(2016, 15)
    assert namespace["data"] == [" real ", "", "input"]
    assert namespace[f"part{part}"] == 3
    submit.assert_not_called()


@pytest.mark.parametrize("part", [1, 2])
def test_uncommented_submission_checks_mode_part_and_answer(apis, part):
    _, submit = apis
    block = render_day_template(2026, 2).split("# %% Submit\n")[1].splitlines()[1:]
    assert all(line.startswith("# ") for line in block)
    source = "\n".join(line.removeprefix("# ") for line in block)
    namespace = dict(YEAR=2026, DAY=2, PART=part, part1=0, part2="", submit_puzzle_answer=submit)
    exec(source, dict(namespace, USE_SAMPLE=True))
    exec(source, {**namespace, "USE_SAMPLE": False, f"part{part}": None})
    submit.assert_not_called()
    exec(source, dict(namespace, USE_SAMPLE=False))
    submit.assert_called_once_with(2026, 2, part, namespace[f"part{part}"])
