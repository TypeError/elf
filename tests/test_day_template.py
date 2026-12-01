import ast
import importlib.util
import re
from pathlib import Path

import pytest

import elf
from elf.exceptions import TemplateCreationError
from elf.scaffold import create_day_template, render_day_template

TEMPLATE = Path(__file__).parents[1] / "elf" / "templates" / "day_template.py"
CELL_MARKERS = [
    "# %% Setup",
    "# %% Load Input",
    "# %% Parse Input",
    "# %% Part 1",
    "# %% Part 2",
    "# %% Submit",
]


def _mock_template_api(monkeypatch):
    submissions = []
    monkeypatch.setenv("AOC_SESSION", "account-a")
    monkeypatch.setattr(elf, "get_puzzle_input", lambda year, day, *, session: "10\n20\n")
    monkeypatch.setattr(
        elf,
        "submit_puzzle_answer",
        lambda *args, **kwargs: submissions.append((args, kwargs)),
    )
    return submissions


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


def _implemented_source():
    return (
        render_day_template(2026, 1)
        .replace("    part1_answer = None", "    part1_answer = 0")
        .replace("    part2_answer = None", "    part2_answer = len(data)")
    )


@pytest.mark.parametrize(
    ("part", "expected_answer", "expected_output"),
    [
        (1, 0, "Part 1: 0\n"),
        (2, 2, "Part 2: 2\n"),
    ],
)
def test_rendered_template_runs_only_selected_part(
    monkeypatch, capsys, part, expected_answer, expected_output
):
    submissions = _mock_template_api(monkeypatch)
    source = _implemented_source().replace("PART = 1", f"PART = {part}")
    namespace = {"__name__": "__main__"}

    exec(compile(source, "day01.py", "exec"), namespace)

    assert namespace["raw"] == "10\n20\n"
    assert namespace["lines"] == namespace["data"] == ["10", "20"]
    assert namespace[f"part{part}_answer"] == expected_answer
    assert namespace[f"part{3 - part}_answer"] is None
    assert submissions == []
    assert capsys.readouterr().out == expected_output


def test_unfinished_rendered_template_is_silent(monkeypatch, capsys):
    submissions = _mock_template_api(monkeypatch)
    source = render_day_template(2026, 1)
    namespace = {"__name__": "__main__"}

    exec(compile(source, "day01.py", "exec"), namespace)

    assert namespace["part1_answer"] is None
    assert namespace["part2_answer"] is None
    assert submissions == []
    assert capsys.readouterr().out == ""


def _run_cells(source):
    cells = re.split(r"(?=^# %% )", source, flags=re.MULTILINE)[1:]
    namespace = {"__name__": "__main__"}

    def run(*names):
        for name in names:
            cell = cells[CELL_MARKERS.index(f"# %% {name}")]
            exec(compile(cell, "day01.py", "exec"), namespace)

    run("Setup")
    return run, namespace


def test_template_cells_track_input_and_selected_part(monkeypatch, capsys):
    submissions = _mock_template_api(monkeypatch)
    fetches = []

    def fetch(year, day, *, session):
        fetches.append((year, day, session))
        return "10\n20\n"

    monkeypatch.setattr(elf, "get_puzzle_input", fetch)
    source = _implemented_source().replace('\n"""\n', '\nsample\n"""\n')
    run, namespace = _run_cells(source)
    namespace.update(PART=2, USE_SAMPLE=True, SUBMIT=True)
    run("Load Input", "Parse Input", "Part 1", "Part 2", "Submit")

    assert namespace["raw"] == "sample\n"
    assert namespace["lines"] == namespace["data"] == ["sample"]
    assert namespace["part2_answer"] == 1
    assert fetches == submissions == []
    assert capsys.readouterr().out == "Part 2: 1\n"

    namespace["USE_SAMPLE"] = False
    run("Part 2", "Submit")
    assert submissions == []

    run("Load Input", "Parse Input", "Part 2")
    for setting, changed_value in [("YEAR", 2024), ("DAY", 2), ("PART", 1)]:
        original_value = namespace[setting]
        namespace[setting] = changed_value
        namespace["SUBMIT"] = True
        run("Submit")
        namespace[setting] = original_value
    assert submissions == []

    namespace["SUBMIT"] = True
    run("Submit")
    assert fetches == [(2026, 1, "account-a")]
    assert submissions == [((2026, 1, 2, 2), {"session": "account-a"})]
    assert capsys.readouterr().out == "Part 2: 2\nNone\n"


@pytest.mark.parametrize("failed_cell", ["Load Input", "Parse Input"])
def test_failed_reload_or_reparse_invalidates_answers(monkeypatch, failed_cell):
    submissions = _mock_template_api(monkeypatch)
    source = _implemented_source().replace("data = lines", "data = list(map(int, lines))")
    run, namespace = _run_cells(source)
    run("Load Input", "Parse Input", "Part 1")
    namespace.update(SUBMIT=True, lines=["invalid integer"])

    def fail_fetch(year, day, *, session):
        raise ValueError("Input unavailable")

    namespace["get_puzzle_input"] = fail_fetch
    with pytest.raises(ValueError):
        run(failed_cell)
    run("Part 1", "Submit")

    assert namespace["part1_answer"] is None
    assert namespace["part2_answer"] is None
    assert submissions == []


def test_template_requires_reloaded_input_after_account_switch(monkeypatch, capsys):
    submissions = _mock_template_api(monkeypatch)
    inputs = {"account-a": "10\n20\n", "account-b": "30\n"}
    monkeypatch.setattr(elf, "get_puzzle_input", lambda year, day, *, session: inputs[session])
    run, namespace = _run_cells(_implemented_source())
    namespace["PART"] = 2
    run("Load Input", "Parse Input", "Part 2")
    namespace["SUBMIT"] = True

    monkeypatch.setenv("AOC_SESSION", "account-b")
    run("Submit")

    assert submissions == []
    assert "Rerun from Load Input" in capsys.readouterr().out

    run("Load Input", "Parse Input", "Part 2")
    namespace["SUBMIT"] = True
    run("Submit")
    assert submissions == [((2026, 1, 2, 1), {"session": "account-b"})]
    assert "_session" not in namespace


def test_submission_approval_is_single_use(monkeypatch):
    submissions = _mock_template_api(monkeypatch)
    run, namespace = _run_cells(_implemented_source())
    run("Load Input", "Parse Input", "Part 1")
    namespace["SUBMIT"] = True
    run("Submit", "Submit")

    assert [args[1] for args, _ in submissions] == [1]

    namespace.update(DAY=2, SUBMIT=True)
    run("Load Input", "Parse Input", "Part 1", "Submit")
    assert [args[1] for args, _ in submissions] == [1]

    namespace["SUBMIT"] = True
    run("Submit")
    assert [args[1] for args, _ in submissions] == [1, 2]


def test_importing_template_never_submits_answers(monkeypatch, capsys):
    submissions = _mock_template_api(monkeypatch)
    spec = importlib.util.spec_from_file_location("elf_day_template", TEMPLATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)

    spec.loader.exec_module(module)

    assert module.part1_answer is None
    assert module.part2_answer is None
    assert submissions == []
    assert capsys.readouterr().out == ""
