import pytest

from elf.helpers import ints, manhattan, md5, neighbors4, neighbors8, parse_input, read_input, timer


@pytest.mark.parametrize(
    ("value", "digest"),
    [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("café", "07117fe4a1ebd544965dc19573183da2"),
    ],
)
def test_md5(value, digest):
    assert md5(value) == digest


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Sensor at x=-12, y=34", [-12, 34]),
        ("r2: 3-5, --7, +-8, -+9", [2, 3, -5, -7, -8, 9]),
        ("+004, - 1, 0, 3.14", [4, 1, 0, 3, 14]),
        ("", []),
        ("no ASCII digits: ２", []),
    ],
)
def test_ints(text, expected):
    assert ints(text) == expected


def test_neighbors4_in_reading_order_at_origin():
    assert neighbors4((0, 0)) == ((-1, 0), (0, -1), (0, 1), (1, 0))


def test_neighbors8_in_reading_order_at_offset():
    assert neighbors8((-1, 3)) == (
        (-2, 2),
        (-2, 3),
        (-2, 4),
        (-1, 2),
        (-1, 4),
        (0, 2),
        (0, 3),
        (0, 4),
    )


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [((4, 2), (4, 2), 0), ((-3, 2), (2, -4), 11), ((0, 8), (0, 3), 5)],
)
def test_manhattan(a, b, distance):
    assert manhattan(a, b) == manhattan(b, a) == distance


def test_public_input_helpers_preserve_their_whitespace_conventions(tmp_path):
    path = tmp_path / "map.txt"
    path.write_text("  ø\n\n x  \n", encoding="utf-8")
    assert parse_input(path.read_text(encoding="utf-8")) == ["  ø", "", " x  "]
    assert read_input(path) == "ø\n\n x"
    assert parse_input("") == []
    with pytest.raises(FileNotFoundError):
        read_input(tmp_path / "missing.txt")


@pytest.mark.parametrize("enabled", [False, True])
def test_timer_preserves_return_value_and_optional_reporting(enabled):
    messages = []

    @timer(enabled=enabled, logger=messages.append)
    def double(value):
        return 2 * value

    assert double(0) == 0
    assert double.__name__ == "double"
    assert len(messages) == int(enabled)
    if enabled:
        assert "double" in messages[0]
