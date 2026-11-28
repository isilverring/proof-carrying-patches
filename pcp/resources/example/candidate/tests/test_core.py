from toycalc import divide


def test_divide() -> None:
    assert divide(6, 3) == 2


def test_zero_division_returns_none() -> None:
    assert divide(1, 0) is None
