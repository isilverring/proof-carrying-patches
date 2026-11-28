import pytest

from toycalc import divide


def test_divide() -> None:
    assert divide(6, 3) == 2


def test_zero_division() -> None:
    with pytest.raises(ZeroDivisionError):
        divide(1, 0)
