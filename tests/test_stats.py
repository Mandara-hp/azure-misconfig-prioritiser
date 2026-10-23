"""Tests for the Wilson interval against hand-checked values."""

import pytest

from azprio.stats import wilson


@pytest.mark.parametrize(("k", "n", "low", "high"), [
    (7, 7, 0.646, 1.0), (6, 7, 0.487, 0.974), (3, 7, 0.158, 0.750),
    (5, 5, 0.566, 1.0), (4, 5, 0.376, 0.964), (0, 5, 0.0, 0.434), (1, 3, 0.061, 0.792),
])
def test_known_values(k, n, low, high):
    lo, hi = wilson(k, n)
    assert lo == pytest.approx(low, abs=0.001)
    assert hi == pytest.approx(high, abs=0.001)


def test_zero_trials_is_undefined():
    assert wilson(0, 0) is None
