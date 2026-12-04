from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from misp_modules.lib.observation_times import observation_datetime, set_observation_window


@pytest.mark.parametrize(
    "value",
    [1704067200, "1704067200", "2024-01-01", "2024-01-01T01:00:00+01:00", "2024-01-01 00:00:00 UTC"],
)
def test_provider_timestamps_are_normalized_to_utc(value):
    assert observation_datetime(value) == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_partial_or_inverted_windows_do_not_synthesize_dates():
    item = SimpleNamespace()
    set_observation_window(item, True, "2024-01-01T00:00:00Z")
    assert vars(item) == {"last_seen": datetime(2024, 1, 1, tzinfo=timezone.utc)}
    item = SimpleNamespace()
    set_observation_window(item, "2024-02-01", "2024-01-01")
    assert vars(item) == {"first_seen": datetime(2024, 2, 1, tzinfo=timezone.utc)}
