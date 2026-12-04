"""Normalize provider observation windows for native MISP fields."""

import re
from datetime import datetime, timezone

EPOCH_PATTERN = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")


def observation_datetime(value):
    """Convert an ISO date/time, a datetime, or Unix seconds to UTC."""
    try:
        if isinstance(value, str):
            value = value.strip()
            if EPOCH_PATTERN.fullmatch(value):
                value = float(value)
            else:
                if value.endswith("Z"):
                    value = value[:-1] + "+00:00"
                elif value.endswith(" UTC"):
                    value = value[:-4] + "+00:00"
                value = datetime.fromisoformat(value)
        if type(value) in (int, float):
            return datetime.fromtimestamp(value, timezone.utc)
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    except (OSError, OverflowError, ValueError):
        pass
    return None


def set_observation_window(misp_item, first=None, last=None):
    """Set each supported observation bound without producing an inverted interval."""
    first, last = observation_datetime(first), observation_datetime(last)
    if first is not None:
        misp_item.first_seen = first
    if last is not None and (first is None or last >= first):
        misp_item.last_seen = last
