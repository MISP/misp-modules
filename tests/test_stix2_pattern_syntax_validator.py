import json

import pytest

from misp_modules.modules.expansion import stix2_pattern_syntax_validator as module


def validate(pattern):
    return module.handler(json.dumps({"stix2-pattern": pattern}))["results"][0]["values"]


@pytest.mark.parametrize(
    "pattern",
    [
        "[ipv4-addr:value = '198.51.100.7']",
        "[file:name = 'a.exe' AND file:size = 10]",
        "[(file:name = 'a.exe' AND file:size = 10) OR file:name = 'b.exe']",
        "[url:value = 'http://example.org/?q=A AND B']",
        "[file:name = 'a.exe'] AND [ipv4-addr:value = '198.51.100.7']",
        "[file:name = 'a.exe'] FOLLOWEDBY [ipv4-addr:value = '198.51.100.7']",
        "([file:name = 'a.exe'] AND [ipv4-addr:value = '198.51.100.7']) WITHIN 300 SECONDS",
        "[file:name = 'a.exe'] REPEATS 5 TIMES",
        "[file:name = 'a.exe'] START t'2026-01-01T00:00:00Z' STOP t'2026-02-01T00:00:00Z'",
    ],
)
def test_valid_pattern(pattern):
    assert validate(pattern) == "Syntax valid"


@pytest.mark.parametrize(
    "pattern",
    [
        "(file:name = 'a.exe')",
        "[file:name = 'a.exe' AND file:size = ]",
        "[file:name = 'a.exe'] AND",
        "[file:name = 'a.exe'] WITHIN 300",
    ],
)
def test_invalid_pattern(pattern):
    assert validate(pattern).startswith("Syntax error")


def test_error_position_is_in_the_submitted_pattern():
    pattern = "[file:name = 'a.exe' AND file:size == == 10]"
    assert validate(pattern).startswith(f"Syntax error: \nError found at line 1:{pattern.rindex('==')}. ")
