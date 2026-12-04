from misp_modules.modules.expansion.stairwell import parse_response


def test_file_first_observed_in_stairwell():
    result = parse_response({"stairwellFirstSeenTime": "2024-01-01T00:20:30Z"})
    (obj,) = result["results"]["Object"]
    assert obj["first_seen"] == "2024-01-01T00:20:30+00:00"
    assert "last_seen" not in obj
