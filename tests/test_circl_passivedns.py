import json
from unittest.mock import patch

import orjson
import pymisp
import requests

from misp_modules.modules.expansion import circl_passivedns

SOURCE_UUID = "4f1d2b6e-2a51-4c3d-9a2f-6a7d3c9e1b20"
FIRST = 1696780845
LAST = 1697183586
FIRST_UTC = "2023-10-08T16:00:45+00:00"
LAST_UTC = "2023-10-13T07:53:06+00:00"
RECORD = {"rrname": "example.com", "rrtype": "A", "rdata": "192.0.2.1"}


def _query(value="example.com", kind="domain"):
    return {
        "attribute": {"type": kind, "value": value, "uuid": SOURCE_UUID},
        "config": {"username": "fixture-user", "password": "fixture-password"},
    }


def _response(*records):
    response = requests.Response()
    response.status_code = 200
    response._content = "\n".join(json.dumps(record) for record in records).encode("utf-8")
    response.encoding = "utf-8"
    return response


def _objects(result):
    # Use the same JSON encoding as the /query endpoint.
    payload = orjson.loads(orjson.dumps(result, default=pymisp.pymisp_json_default))
    (source,) = payload["results"]["Attribute"]
    assert source["uuid"] == SOURCE_UUID
    objs = payload["results"]["Object"]
    for obj in objs:
        assert obj["name"] == "passive-dns"
        (reference,) = obj["ObjectReference"]
        assert reference["referenced_uuid"] == SOURCE_UUID
        assert reference["relationship_type"] == "associated-to"
    return objs


def _relations(obj):
    return {attribute["object_relation"]: attribute["value"] for attribute in obj["Attribute"]}


def test_integer_and_string_epochs_are_serialized_as_utc_and_sorted():
    newer = dict(RECORD, time_first=str(FIRST), time_last=str(LAST), count="20")
    older = dict(RECORD, time_first=FIRST - 20, time_last=FIRST, rdata="192.0.2.2")
    with patch.object(circl_passivedns.requests, "get", return_value=_response(newer, older)) as get:
        result = circl_passivedns.dict_handler(_query())
    get.assert_called_once_with(
        "https://www.circl.lu/pdns/query/example.com",
        auth=("fixture-user", "fixture-password"),
        timeout=15,
    )
    old, new = _objects(result)
    assert old["last_seen"] == FIRST_UTC
    assert new["first_seen"] == FIRST_UTC
    assert new["last_seen"] == LAST_UTC
    attributes = _relations(new)
    assert attributes["time_first"] == FIRST_UTC
    assert attributes["time_last"] == LAST_UTC
    assert int(attributes["count"]) == 20
    assert "origin" not in attributes


def test_millisecond_precision_is_retained_and_the_source_relations_are_preserved():
    record = dict(
        RECORD, time_first=FIRST, time_last=LAST, time_first_ms=str(FIRST * 1000 + 123), time_last_ms=LAST * 1000 + 456
    )
    with patch.object(circl_passivedns.requests, "get", return_value=_response(record)):
        result = circl_passivedns.dict_handler(_query())
    (obj,) = _objects(result)
    attributes = _relations(obj)
    assert obj["first_seen"] == attributes["time_first_ms"] == "2023-10-08T16:00:45.123000+00:00"
    assert obj["last_seen"] == attributes["time_last_ms"] == "2023-10-13T07:53:06.456000+00:00"
    assert attributes["time_first"] == FIRST_UTC
    assert attributes["time_last"] == LAST_UTC


def test_zone_only_dates_populate_the_observation_window():
    record = dict(RECORD, zone_time_first=FIRST, zone_time_last=str(LAST))
    with patch.object(circl_passivedns.requests, "get", return_value=_response(record)):
        result = circl_passivedns.dict_handler(_query())
    (obj,) = _objects(result)
    attributes = _relations(obj)
    assert obj["first_seen"] == attributes["zone_time_first"] == FIRST_UTC
    assert obj["last_seen"] == attributes["zone_time_last"] == LAST_UTC


def test_invalid_or_inverted_dates_do_not_discard_observations():
    reversed_dates = dict(RECORD, time_first=LAST, time_last=FIRST)
    bad_dates = dict(RECORD, time_first=True, time_last="bad timestamp", rdata="192.0.2.2")
    with patch.object(circl_passivedns.requests, "get", return_value=_response(reversed_dates, bad_dates)):
        result = circl_passivedns.dict_handler(_query())
    reversed_obj, bad_obj = _objects(result)
    assert reversed_obj["first_seen"] == LAST_UTC
    assert "last_seen" not in reversed_obj
    assert _relations(reversed_obj)["time_last"] == FIRST_UTC
    assert "first_seen" not in bad_obj and "last_seen" not in bad_obj
    assert not {"time_first", "time_last"} & _relations(bad_obj).keys()


def test_ip_port_lookup_queries_the_address_and_preserves_a_partial_window():
    record = dict(RECORD, time_last=LAST)
    with patch.object(circl_passivedns.requests, "get", return_value=_response(record)) as get:
        result = circl_passivedns.dict_handler(_query("2001:db8::1|443", "ip-dst|port"))
    assert get.call_args.args[0] == "https://www.circl.lu/pdns/query/2001:db8::1"
    (obj,) = _objects(result)
    assert "first_seen" not in obj
    assert obj["last_seen"] == LAST_UTC
