import json
from unittest.mock import Mock, patch

import pytest
import requests

from misp_modules.modules.expansion import ransomlook, ransomlook_actor, ransomlook_group, ransomlook_wallet

_UUID = "5b582d80-7a7e-4b6a-9f22-77656e72bb3b"


def _request(value="Acme Corporation", attribute_type="text", config=None):
    return json.dumps({"attribute": {"type": attribute_type, "value": value, "uuid": _UUID}, "config": config})


@pytest.fixture
def api():
    with patch.object(requests, "get") as get:
        yield get


def _relations(obj):
    return {attribute["object_relation"]: attribute["value"] for attribute in obj["Attribute"]}


def _references(obj):
    return {(r["referenced_uuid"], r["relationship_type"]) for r in obj["ObjectReference"]}


@pytest.mark.parametrize("wrapped", [False, True])
def test_legacy_post_search(api, wrapped):
    posts = [
        {
            "group_name": "example-group",
            "post_title": "Acme Corporation",
            "discovered": "2026-05-30T12:34:56",
            "post_url": "http://exampleonion.onion/acme",
            "description": "Victim leak post",
            "country": "US",
            "sector": "Manufacturing",
            "website": "https://acme.example",
        }
    ]
    api.return_value.json.return_value = {"results": posts} if wrapped else posts
    (obj,) = ransomlook.handler(_request())["results"]["Object"]
    api.assert_called_once_with(
        "https://www.ransomlook.io/api/search",
        params={"q": "Acme Corporation"},
        headers={"User-Agent": "misp-modules"},
        timeout=30,
    )
    assert obj["name"] == "ransomware-group-post"
    relations = _relations(obj)
    assert relations["title"] == "Acme Corporation"
    assert relations["entity-name"] == "Acme Corporation"
    assert relations["ransomware-group"] == "example-group"
    assert relations["date-published"] == "2026-05-30T12:34:56"
    assert relations["leak-site-url"] == "http://exampleonion.onion/acme"
    assert relations["website"] == "https://acme.example"
    assert _references(obj) == {(_UUID, "related-to")}


def test_search_returns_all_live_result_types(api):
    api.return_value.json.return_value = {
        "posts": [
            {"post_title": "Private hit", "private": True},
            {},
            "not a post",
            {
                "post_title": "Acme",
                "group_name": "example-group",
                "discovered": "2026-05-30T12:34:56",
                "screen": "screenshot data",
                "source": "archived HTML",
            },
            {"post_title": "Beyond limit"},
        ],
        "groups": [{"name": "example-group", "meta": "Ransomware operation"}],
        "markets": [{"name": "example-forum", "meta": "Forum"}],
        "leaks": [
            {
                "name": "Acme breach",
                "key": "123",
                "records": "1,002",
                "indexed": "2026-05-31",
                "columns": ["email", "email", "username"],
                "location": ["https://example.invalid/dump"],
            }
        ],
        "notes": [{"name": "README.txt", "group_name": "example-group", "content": "Static note text"}],
    }
    post, group, market, breach, note = ransomlook.handler(_request(config={"max_results": "1"}))["results"]["Object"]
    assert [obj["name"] for obj in (post, group, market, breach, note)] == [
        "ransomware-group-post",
        "intrusion-set",
        "organization",
        "breach",
        "ransom-note",
    ]
    assert post["first_seen"] == "2026-05-30T12:34:56+00:00"
    assert _relations(post) == {"title": "Acme", "entity-name": "Acme", "ransomware-group": "example-group"}
    assert _relations(group) == {"name": "example-group", "description": "Ransomware operation"}
    assert _relations(market)["name"] == "example-forum"
    assert _relations(breach)["record-count"] == "1002"
    assert _relations(breach)["added-date"] == "2026-05-31T00:00:00"
    assert _relations(breach)["link"] == "https://www.ransomlook.io/api/leaks/leaks/123"
    assert [a["value"] for a in breach["Attribute"] if a["object_relation"] == "data-classes"] == ["email", "username"]
    assert _relations(note) == {
        "title": "README.txt",
        "content": "Static note text",
        "source": "RansomLook",
        "ransomware-group": "example-group",
    }
    for obj in (post, group, market, breach, note):
        assert _references(obj) == {(_UUID, "related-to")}
        assert all(not attr["to_ids"] for attr in obj["Attribute"])


def test_search_with_no_posts_still_imports_other_matches(api):
    api.return_value.json.return_value = {"posts": [], "groups": [{"name": "example-group"}]}
    (obj,) = ransomlook.handler(_request())["results"]["Object"]
    assert obj["name"] == "intrusion-set"


def test_group_lookup_links_mirrors_and_posts_to_group(api):
    api.return_value.json.return_value = [
        {
            "meta": "Description",
            "locations": [
                {"slug": "https://private.example", "private": True},
                {"slug": "http://mirror.example", "available": False, "lastscrape": "2026-06-03T08:30:00Z"},
            ],
        },
        [
            {"post_title": "Acme", "published": "2026-05-30T08:00:00Z", "discovered": "2026-05-31T12:00:00Z"},
            {"post_title": "Beyond limit"},
        ],
    ]
    group, mirror, post = ransomlook_group.handler(_request("Example Group", "threat-actor", {"max_results": 1}))[
        "results"
    ]["Object"]
    assert api.call_args.args[0].endswith("/group/Example%20Group")
    assert _relations(group)["name"] == "example group"
    assert _relations(mirror)["url"] == "http://mirror.example"
    assert _relations(mirror)["text"] == "RansomLook reported this mirror down."
    assert _relations(mirror)["last-seen"] == "2026-06-03T08:30:00+00:00"
    assert "last_seen" not in mirror

    api.return_value.json.return_value[0]["locations"][1]["available"] = True
    _, observed_mirror, _ = ransomlook_group.handler(_request("Example Group", "threat-actor", {"max_results": 1}))[
        "results"
    ]["Object"]
    assert observed_mirror["last_seen"] == "2026-06-03T08:30:00+00:00"
    assert _relations(post)["ransomware-group"] == "example group"
    assert _relations(post)["date-published"] == "2026-05-30T08:00:00+00:00"
    assert post["first_seen"] == "2026-05-31T12:00:00+00:00"
    assert _references(group) == {(_UUID, "related-to"), (mirror["uuid"], "uses")}
    assert _references(post) == {(_UUID, "related-to"), (group["uuid"], "attributed-to")}


def test_actor_uses_plural_endpoint_and_preserves_affiliations(api):
    api.return_value.json.return_value = {
        "name": "example actor",
        "aliases": ["example handle"],
        "relations": {"groups": ["example-group"], "forums": ["example-forum"], "peers": [{"name": "example peer"}]},
        "wanted": {"example agency": {"url": "https://agency.example/wanted"}},
    }
    actor, group, market, peer, notice = ransomlook_actor.handler(_request("example actor", "freetext"))["results"][
        "Object"
    ]
    assert api.call_args.args[0].endswith("/actors/example%20actor")
    assert _relations(actor)["alias"] == "example handle"
    assert [o["name"] for o in (actor, group, market, peer, notice)] == [
        "person",
        "intrusion-set",
        "organization",
        "person",
        "url",
    ]
    assert _references(actor) == {(_UUID, "related-to")} | {
        (o["uuid"], "related-to") for o in (group, market, peer, notice)
    }


@pytest.mark.parametrize(
    ("attribute_type", "chain", "relation", "symbol"),
    [("btc", "bitcoin", "address", "BTC"), ("xmr", "monero", "address-xmr", "XMR")],
)
def test_typed_wallet_lookup(api, attribute_type, chain, relation, symbol):
    api.return_value.json.return_value = {
        "address": "test-address",
        "tx_count": 0,
        "last_tx_time": "2026-06-03T08:30:00Z",
        "updated_at": "invalid",
    }
    (obj,) = ransomlook_wallet.handler(_request("test-address", attribute_type))["results"]["Object"]
    assert api.call_args.args[0].endswith(f"/crypto/addr/{chain}/test-address")
    assert obj["last_seen"] == "2026-06-03T08:30:00+00:00"
    assert "first_seen" not in obj
    assert _relations(obj) == {
        relation: "test-address",
        "symbol": symbol,
        "last-seen": "2026-06-03T08:30:00+00:00",
        "total-transactions": "0",
    }


def test_wallet_lookup_supports_other_chains_for_groups(api):
    api.return_value.json.return_value = {
        "group": "example-group",
        "by_chain": {"ethereum": [{"address": "test-address", "source": "test-source", "risk_score": 0}]},
    }
    (obj,) = ransomlook_wallet.handler(_request("example-group", "threat-actor"))["results"]["Object"]
    assert api.call_args.args[0].endswith("/crypto/example-group")
    assert _relations(obj) == {
        "address-crypto": "test-address",
        "symbol": "ETH",
        "text": "Group: example-group\nData source: test-source\nRansomLook risk score: 0/100",
    }


def test_ransomlook_reports_http_error_and_handles_missing_actor(api):
    response = Mock(status_code=401)
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(response=response)
    api.return_value = response
    assert ransomlook.handler(_request()) == {"error": "RansomLook API returned HTTP status 401."}
    response.status_code = 404
    assert ransomlook_actor.handler(_request()) == {"error": "No results found on RansomLook for this text attribute."}


def test_ransomlook_distinguishes_invalid_json_and_timeout(api):
    api.return_value.json.side_effect = requests.exceptions.JSONDecodeError("Invalid", "", 0)
    assert ransomlook.handler(_request()) == {"error": "RansomLook API returned an invalid JSON response."}
    api.side_effect = requests.exceptions.Timeout
    assert ransomlook.handler(_request()) == {"error": "RansomLook API request timed out."}


@pytest.mark.parametrize("value, config", [(" ", None), ("a", None), ([], None), ("acme", {"max_results": 251})])
def test_search_rejects_bad_inputs_before_request(api, value, config):
    assert "error" in ransomlook.handler(_request(value, config=config))
    api.assert_not_called()


def test_exact_lookup_cannot_change_endpoint_path(api):
    assert "error" in ransomlook_group.handler(_request("../actors/example"))
    api.assert_not_called()
