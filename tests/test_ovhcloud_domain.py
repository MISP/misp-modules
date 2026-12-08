import json
from unittest.mock import Mock

from misp_modules.modules.action_mod import ovhcloud_domain as module

EVENT = "607efdec-f3f6-4f4a-aeb3-3fb266961877"
PARAMS = {"operation": "availability", "domain": "managed.example"}


def _call(preview=True, **params):
    return module.handler(
        json.dumps(
            {
                "data": {"Event": {"uuid": EVENT, "info": "do not send this event text"}},
                "params": {**PARAMS, **params, **({"dry_run": False} if not preview else {})},
            }
        )
    )


def _assert_receipt(result, status):
    assert "error" not in result, result
    assert result["result_key"] == "ovhcloud_domain"
    data = result["data"]
    assert data["status"] == status
    (annotation,) = data["Object"]
    assert annotation["name"] == "annotation"
    assert annotation["first_seen"] == annotation["last_seen"]
    assert annotation["first_seen"]
    assert annotation["ObjectReference"][0]["referenced_uuid"] == EVENT
    assert all(not attr["to_ids"] for attr in annotation["Attribute"])
    return data


def test_dry_run_and_reject_unexpected_parameters(monkeypatch):
    apply = Mock(side_effect=AssertionError("dry run must not execute"))
    monkeypatch.setattr(module, "_apply", apply)
    assert _call()["data"]["dry_run"] is True
    assert "Object" not in _call()["data"]
    assert "error" in _call(endpoint="https://attacker.example")
    assert "error" in _call(dry_run="maybe")
    assert "error" in module.handler(json.dumps({"data": {"Event": {"uuid": "invalid"}}, "params": PARAMS}))
    apply.assert_not_called()


def test_ovh_reads_available_offers_without_ordering(monkeypatch):
    client = Mock()
    client.post.return_value = {"cartId": "cart-1"}
    client.get.return_value = [
        {"action": "create", "orderable": True},
        {"action": "transfer", "orderable": True},
    ]
    monkeypatch.setattr(module, "_client", lambda: (client, RuntimeError))
    assert _assert_receipt(_call(False), "available")["orderable_offer_count"] == 1
    assert client.post.call_args.args == ("/order/cart",)
    client.get.assert_called_once_with("/order/cart/cart-1/domain", domain="managed.example")


def test_ovh_redirects_only_the_approved_zone(monkeypatch):
    from unittest.mock import call

    monkeypatch.setenv("OVHCLOUD_REDIRECT_ZONE", "managed.example")
    monkeypatch.setenv("OVHCLOUD_REDIRECT_TARGET", "https://sink.example/")
    client = Mock()
    client.get.side_effect = [[8], []]
    monkeypatch.setattr(module, "_client", lambda: (client, RuntimeError))
    assert "approved" in _call(False, operation="redirect", domain="other.example")["error"]
    assert client.mock_calls == []
    assert _assert_receipt(_call(False, operation="redirect"), "redirect_configured")["host_count"] == 2
    root = "/domain/zone/managed.example"
    params = {"target": "https://sink.example/", "type": "visiblePermanent"}
    assert client.mock_calls == [
        call.get(f"{root}/redirection", subDomain=""),
        call.get(f"{root}/redirection", subDomain="www"),
        call.put(f"{root}/redirection/8", subDomain="", **params),
        call.post(f"{root}/redirection", subDomain="www", **params),
        call.post(f"{root}/refresh"),
    ]


def test_ovh_quote_returns_cart_and_price_without_checkout(monkeypatch):
    from unittest.mock import call

    client = Mock()
    client.get.return_value = [
        {
            "action": "create",
            "orderable": True,
            "duration": ["P1Y"],
            "planCode": "fr",
            "pricingMode": "create-default",
        }
    ]
    client.post.side_effect = [
        {"cartId": "cart-1"},
        {"itemId": 18, "prices": [{"label": "TOTAL", "price": {"value": 6.99, "currencyCode": "EUR"}}]},
    ]
    monkeypatch.setattr(module, "_client", lambda: (client, RuntimeError))
    data = _assert_receipt(_call(False, operation="quote"), "quoted")
    assert (data["cart_id"], data["total"], data["currency"]) == ("cart-1", 6.99, "EUR")
    assert client.mock_calls == [
        call.post("/order/cart", description="MISP domain availability lookup", ovhSubsidiary="FR"),
        call.get("/order/cart/cart-1/domain", domain="managed.example"),
        call.post(
            "/order/cart/cart-1/domain",
            domain="managed.example",
            duration="P1Y",
            quantity=1,
            planCode="fr",
            pricingMode="create-default",
        ),
    ]
