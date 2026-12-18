"""Unit tests for atlas_collect (mocked RIPE Atlas API, no network)."""

import base64
import datetime
import json
from pathlib import Path
from unittest.mock import patch

import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from misp_modules.modules.expansion import atlas_collect

COLLECTOR = "misp_modules.modules.expansion._atlas.collector"

FIXTURES = Path(__file__).parent / "fixtures" / "ripe_atlas"

MEASUREMENT_UUID = "8c5e3a5e-0b4f-4f6f-9d1a-0d3c2b1a9e01"
MSM_ID = "236530947"

# Synthetic ping results in the RIPE Atlas format: three probes answered and
# one got no reply.
RESULTS = json.loads((FIXTURES / "results_atlas_collect_ping.json").read_text())


def _metadata(status_id=4, status_name="Stopped", probes_scheduled=4, measurement_type="ping", all_scheduled=True):
    return {
        "id": int(MSM_ID),
        "type": measurement_type,
        "status": {"id": status_id, "name": status_name},
        "probes_scheduled": probes_scheduled,
        "is_all_scheduled": all_scheduled,
    }


def _object(**values):
    attributes = {"msm-id": MSM_ID, "measurement-type": "ping"}
    attributes.update(values)
    return {
        "name": "ripe-atlas-measurement",
        "uuid": MEASUREMENT_UUID,
        "Attribute": [
            {"object_relation": relation, "value": value} for relation, value in attributes.items() if value is not None
        ],
    }


def _query(source=None, **config_overrides):
    config = {"api_key": "test-key"}
    config.update(config_overrides)
    return json.dumps({
        "module": "atlas_collect",
        "object": _object() if source is None else source,
        "config": config,
    })


def _run(query, metadata=None, results=None):
    """Run the handler with the API mocked."""
    metadata = _metadata() if metadata is None else metadata
    results = RESULTS if results is None else results
    with (
        patch(f"{COLLECTOR}.get_measurement", return_value=metadata) as get_measurement,
        patch(f"{COLLECTOR}.get_results", return_value=results) as get_results,
    ):
        response = atlas_collect.handler(query)
    return response, get_measurement, get_results


def _result_object(response):
    objects = response["results"]["Object"]
    assert len(objects) == 1
    return objects[0]


def _relations(obj):
    relations = {}
    for attribute in obj["Attribute"]:
        relations.setdefault(attribute["object_relation"], []).append(attribute)
    return relations


def _value(obj, relation):
    return _relations(obj)[relation][0]["value"]


def _tag(obj):
    return [tag["name"] for tag in _relations(obj)["msm-id"][0]["Tag"]]


def test_returns_a_new_result_object():
    response, _, _ = _run(_query())
    result = _result_object(response)
    assert result["name"] == "ripe-atlas-result"
    assert _value(result, "msm-id") == MSM_ID
    assert "collection-time" in _relations(result)


def test_result_references_the_measurement():
    result = _result_object(_run(_query())[0])
    references = result["ObjectReference"]
    assert len(references) == 1
    assert references[0]["referenced_uuid"] == MEASUREMENT_UUID
    assert references[0]["relationship_type"] == "derived-from"


def test_enriched_object_is_not_returned():
    """MISP cannot update an existing object, so it must not be echoed."""
    response, _, _ = _run(_query())
    assert all(obj["name"] != "ripe-atlas-measurement" for obj in response["results"]["Object"])
    assert "Attribute" not in response["results"]


def test_ping_summary():
    result = _result_object(_run(_query())[0])
    assert int(_value(result, "results-received")) == 4
    assert int(_value(result, "probes-scheduled")) == 4
    # The fourth probe got no reply.
    assert int(_value(result, "probes-reached-target")) == 3
    assert float(_value(result, "rtt-min")) == 2.393
    # Median of the per-probe medians 2.402, 47.076 and 139.2.
    assert float(_value(result, "rtt-median")) == 47.076
    assert float(_value(result, "rtt-max")) == 140.1


def test_observed_ips_are_distinct():
    result = _result_object(_run(_query())[0])
    assert [attribute["value"] for attribute in _relations(result)["observed-ip"]] == ["200.3.14.10"]


def test_observed_ips_are_not_ids_indicators():
    """They may belong to shared infrastructure such as a CDN."""
    result = _result_object(_run(_query())[0])
    assert all(attribute["to_ids"] is False for attribute in _relations(result)["observed-ip"])


def test_real_ipv6_results_from_a_cdn():
    """Results of msm 236556669: ping to www.apple.com from probes worldwide."""
    real = json.loads((FIXTURES / "results_236556669.json").read_text())
    metadata = _metadata(status_id=2, status_name="Ongoing", probes_scheduled=10)
    result = _result_object(_run(_query(), metadata=metadata, results=real)[0])
    assert _tag(result) == ['ripe-atlas:status="collected"']
    assert int(_value(result, "results-received")) == 10
    assert int(_value(result, "probes-reached-target")) == 9
    assert len(_relations(result)["observed-ip"]) == 9
    assert float(_value(result, "rtt-min")) == 1.097
    assert float(_value(result, "rtt-median")) == 14.707
    assert float(_value(result, "rtt-max")) == 248.787


def test_raw_results_are_attached():
    result = _result_object(_run(_query())[0])
    attachment = _relations(result)["raw-results"][0]
    assert attachment["value"] == f"ripe-atlas-{MSM_ID}-results.json"
    assert json.loads(base64.b64decode(attachment["data"])) == RESULTS


def test_measurement_status_is_recorded():
    result = _result_object(_run(_query())[0])
    assert _value(result, "status") == "Stopped"


def test_terminal_status_is_collected():
    result = _result_object(_run(_query())[0])
    assert _tag(result) == ['ripe-atlas:status="collected"']


def test_all_probes_delivered_is_collected_while_ongoing():
    metadata = _metadata(status_id=2, status_name="Ongoing", probes_scheduled=4)
    result = _result_object(_run(_query(), metadata=metadata)[0])
    assert _tag(result) == ['ripe-atlas:status="collected"']


def test_results_while_probes_are_still_being_assigned_is_partial():
    """Msm 239063708: Scheduled, 2 probes assigned so far, 47 results, 50 requested."""
    metadata = _metadata(status_id=1, status_name="Scheduled", probes_scheduled=2, all_scheduled=False)
    response, _, _ = _run(_query(), metadata=metadata)
    assert _tag(_result_object(response)) == ['ripe-atlas:status="partial"']


def test_missing_assignment_flag_is_partial_while_not_terminal():
    """Without is_all_scheduled the scheduled count cannot be trusted."""
    metadata = _metadata(status_id=2, status_name="Ongoing", probes_scheduled=4)
    del metadata["is_all_scheduled"]
    response, _, _ = _run(_query(), metadata=metadata)
    assert _tag(_result_object(response)) == ['ripe-atlas:status="partial"']


def test_terminal_status_needs_no_assignment_flag():
    metadata = _metadata(all_scheduled=False)
    response, _, _ = _run(_query(), metadata=metadata)
    assert _tag(_result_object(response)) == ['ripe-atlas:status="collected"']


def test_missing_results_while_ongoing_is_partial():
    metadata = _metadata(status_id=2, status_name="Ongoing", probes_scheduled=10)
    result = _result_object(_run(_query(), metadata=metadata)[0])
    assert _tag(result) == ['ripe-atlas:status="partial"']


def test_failed_status_is_failed():
    metadata = _metadata(status_id=7, status_name="Failed")
    result = _result_object(_run(_query(), metadata=metadata, results=[])[0])
    assert _tag(result) == ['ripe-atlas:status="failed"']


def test_stopped_without_results_is_failed():
    result = _result_object(_run(_query(), results=[])[0])
    assert _tag(result) == ['ripe-atlas:status="failed"']
    assert int(_value(result, "results-received")) == 0
    assert "rtt-min" not in _relations(result)


def test_type_is_read_from_the_api_when_missing():
    """An object created by hand may only hold the msm-id."""
    source = _object(**{"measurement-type": None})
    response, _, get_results = _run(_query(source))
    assert _result_object(response)["name"] == "ripe-atlas-result"
    get_results.assert_called_once()


def test_unsupported_type_collects_nothing():
    metadata = _metadata(measurement_type="traceroute")
    response, _, get_results = _run(_query(), metadata=metadata)
    assert "not supported yet" in response["error"]
    get_results.assert_not_called()


def test_type_reported_by_the_api_wins_over_the_object():
    """A hand-made object may say ping for a dns measurement."""
    metadata = _real_metadata("238373292")
    response, _, _ = _run(_query(), metadata=metadata, results=_real_results("238373292"))
    assert "response-code" in _relations(_objects(response)["ripe-atlas-result"])


def test_recurring_measurements_are_rejected():
    metadata = _metadata(status_id=2, status_name="Ongoing")
    metadata["is_oneoff"] = False
    response, _, get_results = _run(_query(), metadata=metadata)
    assert "recurring" in response["error"]
    get_results.assert_not_called()


def test_missing_api_key_collects_nothing():
    response, get_measurement, _ = _run(_query(api_key=""))
    assert "API key" in response["error"]
    get_measurement.assert_not_called()


def test_other_objects_are_rejected():
    source = {"name": "domain-ip", "uuid": MEASUREMENT_UUID, "Attribute": []}
    response, get_measurement, _ = _run(_query(source))
    assert "ripe-atlas-measurement" in response["error"]
    get_measurement.assert_not_called()


def test_measurement_id_must_be_ascii_digits():
    source = _object(**{"msm-id": "\u00b2"})
    response, get_measurement, _ = _run(_query(source))
    assert "numeric msm-id" in response["error"]
    get_measurement.assert_not_called()


def test_object_without_measurement_id_is_rejected():
    source = _object(**{"msm-id": None})
    response, get_measurement, _ = _run(_query(source))
    assert "msm-id" in response["error"]
    get_measurement.assert_not_called()


def test_api_errors_reach_the_analyst():
    from misp_modules.modules.expansion._atlas.client import AtlasError

    with patch(f"{COLLECTOR}.get_measurement", side_effect=AtlasError("RIPE Atlas refused the API key (HTTP 403).")):
        response = atlas_collect.handler(_query())
    assert response["error"].startswith("RIPE Atlas refused the API key")


def test_introspection_and_version():
    assert atlas_collect.introspection() == atlas_collect.mispattributes
    moduleinfo = atlas_collect.version()
    assert moduleinfo["config"] == atlas_collect.moduleconfig
    assert moduleinfo["module-type"] == ["expansion"]


# DNS measurements. The fixtures are real public RIPE Atlas measurements:
# 238373292 asks the resolvers of 10 probes for spiidicasino.com (A),
# 206489401 asks Quad9 for a TXT name built per probe with macros, and
# 238372721 asks an authoritative server from a single probe.


def _real_results(msm_id):
    return json.loads((FIXTURES / f"results_{msm_id}.json").read_text())


def _real_metadata(msm_id):
    return json.loads((FIXTURES / f"meta_{msm_id}.json").read_text())


def _run_real(msm_id):
    return _run(_query(), metadata=_real_metadata(msm_id), results=_real_results(msm_id))[0]


def _objects(response):
    objects = {}
    for obj in response["results"]["Object"]:
        assert obj["name"] not in objects
        objects[obj["name"]] = obj
    return objects


def _values(obj, relation):
    return sorted(attribute["value"] for attribute in _relations(obj).get(relation, []))


def test_dns_with_the_probe_resolvers():
    objects = _objects(_run_real("238373292"))
    result = objects["ripe-atlas-result"]
    assert _tag(result) == ['ripe-atlas:status="collected"']
    assert int(_value(result, "results-received")) == 10
    assert int(_value(result, "probes-reached-target")) == 10
    # Each probe queries every resolver it has: 22 queries, 2 timed out.
    assert int(_value(result, "responses-received")) == 20
    assert _values(result, "response-code") == ["NOERROR: 20", "TIMEOUT: 2"]
    assert _values(result, "observed-ip") == ["104.21.46.246", "172.67.169.136"]
    assert "extended-dns-error" not in _relations(result)


def test_dns_record_holds_every_distinct_answer():
    objects = _objects(_run_real("238373292"))
    record = objects["dns-record"]
    assert _value(record, "queried-domain") == "spiidicasino.com"
    assert _values(record, "a-record") == ["104.21.46.246", "172.67.169.136"]
    assert all(attribute["to_ids"] is False for attribute in record["Attribute"])


def test_result_references_the_dns_record():
    objects = _objects(_run_real("238373292"))
    references = {
        reference["relationship_type"]: reference["referenced_uuid"]
        for reference in objects["ripe-atlas-result"]["ObjectReference"]
    }
    assert references == {"derived-from": MEASUREMENT_UUID, "observed": objects["dns-record"]["uuid"]}


def test_dns_errors_and_extended_errors():
    result = _objects(_run_real("206489401"))["ripe-atlas-result"]
    assert int(_value(result, "results-received")) == 48
    assert int(_value(result, "probes-scheduled")) == 50
    assert int(_value(result, "probes-reached-target")) == 46
    assert _values(result, "response-code") == ["NOERROR: 45", "SERVFAIL: 1", "TIMEOUT: 2"]
    # Hidden in the raw answers: decoded from the EDNS options.
    assert _values(result, "extended-dns-error") == ["29 Synthesized: 2"]


def test_no_dns_record_when_the_name_varies_across_probes():
    """With macros every probe asks for a different name."""
    assert "dns-record" not in _objects(_run_real("206489401"))


def test_dns_against_an_authoritative_server():
    objects = _objects(_run_real("238372721"))
    assert _values(objects["ripe-atlas-result"], "observed-ip") == ["8.8.8.8"]
    assert _value(objects["dns-record"], "queried-domain") == "2f093ccc.test.bunny-ping.com"


def _dns_answer(rcode="NOERROR", addresses=(), ede_code=None, ede_text="test", authoritative=False):
    """Return the base64 answer buffer of a synthetic response for blocked.example (A)."""
    query = dns.message.make_query("blocked.example.", "A")
    answer = dns.message.make_response(query)
    answer.set_rcode(dns.rcode.from_text(rcode))
    if authoritative:
        answer.flags |= dns.flags.AA
    options = [dns.edns.EDEOption(ede_code, ede_text)] if ede_code is not None else []
    answer.use_edns(0, options=options)
    if addresses:
        rrset = answer.find_rrset(
            answer.answer, query.question[0].name, dns.rdataclass.IN, dns.rdatatype.A, create=True
        )
        for address in addresses:
            rrset.add(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, address), 300)
    return base64.b64encode(answer.to_wire()).decode()


def _dns_probe(probe, *responses):
    """A result of ``probe`` asking its resolvers: ``responses`` are (resolver, abuf) pairs."""
    return {
        "fw": 5080,
        "type": "dns",
        "msm_id": 1,
        "prb_id": probe,
        "timestamp": 1794797448,
        "from": "192.0.2.%d" % probe,
        "resultset": [
            {
                "time": 1794797448,
                "subid": index,
                "submax": len(responses),
                "dst_addr": resolver,
                "af": 4,
                "proto": "UDP",
                "result": {"rt": 10.0, "size": 60, "abuf": abuf},
            }
            for index, (resolver, abuf) in enumerate(responses, start=1)
        ],
    }


def _synthetic_dns_results(rcode, ede_code=None, ede_text="test"):
    """Two probes whose resolver answers with ``rcode`` and no records."""
    abuf = _dns_answer(rcode, ede_code=ede_code, ede_text=ede_text)
    return [_dns_probe(probe, ("192.0.2.53", abuf)) for probe in (1, 2)]


def _dns_metadata(probes_scheduled=2):
    metadata = _metadata(measurement_type="dns", probes_scheduled=probes_scheduled)
    metadata.update({"query_argument": "blocked.example.", "query_type": "A"})
    return metadata


def _collect_dns(results, probes_scheduled=2):
    response, _, _ = _run(_query(), metadata=_dns_metadata(probes_scheduled), results=results)
    return _objects(response)


def test_nxdomain_everywhere_is_collected():
    """A name that does not exist is the finding, not a failed collection."""
    metadata = _metadata(measurement_type="dns", probes_scheduled=2)
    metadata["query_argument"] = "blocked.example."
    response, _, _ = _run(_query(), metadata=metadata, results=_synthetic_dns_results("NXDOMAIN"))
    objects = _objects(response)
    result = objects["ripe-atlas-result"]
    assert _tag(result) == ['ripe-atlas:status="collected"']
    assert _values(result, "response-code") == ["NXDOMAIN: 2"]
    assert "observed-ip" not in _relations(result)
    assert "dns-record" not in objects


def test_blocking_resolvers_are_reported():
    metadata = _metadata(measurement_type="dns", probes_scheduled=2)
    metadata["query_argument"] = "blocked.example."
    results = _synthetic_dns_results("NXDOMAIN", ede_code=15)
    result = _objects(_run(_query(), metadata=metadata, results=results)[0])["ripe-atlas-result"]
    assert _values(result, "extended-dns-error") == ["15 Blocked: 2"]


def test_extended_error_text_is_kept():
    results = _synthetic_dns_results("NXDOMAIN", ede_code=15, ede_text="blocked by policy")
    result = _collect_dns(results)["ripe-atlas-result"]
    assert _values(result, "extended-dns-error-text") == ["15 Blocked: blocked by policy (2)"]


def test_extended_error_text_is_trimmed():
    """RFC 8914: the text may end with a null byte; long texts are cut."""
    results = _synthetic_dns_results("NXDOMAIN", ede_code=16, ede_text="x" * 500 + "\x00")
    text = _values(_collect_dns(results)["ripe-atlas-result"], "extended-dns-error-text")[0]
    assert text.startswith("16 Censored: xxx")
    assert "\x00" not in text
    assert len(text) < 260


def test_real_extended_error_text():
    result = _objects(_run_real("206489401"))["ripe-atlas-result"]
    assert _values(result, "extended-dns-error-text") == [
        "29 Synthesized: Result synthesized from aggressive NSEC cache (RFC8198) (2)"
    ]


def test_authoritative_answers_from_public_resolvers():
    """Probe 842 of msm 238373292 gets authoritative answers from 8.8.8.8 and 1.1.1.1."""
    result = _objects(_run_real("238373292"))["ripe-atlas-result"]
    assert _values(result, "dns-anomaly") == [
        "Authoritative answer from public resolver 1.1.1.1 (probe 842)",
        "Authoritative answer from public resolver 8.8.8.8 (probe 842)",
    ]


def test_authoritative_server_is_not_an_anomaly():
    """Msm 238372721 asks an authoritative server directly: its answers are meant to be authoritative."""
    assert "dns-anomaly" not in _relations(_objects(_run_real("238372721"))["ripe-atlas-result"])


def test_non_public_addresses_in_answers():
    abuf = _dns_answer(addresses=["127.0.0.1"])
    results = [_dns_probe(probe, ("192.0.2.53", abuf)) for probe in (1, 2)]
    result = _collect_dns(results)["ripe-atlas-result"]
    assert _values(result, "dns-anomaly") == ["Non-public address in answers: 127.0.0.1 (2 responses)"]


def test_resolvers_that_disagree():
    results = [
        _dns_probe(1, ("192.0.2.53", _dns_answer(addresses=["93.184.215.14"]))),
        _dns_probe(2, ("192.0.2.53", _dns_answer(addresses=["93.184.215.14"]))),
        _dns_probe(3, ("198.51.100.53", _dns_answer("NXDOMAIN"))),
    ]
    result = _collect_dns(results, probes_scheduled=3)["ripe-atlas-result"]
    assert _values(result, "dns-anomaly") == ["Resolvers disagree: 2 responses with addresses, 1 with NXDOMAIN"]


def test_no_records_everywhere_is_not_a_disagreement():
    """A name without an address is normal when every resolver agrees."""
    results = [_dns_probe(probe, ("192.0.2.53", _dns_answer())) for probe in (1, 2)]
    assert "dns-anomaly" not in _relations(_collect_dns(results)["ripe-atlas-result"])


def test_resolver_failures_are_not_a_disagreement():
    results = [
        _dns_probe(1, ("192.0.2.53", _dns_answer(addresses=["93.184.215.14"]))),
        _dns_probe(2, ("192.0.2.53", _dns_answer("SERVFAIL"))),
    ]
    assert "dns-anomaly" not in _relations(_collect_dns(results)["ripe-atlas-result"])


def _certificate(common_name, issuer=None, names=()):
    """Return the PEM of a throwaway certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issued_by = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer or common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issued_by)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


def _tls_probe(probe, address="93.184.215.14", **fields):
    result = {
        "fw": 5130,
        "type": "sslcert",
        "msm_id": 1,
        "prb_id": probe,
        "timestamp": 1794863320,
        "from": "192.0.2.%d" % probe,
        "af": 4,
        "dst_name": "www.example.com",
        "dst_addr": address,
        "dst_port": "443",
    }
    result.update(fields)
    return result


def _collect_tls(results):
    metadata = _metadata(measurement_type="sslcert", probes_scheduled=len(results))
    response, _, _ = _run(_query(), metadata=metadata, results=results)
    return response["results"]["Object"]


def _named(objects, name):
    return [obj for obj in objects if obj["name"] == name]


def test_real_tls_results():
    """Msm 238904968: 14 of 58 probes got the same self-signed certificate."""
    objects = _collect_tls(_real_results("238904968"))
    result = _named(objects, "ripe-atlas-result")[0]
    fingerprint = "b0dcefdc9fbe324cded469a5673c95a1683d9faaf50009d9ff8c42fb5ddf3632"
    assert _tag(result) == ['ripe-atlas:status="collected"']
    assert _value(result, "results-received") == "58"
    assert _value(result, "probes-reached-target") == "14"
    assert _values(result, "observed-ip") == ["153.52.140.5"]
    assert _values(result, "tls-certificate") == [f"radar.expresshost.cloud (sha256 {fingerprint}): 14"]
    assert _values(result, "tls-error") == ["connect: timeout: 1", "timeout reading hello: 43"]
    assert "tls-anomaly" not in _relations(result)
    assert _value(result, "rtt-min") == 39.012

    certificates = _named(objects, "x509")
    assert len(certificates) == 1
    certificate = certificates[0]
    assert _value(certificate, "x509-fingerprint-sha256") == fingerprint
    assert _value(certificate, "serial-number") == "252043d2f32ab059790b1be1e6601be281dc2b3c"
    assert _value(certificate, "subject") == "CN=radar.expresshost.cloud"
    assert _value(certificate, "issuer") == "CN=radar.expresshost.cloud"
    assert _value(certificate, "self_signed") in (True, "1")
    assert _value(certificate, "validity-not-after").startswith("2026-11-17T21:08:35")
    assert _value(certificate, "pem").startswith("-----BEGIN CERTIFICATE-----")


def test_result_references_each_certificate():
    objects = _collect_tls(_real_results("238904968"))
    result = _named(objects, "ripe-atlas-result")[0]
    references = {ref["referenced_uuid"]: ref["relationship_type"] for ref in result["ObjectReference"]}
    assert references[_named(objects, "x509")[0]["uuid"]] == "observed"
    assert references[MEASUREMENT_UUID] == "derived-from"


def test_certificates_are_not_ids_indicators():
    for certificate in _named(_collect_tls(_real_results("238904968")), "x509"):
        assert not any(attribute.get("to_ids") for attribute in certificate["Attribute"])


def test_only_the_server_certificate_of_a_chain_is_described():
    chain = [_certificate("www.example.com", issuer="Example CA", names=["www.example.com", "example.com"])]
    chain.append(_certificate("Example CA"))
    objects = _collect_tls([_tls_probe(1, cert=chain, ttc=10.0), _tls_probe(2, cert=chain, ttc=30.0)])
    certificates = _named(objects, "x509")
    assert len(certificates) == 1
    assert _value(certificates[0], "issuer") == "CN=Example CA"
    assert _values(certificates[0], "dns_names") == ["example.com", "www.example.com"]
    assert _value(certificates[0], "self_signed") in (False, "0")


def test_probes_getting_different_certificates():
    genuine = [_certificate("www.example.com", issuer="Example CA")]
    forged = [_certificate("www.example.com", issuer="Filter CA")]
    results = [_tls_probe(1, cert=genuine), _tls_probe(2, cert=genuine), _tls_probe(3, cert=forged)]
    objects = _collect_tls(results)
    result = _named(objects, "ripe-atlas-result")[0]
    assert _values(result, "tls-anomaly") == ["Probes got 2 different certificates"]
    assert len(_named(objects, "x509")) == 2
    assert len(result["ObjectReference"]) == 3


def test_tls_alerts_are_counted():
    results = [
        _tls_probe(1, alert={"level": 2, "description": 40}),
        _tls_probe(2, alert={"level": 2, "decription": 40}),
        _tls_probe(3, err="connect: timeout"),
    ]
    objects = _collect_tls(results)
    result = _named(objects, "ripe-atlas-result")[0]
    assert _values(result, "tls-error") == ["TLS alert handshake_failure: 2", "connect: timeout: 1"]
    assert _value(result, "probes-reached-target") == "0"
    assert not _named(objects, "x509")
    assert "rtt-min" not in _relations(result)


def test_unreadable_certificate_does_not_break_the_collection():
    objects = _collect_tls([_tls_probe(1, cert=["not a certificate"])])
    result = _named(objects, "ripe-atlas-result")[0]
    assert _values(result, "tls-error") == ["unreadable certificate: 1"]
