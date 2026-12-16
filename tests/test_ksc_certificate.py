from base64 import b64encode

import pytest

from misp_modules.modules.expansion import ksc_certificate as module
from tests.ksc_helpers import END, TIME, check, fields, query, typed, view


@pytest.mark.parametrize("kind,size", [("x509-fingerprint-sha1", 40), ("x509-fingerprint-sha256", 64)])
def test_certificate(kind, size):
    digest = "c" * size
    row = {
        "CERT_THUMBPRINT": typed("binary", b64encode(bytes.fromhex(digest)).decode()),
        "CERT_SERIAL": typed("binary", "AQI="),
        "CERT_ISSUER": "CN=Example",
        "CERT_VALIDFROM": typed("datetime", TIME),
        "CERT_VALIDTO": typed("datetime", END),
    }
    with view(row) as post:
        (cert,) = module.handler(query(kind, digest.upper()))["results"]["Object"]
    params = post.call_args_list[1].kwargs["json"]
    assert params["wstrFilter"] == f"(CERT_THUMBPRINT=0x{digest})"
    assert params["wstrViewName"] == "ACExeFileCertificatesSrvViewName"
    assert fields(cert)[kind] == digest and fields(cert)["serial-number"] == "0102"
    assert fields(cert)["validity-not-before"].startswith("2024-01-01")
    assert fields(cert)["validity-not-after"].startswith("2024-01-02")
    check(cert)


def test_wrong_thumbprint():
    with view({"CERT_THUMBPRINT": typed("binary", "AQI=")}):
        assert module.handler(query("x509-fingerprint-sha1", "c" * 40))["results"]["Object"][0]["name"] == "annotation"
