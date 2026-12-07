# CIRCL Passive SSL

Expand IP attributes, including IP and port composites, into observed X.509
certificates. Expand `sha1` or `x509-fingerprint-sha1` into a certificate and the
IP addresses it was seen on. The lookup uses the
[CIRCL Passive SSL v2 API](https://www.circl.lu/services/passive-ssl/) with the
configured `username` and `password`.

The expansion returns existing `x509` objects and reference links. It preserves
fingerprints and available IP relationships when the certificate detail endpoint
cannot return data. The ICSI notary's first and last observation days, measured
from the Unix epoch, populate the certificate's UTC `first_seen` and `last_seen`.
Those times apply to the certificate as a whole. Certificate validity dates
remain in `validity-not-before` and `validity-not-after`.

Run `pytest tests/test_circl_passivessl.py` for mocked forward and reverse
lookups, including partial responses and observation dates.
