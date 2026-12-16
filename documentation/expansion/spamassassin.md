# SpamAssassin Email Report

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Send an RFC 5322 email attachment to a configured
[SpamAssassin `spamd` daemon](https://spamassassin.apache.org/full/4.0.x/doc/spamd.html).
Set `MISP_SPAMD_HOST` and `MISP_SPAMD_PORT` on the module server. Defaults
are `127.0.0.1` and `783`. The SPAMC protocol carries the attachment, so use
a local daemon or a trusted transport. The module limits decoded input to
5 MiB. The daemon's own message limits also apply.

The returned annotation links the daemon's spam decision, score, threshold
and textual rule report to the source attachment. It preserves any source
`first_seen` and `last_seen` dates.

Run `pytest tests/test_spamassassin.py` for the local protocol round trip and
malformed-response tests.
