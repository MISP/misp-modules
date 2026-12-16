# DNSDumpster Lookup

**Topics** [DNS and passive DNS](../mkdocs/topics.md#dns-and-passive-dns), [Domains and WHOIS](../mkdocs/topics.md#domains-and-whois)

Expand a domain or hostname with previously collected records from the
[DNSDumpster domain API](https://dnsdumpster.com/developer/). Set `apikey`
to your DNSDumpster API key.

Address results become `domain-ip` objects retaining the DNS record category,
IP, PTR and reported network context. TXT records use the `dns-record`
template. Host-only results use an annotation. The documented response has
no observation timestamps, so the module leaves those bounds unset.

`page` selects one provider page (default 1). Additional pages require the
provider plan that supports pagination. `max_results` caps the number of
mapped records (default 50, range 1–200), with an annotation when results are
truncated. The expansion issues one lookup per run.

Run `pytest tests/test_dnsdumpster.py` for mocked API tests.
