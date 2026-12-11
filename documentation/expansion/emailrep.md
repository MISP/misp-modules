# EmailRep Lookup

Expand `email-src`, `email-dst`, or `target-email` with context from the
[EmailRep API](https://github.com/sublime-security/emailrep.io). Configure
`apikey` if required by the provider for your usage. The queried address is
sent to EmailRep over HTTPS.

The result uses an existing `annotation` object linked to the source. It
preserves the provider's reputation, suspicion, reference count and detail
fields as context. The provider's `first_seen` and `last_seen` dates describe
sightings in breach, leak, or reported malicious and spam activity sources.
Reported day-level dates use UTC midnight in MISP. Missing and `never` values
leave the corresponding bound unset.

Run `pytest tests/test_emailrep.py` for mocked API tests.
