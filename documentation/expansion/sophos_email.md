# Sophos Email Quarantine

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Find quarantined email by sender, recipient, subject, attachment name or Sophos email UUID. Run `sophos_email` on `email-src`, `email-dst`, `email-subject`, `email-attachment`, `uuid` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Checks exact matches in the past seven days of standard quarantine. Only message and attachment metadata are retrieved. Returns email and linked file objects.

Use the X-Sophos-Email-ID header for UUID searches. Only attachments listed by the search response are available. The module checks up to three pages of 25 candidates and returns an error if more remain. Sophos receipt and quarantine times supply `first_seen` and `last_seen` respectively. Missing bounds stay unset.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/email-quarantine/)
