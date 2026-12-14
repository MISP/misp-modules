# Mailboxlayer Email Metadata

Check email syntax and domain metadata using Mailboxlayer.

Run the `mailboxlayer` expansion on `email-src`, `email-dst`, `email` attributes. Configure `apikey` before use. Sends the complete email address and API key as HTTPS query parameters, which can appear in request logs. SMTP probing is disabled. Results do not confirm mailbox existence. For domain-only disclosure use a local or domain-only alternative.

Returns an annotation containing available syntax, MX, disposable and free provider flags. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://docs.apilayer.com/mailboxlayer/docs/quickstart-guide)

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
