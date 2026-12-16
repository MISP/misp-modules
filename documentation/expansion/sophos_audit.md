# Sophos Audit Events

**Topics** [Audit logs](../mkdocs/topics.md#audit-logs)

Find Sophos audit activity by origin IP or actor email. Run `sophos_audit` on `ip-src`, `ip-dst`, `email`, `email-src`, `email-dst`, `target-email` attributes.

Configure `client_id` and `client_secret` for a [tenant service principal](https://developer.sophos.com/getting-started-tenant/) with read access to this API. The module discovers the tenant through Who-am-I. Partner and organization credentials are unsupported.

Filters the global Audit Events API over the past seven days. Returns user-action objects linked to available user-account and ip-port objects.

Requires `logs_reports:read`. Each event's `occurredAt` supplies both `first_seen` and `last_seen`. The module stops with an error if more than 75 results are available across three pages.

The objects link to the original attribute. Derived attributes use `to_ids=false`. Review tenant data before sharing. Empty searches return a linked annotation with any source observation dates. API failures return errors.

[Sophos API reference](https://developer.sophos.com/audit-events/)
