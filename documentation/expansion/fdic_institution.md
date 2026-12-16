# FDIC BankFind Institutions

**Topics** [Cryptocurrency and finance](../mkdocs/topics.md#cryptocurrency-and-finance), [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Run `fdic_institution` on a `target-org` or `whois-registrant-org` attribute
containing a bank's registered name, such as `Bank of America, National Association`.
The module submits the quoted name to the public
[FDIC BankFind API](https://banks.data.fdic.gov/docs/). No API key is required.
Only submit organization names you are authorized to share with the FDIC.

The expansion preserves the source attribute and returns a summary `annotation`
plus one [`ftm-Organization`](https://github.com/MISP/misp-objects/blob/main/objects/ftm-Organization/definition.json)
object per candidate, up to five. Active institutions appear first. When the FDIC
reports more matches, the summary includes the total. Historical institutions can
share a legal name. Check the certificate and address before attributing a match.

| Object relation | Value |
| --- | --- |
| `name` | Registered institution name |
| `idNumber` | FDIC certificate number prefixed with `FDIC`, such as `FDIC 3510` |
| `address` | City and state, with street and ZIP code when available |
| `status` | `active` or `inactive` |
| `publisher` | FDIC BankFind |
| `sourceUrl` | BankFind details page for the certificate |

The annotation describes the input and links to each candidate with `annotates`.
Each candidate links to the input with `related-to`. All generated attributes
have `to_ids` disabled.

BankFind supplies no observation window for this lookup. Each object inherits
available `first_seen` and `last_seen` values from the input attribute in UTC.
Missing dates stay unset.

An empty search returns the source and a single explanatory annotation.
Request failures and malformed records return a module error.
