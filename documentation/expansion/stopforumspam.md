# StopForumSpam

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Look up IP addresses (IPv4 or IPv6) and email addresses using the
[StopForumSpam API](https://www.stopforumspam.com/usage). The module performs
a read-only lookup and sends the selected value to the provider. No key is
required.

A linked `annotation` records whether the value appears in the database
and includes the supplied frequency, confidence and Tor exit context.
The provider usually supplies only a last report date for individual
matches. The module sets `last_seen` from that date and sets `first_seen`
when an explicit first report date is supplied. StopForumSpam refreshes the
reported date for blocklist hits to the current time, so blocklist hits
carry no observation dates.
