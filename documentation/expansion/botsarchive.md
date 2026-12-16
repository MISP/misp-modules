# BotsArchive Telegram Bot

**Topics** [Identity and OSINT](../mkdocs/topics.md#identity-and-osint)

Check a public Telegram bot link against the BotsArchive directory.

Run the `botsarchive` expansion on `url`, `link` attributes. Only the public handle from a t.me or telegram.me link is sent. Start parameters and fragments are discarded. The module does not contact the bot. A directory listing does not establish trust.

Returns an annotation with the listed bot name, directory ID and any available description and categories. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://botsarchive.com/docs.html)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
