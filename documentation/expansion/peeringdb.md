# PeeringDB Network

**Topics** [Network infrastructure](../mkdocs/topics.md#network-infrastructure), [Routing and ASN](../mkdocs/topics.md#routing-and-asn)

Look up a registered network name and type by autonomous system number.

Run the `peeringdb` expansion on `AS` attributes. Accepts a single AS number with or without the AS prefix. Queries the public network directory at depth zero. An unlisted ASN returns an annotation. PeeringDB entries are self-reported.

Returns an asn object with the matching network name and available network type. The result links to the source attribute. Only submit values you are authorized to share with this provider.

[Provider documentation](https://www.peeringdb.com/apidocs/)

A successful lookup without usable data returns a linked `annotation` explaining the outcome. Request and API errors remain errors.

The result inherits available `first_seen` and `last_seen` values from the source attribute as event context. Missing dates stay unset.
