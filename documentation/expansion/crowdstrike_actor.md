# CrowdStrike Falcon Actors

**Topics** [Threat actors and campaigns](../mkdocs/topics.md#threat-actors-and-campaigns), [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Enable `crowdstrike_actor` and configure `api_id` with the OAuth2 client ID and `apikey` with the client secret. Grant **Actors (Falcon Intelligence) Read**.

Run the expansion on a `threat-actor` or `text` attribute. [QueryIntelActorEntities](https://developer.crowdstrike.com/api-reference/collections/intel/#queryintelactorentities) searches across fields. Review the first ten matches before accepting them. A match can come from the description or an alias.

Each `intrusion-set` references the source attribute and can contain a name, aliases, a description and goals. The object and its attributes use `first_activity_date` and `last_activity_date` for native `first_seen` and `last_seen` when explicit observation fields are absent. Profile creation and edit dates are excluded. Derived attributes have `to_ids=false`.

The lookup sends the attribute value to Falcon. Review your intelligence sharing terms before distributing results.
