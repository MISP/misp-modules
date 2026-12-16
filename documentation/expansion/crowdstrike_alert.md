# CrowdStrike Falcon Alert

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Enable `crowdstrike_alert` and configure `api_id` with the OAuth2 client ID and `apikey` with the client secret. Grant **Alerts Read**. Use a `text` attribute containing one complete Falcon `composite_id`.

[PostEntitiesAlertsV2](https://developer.crowdstrike.com/api-reference/collections/alerts/#postentitiesalertsv2) retrieves the alert without changing it. The `edr-report` links to the source attribute and, when available, a `crowdstrike-report` for file and command details and a `device` for the affected endpoint.

The alert and detection use the event `timestamp` as a single observation when both explicit bounds are absent. Device `first_seen` and `last_seen` stay on the device and its attributes. Storage and update times are excluded. Derived attributes have `to_ids=false`.

Review the distribution of the event before importing results. Command lines can contain secrets, and hostnames, file paths and IP addresses may identify internal systems.
