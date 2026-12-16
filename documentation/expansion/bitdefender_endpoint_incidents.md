# Bitdefender GravityZone Endpoint Incidents

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Find endpoint and organization incidents involving one GravityZone endpoint. Run `bitdefender_endpoint_incidents` on `text` attributes.

Supply the 24-character hexadecimal endpoint ID as text. The server filters incidents by endpointId. Each result includes the incident ID, priority, severity, status, attack types and main action when available.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getIncidentsList`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

Each incident uses its own detection time (created) and latest endpoint update (lastUpdated). Administrative changes, processing and closure times are excluded.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getIncidentsList](https://www.bitdefender.com/business/support/en/77209-1463999-getincidentslist.html)
