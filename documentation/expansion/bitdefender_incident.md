# Bitdefender GravityZone Incident

**Topics** [Alerts and incidents](../mkdocs/topics.md#alerts-and-incidents), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve a GravityZone endpoint or organization incident and linked evidence. Run `bitdefender_incident` on `text`, `link`, `url` attributes.

Supply the 24-character hexadecimal incident ID as text or use the HTTPS console link ending in #!/incidents/view/ID. Only the ID goes to the configured API. The module maps incident status, priority, severity, attack types and selected endpoint, file, process, IP and URL nodes. It omits command lines, user accounts and raw alert payloads.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getIncident`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

The incident window runs from detection (created) to the latest agent update (lastUpdated). A process execution date records a point observation. Nodes keep independent times. Closing a case, editing notes or processing a report does not extend an observation.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

The incident lookup requires a license with access to incidents.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getIncident](https://www.bitdefender.com/business/support/en/77209-1464000-getincident.html)
