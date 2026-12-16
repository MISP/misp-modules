# Bitdefender GravityZone Endpoint

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a GravityZone endpoint by exact name, MAC address or managed endpoint ID. Run `bitdefender_endpoint` on `hostname`, `mac-address`, `text` attributes.

Use a text attribute for the 24-character hexadecimal endpoint ID. Name and MAC searches use recursive inventory filters and verify exact matches locally. A name must contain at least three characters. The returned device alias holds the endpoint ID.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getEndpointsList` and `getManagedEndpointDetails`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

The device and its attributes use firstSeen and lastSeen when provided. List results may supply only firstSeen. An ID lookup can also return the last Control Center synchronization. For multiple MAC addresses the requested or first address occupies the single MAC-address field and the rest appear in the description.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getEndpointsList](https://www.bitdefender.com/business/support/en/77209-128483-getendpointslist.html) · [getManagedEndpointDetails](https://www.bitdefender.com/business/support/en/77209-128484-getmanagedendpointdetails.html)
