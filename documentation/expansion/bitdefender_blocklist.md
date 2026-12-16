# Bitdefender GravityZone File Blocklist

**Topics** [Blocklists and reputation](../mkdocs/topics.md#blocklists-and-reputation), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Check exact MD5, SHA-256 and application path entries in the GravityZone blocklist. Run `bitdefender_blocklist` on `md5`, `sha256`, `filename` attributes.

Use a filename attribute with the full path for a literal, case-sensitive path match. The API lists rules without a lookup filter, so the module compares them locally. Connection rules and wildcard expansion are excluded. The query value stays local.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getBlocklistItems`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

Each matching file links to a rule annotation. The rule creation timestamp stays in creation-date. A policy entry alone establishes neither an observation nor a malicious verdict. The module omits owner details and free-text rule descriptions.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getBlocklistItems](https://www.bitdefender.com/business/support/en/77209-135328-getblocklistitems.html)
