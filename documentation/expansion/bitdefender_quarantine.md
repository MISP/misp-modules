# Bitdefender GravityZone Computer Quarantine

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Malware and file reputation](../mkdocs/topics.md#malware-and-file-reputation)

Look up files quarantined by GravityZone on computers and virtual machines. Run `bitdefender_quarantine` on `sha256`, `filename`, `ip-src`, `ip-dst`, `text` attributes.

Search by SHA-256, filename without a directory, endpoint IP or exact threat name as text. The module checks partial API matches locally and links files to endpoint devices and detection signatures. It ignores malformed SHA-256 values.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getQuarantineItemsList`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

The quarantine timestamp (quarantinedOn) records a point observation for the event. Results include file paths and internal host details. The module never downloads or restores files.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getQuarantineItemsList](https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html)
