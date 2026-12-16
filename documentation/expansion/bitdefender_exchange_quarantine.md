# Bitdefender GravityZone Exchange Quarantine

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Look up GravityZone Exchange quarantine records by exact threat name. Run `bitdefender_exchange_quarantine` on `text` attributes.

Supply a threat name as text. The module checks exact matches after filtering and links the detection to its email metadata. This service requires Security for Exchange.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getQuarantineItemsList`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

The quarantine timestamp (quarantinedOn) records a point observation. Results can contain the sender, sender IP, subject and header recipients. The module omits realRecipients and does not retrieve or release message content.

When only the sender IP is available, the detection links to an `ip-port` object containing `ip-src`. When any sender, subject or recipient header is present, the IP stays on the `email` object. Records without either retain the detection signature.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getQuarantineItemsList](https://www.bitdefender.com/business/support/en/77209-140256-getquarantineitemslist.html)
