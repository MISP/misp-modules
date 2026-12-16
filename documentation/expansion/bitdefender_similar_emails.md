# Bitdefender GravityZone Similar Emails

**Topics** [Email and phishing](../mkdocs/topics.md#email-and-phishing)

Find emails similar to a reference message in the same GravityZone company. Run `bitdefender_similar_emails` on `text` attributes.

Supply the external mailId as text. This provider identifier differs from the RFC Message-ID. The module labels the reference email when it is returned and includes the similarity hash in the comment.

## Configuration

Set `MISP_GRAVITYZONE_URL` in the misp-modules service environment to the HTTPS **Access URL** shown under **My Account → Control Center API**. Keep the path, for example `https://gz.example.org/api`. The module appends the version and JSON-RPC path.

Configure one credential with read access to `getSimilarEmails`. Use `apikey` for a personal key or `service_key` for a service key. Enter the raw key. Keep HTTP debug logging disabled to avoid recording credentials.

## Results

The receivedTime value records a point observation. Results include the sender, recipients and subject. Bodies, user account IDs and mailbox identifiers are excluded from derived fields.

Explicit `firstSeen` and `lastSeen` values take precedence. Observation bounds apply to objects and their attributes in UTC. Missing bounds stay unset. Derived attributes have `to_ids=false`. Review tenant data before sharing.

List requests stop with an error above 1,000 records or ten pages. Empty searches return a linked annotation.

[Public API](https://www.bitdefender.com/business/support/en/77209-125277-public-api.html) · [getSimilarEmails](https://www.bitdefender.com/business/support/en/77209-1471093-getsimilaremails.html)
