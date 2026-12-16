# Carbon Black EDR Process

**Topics** [Digital forensics](../mkdocs/topics.md#digital-forensics), [Endpoint security](../mkdocs/topics.md#endpoint-security)

Retrieve an on-premises Carbon Black EDR process by its internal process ID. Run `carbonblack_edr_process` on `uuid`, `text` attributes.

## Configuration

Set `MISP_CARBONBLACK_EDR_URL` in the misp-modules service environment to the on-premises HTTPS origin, for example `https://edr.example.org`. For a private CA, configure `REQUESTS_CA_BUNDLE` with a trusted CA bundle. Set `api_token` in MISP to an EDR API token with read access to `GET /api/v2/process/{process_id}/0`.

## Results

Reads the aggregate summary across process segments. Returns process identifiers, parent context and executable hashes without command lines or directory paths.

Supply a process UUID or a legacy numeric process ID as `text`. Use the EDR record ID instead of the operating system PID. The observation window spans process start to last update.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/) · [Authentication](https://developer.carbonblack.com/reference/enterprise-response/authentication/)
