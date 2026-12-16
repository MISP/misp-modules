# Carbon Black EDR Sensor

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security), [Network infrastructure](../mkdocs/topics.md#network-infrastructure)

Look up an on-premises Carbon Black EDR sensor by ID, hostname or IP address. Run `carbonblack_edr_sensor` on `text`, `hostname`, `ip-src`, `ip-dst` attributes.

## Configuration

Set `MISP_CARBONBLACK_EDR_URL` in the misp-modules service environment to the on-premises HTTPS origin, for example `https://edr.example.org`. For a private CA, configure `REQUESTS_CA_BUNDLE` with a trusted CA bundle. Set `api_token` in MISP to an EDR API token with read access to `GET /api/v1/sensor` and `GET /api/v1/sensor/{id}`.

## Results

Checks hostnames and adapter IPs for exact matches. Returns a device with its sensor ID, OS, sensor version, status, adapter IPs and the first adapter MAC address.

Use `text` for a numeric sensor ID or supply a computer name, DNS name or IP. Enter the hostname with the same capitalization used by the registered sensor. The EDR API performs a case-sensitive substring search, then the module checks the full name of each candidate without regard to case.

Searches with over 100 candidates return an error. Registration and last check-in supply the observation window.

Derived attributes have `to_ids=false`. Review endpoint details before sharing the event. An empty search returns a linked annotation. HTTP errors are reported without the response body.

[API reference](https://developer.carbonblack.com/reference/enterprise-response/latest/rest-api/) · [Authentication](https://developer.carbonblack.com/reference/enterprise-response/authentication/)
