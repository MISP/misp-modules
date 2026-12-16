# WithSecure Elements Device

**Topics** [Endpoint security](../mkdocs/topics.md#endpoint-security)

Look up a managed device by UUID, exact device name or public IP address. Returns the device ID, name, alias, operating system, type, status and reported IP addresses.

## Configuration

Create [Elements API credentials](https://connect.withsecure.com/getting-started/elements/) with the `connect.api.read` scope. Set `client_id` and `client_secret` for `withsecure_device`. Set `organization_id` to an organization UUID to select the scope. Leaving it blank uses the client's default organization, which may include child companies.

## Lookup

Use a device ID in a `uuid` or `text` attribute, an exact device name in `hostname`, or a public IP address in `ip-src` or `ip-dst`. The module sends that value to [GET /devices/v1/devices](https://connect.withsecure.com/api-reference/elements/#get-/devices/v1/devices). A shared public address can match several devices.

Each `device` uses the Elements ID as an alias. The module normalizes IPv4 and IPv6 addresses and removes duplicates. It omits subscription keys, user identities and recovery data.

The device's `first_seen` and `last_seen` describe its history in Elements, from `registrationTimestamp` to `statusUpdateTimestamp` when available. They do not measure uptime. Current addresses and other attributes have no individual observation history, so their times stay unset.

## Result handling

Derived attributes have `to_ids=false`. Empty result lists produce a linked annotation. Queries exceeding 100 records or 10 pages return an error without partial results.
