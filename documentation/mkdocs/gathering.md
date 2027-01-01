# Gathering Modules

[Browse by topic](topics.md)

See the [gathering guide](gathering-guide.md) for the feed contract and how to add a source.

#### [BeaconBeagle Gathering](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/beaconbeagle_gathering.py)

**Topics** [Network infrastructure](topics.md#network-infrastructure), [Threat actors and campaigns](topics.md#threat-actors-and-campaigns) · **Module** `beaconbeagle_gathering`

Gather Cobalt Strike configurations, beacon hosts and C2 infrastructure into a MISP feed ZIP.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/beaconbeagle_gathering.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/gathering/beaconbeagle.md)

- **features**:
>Paginated collection with stable identities, complete source JSON and observation timestamps. See https://github.com/MISP/misp-modules/blob/main/documentation/gathering/beaconbeagle.md.

- **references**:
> - https://beaconbeagle.com/
> - https://beaconbeagle.com/api/

- **requirements**:
> - requests
> - PyMISP

- **timeout**:
>10

-----

#### [0DIN](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/odin.py)

**Topics** [Threat actors and campaigns](topics.md#threat-actors-and-campaigns), [Vulnerabilities and advisories](topics.md#vulnerabilities-and-advisories) · **Module** `odin`

Gather public 0DIN GenAI vulnerability disclosures or licensed 0DIN Threat Feed reports into a MISP feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/odin.py)] · [Guide](https://github.com/MISP/misp-modules/blob/main/documentation/gathering/odin.md)

- **config**:
>{'api_key': {'description': '0DIN Threat Feed API key; required only for feed=threatfeed', 'redacted': True}}

- **features**:
>Paginated collection with stable report identities, complete source JSON, detection signatures and source context. Public disclosures need no key; threatfeed requires the API key. See https://github.com/MISP/misp-modules/blob/main/documentation/gathering/odin.md.

- **references**:
> - https://0din.ai/marketing/threat_intel?utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=module_info_references
> - https://0din.ai/contact?intent=intel-access&utm_source=misp&utm_medium=module&utm_campaign=threatfeed&utm_content=module_info_references_cta
> - https://0din.ai/docs/threat-feed/api
> - https://0din.ai/api-docs/v1/public.yaml

- **requirements**:
> - urllib3
> - certifi
> - PyMISP
> - 0DIN Threat Feed API key for feed=threatfeed

-----

#### [Offensive Agency](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/offensive_agency.py)

**Topics** [Network infrastructure](topics.md#network-infrastructure) · **Module** `offensive_agency`

Gather daily Offensive Agency statistics and active IPs, inventory matches or the historical host export.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/offensive_agency.py)]

- **references**:
> - https://www.offensive.agency/
> - https://www.offensive.agency/about

- **requirements**:
> - requests
> - PyMISP

-----

#### [SinkDB](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/sinkdb.py)

**Topics** [Blocklists and reputation](topics.md#blocklists-and-reputation), [Network infrastructure](topics.md#network-infrastructure) · **Module** `sinkdb`

Gather the complete abuse.ch SinkDB sinkhole export into one fixed MISP event.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/sinkdb.py)]

- **config**:
>{'api_key': {'description': 'SinkDB HTTPS API key', 'redacted': True}}

- **references**:
> - https://sinkdb.abuse.ch/
> - https://sinkdb.abuse.ch/about/

- **requirements**:
>SinkDB HTTPS API key

-----

#### [WithAName](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/withaname.py)

**Topics** [Threat actors and campaigns](topics.md#threat-actors-and-campaigns) · **Module** `withaname`

Gather witha.name DDoSia configurations as a deterministic MISP feed.
[[source code](https://github.com/MISP/misp-modules/tree/main/misp_modules/modules/gathering/withaname.py)]

- **references**:
>https://witha.name/

- **timeout**:
>10

-----
