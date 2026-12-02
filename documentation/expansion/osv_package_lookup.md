# OSV Package Lookup

Run the expansion on a versioned Package URL such as `pkg:pypi/jinja2@3.1.4`. It accepts a standalone `uri` or `purl` attribute and the `purl` relation of a `software-component` object. Only the complete Package URL is sent to the [public OSV query endpoint](https://google.github.io/osv.dev/post-v1-query/). No API key is required.

Each matching advisory becomes a vulnerability object linked to the submitted source with an `affects` reference. Its ID attributes distinguish the OSV advisory ID and published aliases. A link opens the original advisory.

Related annotations preserve each affected package entry from the advisory separately. Read the package identity and range together when selecting a fix. An advisory covering several packages can publish different fixes for each. The annotations retain range types, repositories, ordered events and explicitly affected versions. Published fixed releases are listed under `fixed_versions`. A fixed Git commit stays in its Git range.

An empty result means OSV returned no current advisories for the query. A failed query, including a failed subsequent page, returns an error.
