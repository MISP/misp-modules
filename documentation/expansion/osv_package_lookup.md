# OSV Package Lookup

Run the expansion on a versioned Package URL such as `pkg:pypi/jinja2@3.1.4`. Only the complete Package URL is sent to the public API. No API key is required. [OSV query endpoint](https://google.github.io/osv.dev/post-v1-query/)

| Input | MISP installation requirement |
| --- | --- |
| Standalone `uri` attribute | Available with the standard attribute model. |
| `software-component` object | Install the existing template in MISP. Its `purl` relation uses the standard `uri` type. [Template definition](https://github.com/MISP/misp-objects/blob/main/objects/software-component/definition.json) |
| Standalone `purl` attribute | Requires a MISP release with the native Package URL type. [Core change](https://github.com/MISP/MISP/pull/11344) |
| `package-url` object | Requires the native type and the new template installed on the MISP server. The expansion reads the full `purl` field. [Template change](https://github.com/MISP/misp-objects/pull/617) |

The core type and both templates can represent an unversioned package. The OSV lookup requires the version in the Package URL itself.

Each matching advisory becomes a vulnerability object linked to the submitted source with an `affects` reference. Its ID attributes distinguish the OSV advisory ID and published aliases. A link opens the original advisory.

Related annotations preserve each affected package entry from the advisory separately. Read the package identity and range together when selecting a fix. An advisory covering several packages can publish different fixes for each. The annotations retain range types, repositories, ordered events and explicitly affected versions. Published fixed releases are listed under `fixed_versions`. A fixed Git commit stays in its Git range.

An empty result means OSV returned no current advisories for the query. A failed query, including a failed subsequent page, returns an error.
