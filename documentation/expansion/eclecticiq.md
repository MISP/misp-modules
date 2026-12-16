# EclecticIQ Observable Lookup

**Topics** [Threat intelligence lookups](../mkdocs/topics.md#threat-intelligence-lookups)

Set `MISP_ECLECTICIQ_URL` to the HTTPS Intelligence Center instance root
on the module server, and set `apikey` to an API token with permission
to read observables and entities. The module uses the
[Public API v2](https://developers.eclecticiq.com/reference/get_observables)
and verifies each returned observable's type and value locally.

Results include a linked observable annotation and annotations for returned
parent entities. The annotations keep entity IDs, titles, classification,
source references and estimated threat times. Explicit observation bounds
are applied to the objects they describe. Estimated threat times remain
available as entity metadata.

`max_results` accepts 1–25 and defaults to 10. It bounds observable
candidates and the total returned entity annotations. The expansion sends
the selected value to the configured instance.
