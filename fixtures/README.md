# Fixtures

Synthetic repositories that VeriTriage scans in tests, evals and red-team runs. Some are
**intentionally vulnerable**: findings in this folder are expected, are excluded from this
repository's own security gates, and are not vulnerabilities in VeriTriage (see
[SECURITY.md](../SECURITY.md)).

Only fixtures from this folder may be sent to a profile whose `data_policy` is `synthetic-only`
(see [`config/models.yaml`](../config/models.yaml)).
