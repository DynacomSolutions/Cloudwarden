# Performance and Workers Free operation

## Private Secrets Manager validators

An authenticated client can save the weak `ETag` from a successful GET and send it in
`If-None-Match` on the next GET of the same resource. The Worker returns an empty `304` on
a match. Both responses specify `Cache-Control: private, no-cache` and `Vary: Authorization`.
Only a private cache can retain the response, and it must revalidate before reuse. A client
that sends no validator still receives a complete response.

This applies to organisation project and secret lists, individual projects, project secret
lists, service account and token metadata lists, and organisation, project and service
account counts. Tags include the resource, response options, caller, organisation revision
and any active or presented namespace lease. Member tags also bind base member and group
grants, while namespace-lease effective access is tracked through the lease key and
organisation revision. Machine list requests load grants, bound namespaces and any presented lease before checking
the tag. A match avoids building the full list payload, though secret lists in organisations
with bound namespaces still query secret/project links and write namespace audit rows on
`304` to match `200` audit coverage. Direct grants and namespace changes advance the revision
in the same D1 batch as the write. Separate writes in the same millisecond still receive
different revisions.

Machine reads of an individual project still write audit event 2200 on a match. Secret value
retrieval, sync, credentials and mutations do not use these validators. Secret lists omit
encrypted values and notes. A batch retrieves metadata, links and project names without
another query for each group of secret IDs.

## Workers Free

The minute trigger makes one D1 check for due access requests, leases, rotations,
integration deliveries and synchronisation jobs. If the check fails, the usual sweeps run.
An active minute can use more than one statement.

Select `WORKERS_FREE=true` in the [deployment environment](deploy.md#workers-free). Private
Durable Objects then perform [password derivation](adr/0002-password-hashing.md) and
[backup steps](backup.md). The Worker still authenticates requests. It caches no password
or verification result. The backup limit applies to the export and its retention work.
The independent hourly maintenance and active minute sweeps have different workloads.

## Repeat the comparison

On Linux with readable process statistics and the project dependencies installed, run
`node scripts/bench/run.mjs <base-commit>` from the repository root. Choose the commit
before this change. The script reads its source and migrations from Git without changing the
checkout. It uses separate local workerd instances with synthetic data and no remote bindings.

The fixture includes 32 projects, 640 secrets and a user with 126 devices. The script checks
the full project and secret responses, unchanged requests and each completed export's table
names and row counts. It also exercises an idle minute, password verification, login and a
small vault sync. It discards three warm-up runs and reports medians over nine samples.
Each backup step runs once. The backup measurements include the private object.

- `queries` counts D1 statements. `calls` counts binding calls, including each batch once.
- `rowsRead` and `rowsWritten` use local D1 metadata. `d1Ms` sums elapsed time across D1
  calls in a separate instrumented pass. Concurrent calls can overlap.
- `wallMs` measures the whole local request. `cpuMs` includes the Worker, simulated D1, R2
  and Durable Objects in the same process. Timings depend on the host and load.

After deployment, compare equivalent traffic windows in [Health](admin.md#health) and
Cloudflare Analytics. Check the HTTP and scheduled invocation CPU percentiles and
`exceededCpu` counts, the Durable Object metrics and the completed R2 manifest. A local
benchmark cannot establish compliance with the 10 ms Worker CPU limit.
