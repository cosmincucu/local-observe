# Store upgrade rehearsal

1. Establish the pinned baseline with full conformance and a proven restore.
2. Review release/migration notes for all four store images together. Record
   proposed old/new digests; do not silently float an individual dependency.
3. Restore the baseline backup into an isolated rehearsal project. Apply new
   configuration and images there, retaining migration output privately.
4. Check schema versions, old markers, UI state, new three-signal writes, query
   bounds and resource usage. Exercise a failed migration; dependent services
   must stay blocked rather than serve against a partially migrated schema.
5. Rehearse rollback by restoring the pre-upgrade data and old image/config set
   into fresh volumes. Running old binaries against migrated data is not rollback.
6. Record durations, incompatibilities, data reconciliation and the exact tested
   path in conformance evidence. Promote only after owner review.

The baseline and copied rehearsal run; broader component conformance is incomplete.

## ZooKeeper 3.9.7 security upgrade

The SigNoz image stops at 3.9.3. Use the pinned official image and the new
entrypoint together. Keep the existing volume at /bitnami/zookeeper with both
snapshots and transaction logs under data. The entrypoint selects the existing
1001 or 1000 service account without changing ownership of existing data.
Rehearse with a separate project and synthetic records first. Confirm a record
written on 3.9.3 survives the switch, the admin health check passes, the metrics
endpoint responds on 9141 and ClickHouse reconnects. Before a live change, verify
a store backup and obtain approval for the interruption. For rollback use the prior
image and configuration with a separately approved pre-upgrade restore if needed.
Never start two servers on the same volume.
