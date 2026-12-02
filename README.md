# Storage

The shared browser file client now admits four requests at once, with a bounded queue and byte budget. Queued work captures its inputs before waiting, rechecks account authority on admission and never replays a dispatched mutation. This prevents window restoration from flooding the gateway. The test composition selects eight concurrent transfers/account and sixteen shared; FileGateway derives its global admission capacity from the supplied quotas. Library defaults, file-size/storage/daily limits and pacing remain unchanged.

Owns account file persistence, revision preconditions, permissions, bounded transfers, and the browser mirror implementation. The Python public API is `webos_storage.UserStore`, `FileGateway`, `Gatekeeper`, `Principal`, `Conflict`, `CommitUncertain`, and explicit ledger/transfer initialization. Stateless identity proof primitives come from the public Accounts package; no old-workspace or private cross-repository import is used by the packaged server.

Install alongside the trusted local Accounts checkout using the parent development environment; do not substitute an unrelated public package with the same name. The parent pins both repositories. Third-party dependencies are locked separately by composition.

On PostgreSQL, account retirement preserves ordinary file revisions referenced by addressed deliveries. The owning account's other revisions and file names are removed. A shared byte object remains while another revision or attachment refers to it. An independent database dependency defers cleanup of its file until a later sweep can remove it safely.

Run `python -m unittest discover -s tests -v` in that environment. Four real temporary filesystem/SQLite tests cover persisted bytes/revision/account-home binding after restart, rejection of stale revisions, server permission denial, and refusal of anonymous persistent homes. Principals in these domain tests are explicit trusted fixtures. Real HTTP principals must be verified by Gatekeeper; these tests do not establish authentication, browser synchronization or agent authorization.

The public browser package `@webos/storage` exports `UserFiles`. It requires an Accounts file capability and a same-origin verification worker URL; the parent builds the complete worker graph. Its signed HTTP operations confirm actual server revisions. The preserved browser mirror still needs its deliberate integration port. The mirror must never label a browser-local write as a confirmed durable account save. Closing a view must not destroy Storage. Existing identity/file formats and ownership remain requirements; no live account data was copied or migrated.

`research/opfs-storage/` retains a distinct historical research implementation. It is not active code and must not be merged over production OPFS. Do not automatically run cancelled filesystem-race, foreign-account or fault probes. Old native operator source remains preserved separately until its deliberate port and authorization.

The parent signed-file browser test verifies cross-context server reads, stale-write conflict, another-account denial, unsigned request denial, logout fencing, worker-backed hashing and persistence across a graceful server restart. Those tests use synthetic accounts, not production data or delegated agents.
