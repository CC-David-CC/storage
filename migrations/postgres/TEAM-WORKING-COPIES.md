# Working copies of native files

An app can expose a saved project for team editing through the existing WebOS business, member, project and project_grant relations. Its migration registers its extension, two command names and an owner-controlled SQL view exposing (owner_subject, item, ordinal, document_key). The view reads the application's validated native snapshots. Each edition has one immutable native project identifier. The app’s signed gateway delegates its fixed resource to webos_storage.team_projects.dispatch_project. The browser manifest opts into the Desktop team-projects.mjs module with teamProjects. Records is the first consumer of this interface.

| Relation | Keys and dependencies |
| --- | --- |
| document_format | App kind determines extension and native edition view. Each is unique. Only the migrator can register an adapter. |
| shared_document | The existing (business, project) assignment determines the native identity the manager intended to share. The app’s current edition must still have that identity. A filename can change. |
| working_copy | (worker, Files item) and (worker, copy request) each identify one checkout, its assigned project, original destination name and current base ordinal. The manager’s file is determined by the assignment. A worker may hold several independent drafts. |
| submission | The pair of proposed and base revision references determines one accepted revision. Several proposals can confirm the same unchanged edition. A changed result belongs to one submission. Actor, content, owner and item remain facts of the referenced Files revisions. |

The list and the copy and submission commands recheck active enrollment, the owner's home, current membership, project grant and native identity. A read grant allows the worker to save a personal copy. Submitting that copy requires the edit grant, the correct worker-owned item and both accepted revision tokens. Withdrawal blocks later access to the shared project. Previously delivered copies remain in personal Files.

For a changed submission the server reserves the owner’s next revision reference and records the decision before inserting the revision. The native capture trigger verifies the recorded decision against the actual worker, target, edition and proposed byte digest. Only the revision reference’s foreign key is deferred and it is checked again before return. Quota, native validation, receipt and file write commit together. Retrying a confirmed request returns the earlier receipt under current authority. Unchanged bytes can have a decision without allocating a new edition.

Catalog copies are generated in the app’s existing codec. A named archived copy can keep its original bytes when the codec opts in to preserve exact acknowledgements. Migration 036 keeps that behavior inside the shared copy function introduced by migration 035. The named copy must have a free destination and fit the full original size in the worker’s quota. It reuses the original content row and checks that the new item was admitted as the same native project. Workspace Wiki exercises that path with a published handbook and its acknowledgement.
