# Personal Files ownership

This checkpoint migrates the registered home and permission facts in a stopped UserStore. Apply `001_personal_homes.sql` as the schema owner after the Accounts immutable-subject migration. Apply `002_home_reader.psql` with a non-owner role with no superuser or BYPASSRLS privileges. Keep the issuer key, libpq configuration and checkpoint private.

| Relation | Candidate keys and dependencies |
| --- | --- |
| Home | The immutable account subject identifies the home and determines provisioning state, enabled flag and creation time. The existing disk directory name is the hexadecimal UUID in that subject. Reconstruction derives that alternate identifier and the importer checks it against every stored value. Retirement retains the durable subject even after login removal. |
| Home permission | The combination of subject and operation determines the explicit allow or deny fact. The legacy resource is always `my-files` for this relation. Reconstruction supplies that constant and checks it against the source. A missing grant is distinguishable from an explicit denial. |

Each permission is one fact. Home state and creation time occur once regardless of how many permissions the home has. A home may have zero grants during initialization. Reconstruct the two collections independently to keep that home present and avoid inventing subject/operation combinations. A change of username leaves the subject and derived directory intact.

Run `python3 migrations/postgres/import_personal_homes.py /private/checkpoint/permissions.sqlite3 --database 'service=files_migration'` on a quiesced snapshot with the migration credentials. It validates SQLite integrity and referential checks, imports in one PostgreSQL transaction, and compares both relations in both directions before commit. Repeating an identical import succeeds. An incompatible target, missing immutable subject or mismatched directory binding fails. The operator role must own the destination tables or have full access for reconciliation.

The reader role can select the two collections under row security. The signed gateway must provide the verified subject and session via transaction-local settings. The database checks the active account, generation, deadline and session for each statement. This migration has no authority to grant permissions to the caller. Run `tests/postgres_personal_homes.psql` on a qualification database for two-owner, guest, suspended, expired and revoked-session checks.

### Serving personal homes

Apply `003_gateway_homes.sql` as schema owner. Grant the runtime login the permissions in both `002_home_reader.psql` and `004_gateway_grants.psql`. The Files role has no general write access to the identity, home or permission tables. Narrow functions provision its verified actor's home. The gateway checks row security, the live session's public key and the operation grant. Account, session and grant share locks last through the filesystem operation. A disabled or retired subject cannot reopen its home.

One gateway instance ID binds its private Files volume to the database. The instance determines the home limit. Configure `--postgres-service`, `--postgres-issuer-dir` and `--postgres-homes-service` on the WebOS gateway. A fresh gateway claims an empty Files registry. A retained PostgreSQL issuer gateway needs a coordinated backup of the database and file bytes. Stop it, retain the compatible backup, then run `python3 migrations/postgres/activate_personal_homes.py /private/gateway-root --database 'service=files_migration'` on the stopped copy. The converter holds both gateway locks, compares the reconstructed rows and checks the issuer and volume bindings before switching the local store to version 2. A failure before the local commit leaves the local version 1 data available for a repeat comparison. A version 2 gateway can only serve with the matching PostgreSQL volume. Rollback uses the matching pre-conversion gateway and database checkpoint together.

Version 2 retires the SQLite home and permission tables. Gateway challenges, transfer quotas, move receipts and physical file payloads still use the existing storage implementation. Project reconstruction and accepted revision metadata require subsequent migrations. Run `tests/postgres_gateway_homes.psql` with the actual runtime role to exercise session key, grant, pending-home and logout boundaries.

### File tree, exact content and accepted revisions

Apply migrations 005 through 009 after the home migrations. Supply `files_role` to each grants script. Use `--postgres-file-tree` with the Files and issuer services. In this mode PostgreSQL owns visible paths, content history and opaque bytes. The gateway streams PostgreSQL byte ranges to a private temporary snapshot for existing signed Files download, delta and chunk clients. Temporary upload chunks and a final digest check keep unaccepted data out of the tree.

| Relation | Candidate keys and dependencies |
| --- | --- |
| Item | Subject and item ID determine whether it is a file or directory. Different owners have independent ID namespaces. |
| Location | Subject and item ID determine the current parent and name. Within an owner, parent and name identify the item, including at the root. A parent must be a located directory under the same owner and the ancestry must be acyclic. Paths are reconstructed by following parents. |
| Revision | Subject, file ID and ordinal determine the accepted digest, actor and acceptance time. Import records the original bytes as revision 1 and leaves authorship and acceptance time unknown. Renaming changes the location. Removing it retains the revisions. Reusing the pathname allocates a new item. |
| Content | The bytes determine their generated SHA-256 key. Accepted revisions reference the bytes by digest. A repeated digest reuses one stored value. The role cannot read a payload by digest alone. Size is derived from the bytes. |
| Tree configuration and authority | Each singleton belongs to the database's one bound volume. The authority epoch pairs the gateway checkpoint with its normalized tree. |

Locations and revisions vary independently. Fetch the current revision with the maximum ordinal for the identified file. Empty directories and empty files remain distinct. Migrations 010 and 011 add an accepted revision check. The gateway attaches the stable file UUID and positive decimal ordinal as `X-Codi-File-Revision` on version, read, create and replace responses. The header describes the same snapshot as the bytes. A client retains the value returned by Open or Save and sends it as `previousRevision` alongside `previousSHA256` on replacement, delta replacement, rename or delete. PostgreSQL compares owner, path, file ID and ordinal under the same writer lock as the mutation. Identical content on the current revision preserves the ordinal. Changing away and back increments it twice. A deleted and recreated path has a different file ID. Older callers may send a digest alone and receive their previous conditional-write semantics. A backend without accepted revisions refuses a supplied revision. The filesystem and guest storage APIs continue to use their established content checks.

For conversion, stop the version 2 gateway and take a matching database and Files backup. Run `activate_file_tree.py /private/gateway-root --database 'service=files_migration'` with Python 3, psycopg and the schema-owner migration credential on the stopped checkpoint. It holds both Files locks, imports under one PostgreSQL transaction, recursively compares owner-scoped paths and folder kinds, then reads the accepted file bytes back against each original. Version 3 is recorded only after the database commits. An interrupted switch can reverify the same original. Once activated, the previous writer cannot operate against the converted database. Keep the previous compatible database and Files copy together for rollback. The runtime can start with an empty private `account-files/users` directory.

Version 3 still uses the local gateway database for transfer allowances, authorization challenge consumption and earlier operation receipts. Offline filesystem folder-marker repair belongs to its original volume. App-specific editable projects still need domain relations and reconstruction before app qualification.

### Gateway challenges, grants and transfer usage

Migration 012 and `import_gateway_admission.py VOLUME DATABASE` stage a stopped version 3 gateway into its matching restored PostgreSQL database. The importer checks the volume and tree identities, holds both Files locks, copies the four source projections in one transaction and compares every row in both directions with multiset semantics. An exact second run verifies the data again. This migration prepares the relations. The serving gateway still uses its SQLite tables for these operations.

| Relation | Candidate key and dependencies |
| --- | --- |
| Gateway challenge | The nonce determines one key thumbprint, request digest and expiry. These are attributes of the same challenge. A key can have several outstanding requests. |
| Spent grant | The issuer's random grant ID determines its expiry. A consumed grant survives removal of its challenge. The source retained no grant-to-challenge history. |
| Day and subject usage | A day identifies a recorded accounting period. Within a period the immutable subject determines its cumulative reserved bytes. The source's shared daily total equals the sum across subjects. Reconstruction preserves an explicitly recorded zero-total day even without any subject rows. |
| Active transfer | A transfer ID determines the subject, accounting day, bytes reserved for that transfer and expiry. Several simultaneous slots may share one subject-day. Finished transfers still contribute to the daily total, so per-day usage is independent of the current slot list. |

The import rejects a changed day total, an unknown subject, an unaccounted slot or active reservations larger than the day's subject usage. It preserves every challenge and spent grant including entries due to expire. Further work moves admission and expiry to transactional runtime functions, enforces budgets under contention, retires the SQLite writer and checks restart and revocation from the packaged gateway.

### Serving the migrated admission store

Apply migrations 013 and 014 and set the singleton admission limits to the settings of the gateway being activated. The delivered default uses eight simultaneous transfers per owner, sixteen shared, 50 GiB daily per owner and 200 GiB shared. Run the importer with `--activate` on the stopped paired volume and database. It verifies the four projections, commits the PostgreSQL binding, then upgrades the local metadata to version 4 and drops the six SQLite gateway tables. An interruption between commits can retry from the retained source. Keep the preceding matched volume, package and database checkpoint together for rollback. Fresh installations initialize their own volume and admission bindings.

Use `--postgres-admission` alongside `--postgres-file-tree`, the homes service, and the bound issuer. The gateway verifies signatures and the exact request bytes. PostgreSQL verifies the session, key, grant and database clock when spending the challenge. A consumed grant and the removal of its matching challenge commit together. Account and shared byte reservations commit together with slot creation or extension. Finishing a transfer releases only that slot. Expired or revoked sessions cannot extend it. Expiry and cleanup retain previously charged usage. The runtime can execute the defined operations and cannot directly access the underlying admission relations.

The session relation has one row per newly admitted transfer. Its transfer ID determines the admitting session. Older imported slots have no session record and occupy capacity until expiry. Database state alone cannot identify the session of a historical slot. A separately restored older Files gateway fails its next SQL resource operation against an activated database.

### Business membership and project grants

Apply 015 followed by 016 with the Files runtime role. Enrollment enables team commands for a registered subject. A business ID identifies its display name. A business and subject identify a single membership role. A business and project ID identify a particular living Files item and application kind. The owner and item together form an alternate key. Business names and native filenames can repeat. A grant relates one business, project, member and app command. Joining the members and projects of a business cannot reconstruct grants because assignments are independent facts. The composite foreign keys keep every granted project and member in the same business. Test cases cover two same-name businesses, filenames and work orders with differing assignments.

App migration owners declare namespaced commands and bind a validated saved item to a business under its manager's session. Each app command calls the internal assignment check inside the transaction that operates on its data. It checks the current Files session, member, command, project, owner, enrollment and Files permissions. The runtime can execute the public manager operations. Underlying tables and internal file-binding and grant-check functions are private. Removing a member deletes their grants. Rejoining requires new assignments. Removing a file deletes its project binding. Renaming preserves its Files identity.

### Revision-controlled app projects

Migrations 017–018 add an item-level requirement for an exact accepted revision on replacements, renames and deletes. The previous signature remains callable for ordinary file operations. Application migration owners mark relational project items in the same transaction as their first accepted snapshot. Versioned overloads validate the item identity and ordinal under the Files write lock. The raw digest must also match. The runtime cannot mark or unmark protected items. A native reader can supply reconstructed JSON to the same signed Files gateway. The gateway preserves the accepted wire formatting and verifies the resulting size and digest before returning an open file descriptor.

### Retired Files homes

Apply 019 before importing a retained Files volume. A home and its permissions
are separate relations. The permanent retirement marker is a third fact keyed
by subject. A disabled home may be re-enabled after a suspension. A retired home
must remain disabled, have no permission rows and consume no active-home slot.
The operator import compares all three relations to the same source snapshot.
Previously imported home and permission rows can acquire their missing
retirement facts during the first fully compared checkpoint. Later retries
verify its digest. Historical subject reservations preserve ownership without
creating a registered account. Tree activation checks that a retired directory
was removed by its original cleanup before continuing.

The SQLite compatibility path includes the existing hosted Files cleanup from
Storage commit `51dc679f00086c1e9e2900442812d49e050ef18e`. The versioned
gateway creates the SQLite retirement relation only on a version 1 volume.

### Designated-account application previews

Migration 020 records one fact per application and immutable subject. The pair
is the candidate key. Membership in a business, access to a project and approval
of a lease are independent facts. A grant for one subject and app implies no
other pairs. Migration 021 lets the signed gateway check that pair for its
current key-bound registered session. Only the operator manages enrollment.
Run `tests/postgres_app_previews.psql` with `files_role` set to the actual
restricted gateway role to exercise per-app isolation, withdrawal and logout.

Migration 025 lets an owning app bind a versioned Files item to its existing account preview. Its key is the immutable Files subject and item ID. The app enrollment remains a separate fact keyed by app and subject. The writer checks enrollment before returning an identical-byte receipt and before applying a write, rename or deletion. Unbound items retain their existing revision rules. The first consumer is Surveys. Its personal Files test exercises an enrolled owner, a second account, unchanged and changed bytes, stale ordinals and revocation using the non-owner Files role.
## Document operations

Migration 031 stores completed word-count receipts in PostgreSQL. The account
subject and operation ID key each receipt. The receipt references the exact
input and output revisions. Report bytes are stored once through the existing
Files write path. Permissions, capacity, output publication and receipt run
in one transaction. A retry returns the same report while its saved content
is still present. A changed or removed destination produces a conflict.

Check the preceding volume for \`document-operations.sqlite3\` before enabling
the PostgreSQL runtime. The runtime refuses word-count retries if that ledger
is present. Reconcile its historical receipts and any externally published
output before moving authority. Existing file reads remain available.
