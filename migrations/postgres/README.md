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

Locations and revisions vary independently. Fetch the current revision with the maximum ordinal for the identified file. Empty directories and empty files remain distinct. The current Files protocol supplies a content SHA-256 as its expected version. SQL also records the stable file ID and monotonic revision ordinal. A changed digest conflicts, and a repeat write of already-accepted identical content keeps the same ordinal. The existing digest-only interface cannot distinguish changing bytes away and back between two client saves.

For conversion, stop the version 2 gateway and take a matching database and Files backup. Run `activate_file_tree.py /private/gateway-root --database 'service=files_migration'` with Python 3, psycopg and the schema-owner migration credential on the stopped checkpoint. It holds both Files locks, imports under one PostgreSQL transaction, recursively compares owner-scoped paths and folder kinds, then reads the accepted file bytes back against each original. Version 3 is recorded only after the database commits. An interrupted switch can reverify the same original. Once activated, the previous writer cannot operate against the converted database. Keep the previous compatible database and Files copy together for rollback. The runtime can start with an empty private `account-files/users` directory.

Version 3 still uses the local gateway database for transfer allowances, authorization challenge consumption and earlier operation receipts. Offline filesystem folder-marker repair belongs to its original volume. App-specific editable projects still need domain relations and reconstruction before app qualification.
