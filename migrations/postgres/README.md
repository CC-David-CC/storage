# Personal Files ownership

This checkpoint migrates the registered home and permission facts in a stopped UserStore. Apply `001_personal_homes.sql` as the schema owner after the Accounts immutable-subject migration. Apply `002_home_reader.psql` with a non-owner role with no superuser or BYPASSRLS privileges. Keep the issuer key, libpq configuration and checkpoint private.

| Relation | Candidate keys and dependencies |
| --- | --- |
| Home | The immutable account subject identifies the home and determines provisioning state, enabled flag and creation time. The existing disk directory name is the hexadecimal UUID in that subject. Reconstruction derives that alternate identifier and the importer checks it against every stored value. Retirement retains the durable subject even after login removal. |
| Home permission | The combination of subject and operation determines the explicit allow or deny fact. The legacy resource is always `my-files` for this relation. Reconstruction supplies that constant and checks it against the source. A missing grant is distinguishable from an explicit denial. |

Each permission is one fact. Home state and creation time occur once regardless of how many permissions the home has. A home may have zero grants during initialization. Reconstruct the two collections independently to keep that home present and avoid inventing subject/operation combinations. A change of username leaves the subject and derived directory intact.

Run `python3 migrations/postgres/import_personal_homes.py /private/checkpoint/permissions.sqlite3 --database 'service=files_migration'` on a quiesced snapshot with the migration credentials. It validates SQLite integrity and referential checks, imports in one PostgreSQL transaction, and compares both relations in both directions before commit. Repeating an identical import succeeds. An incompatible target, missing immutable subject or mismatched directory binding fails. The operator role must own the destination tables or have full access for reconciliation.

The reader role can select the two collections under row security. The signed gateway must provide the verified subject and session via transaction-local settings. The database checks the active account, generation, deadline and session for each statement. This migration has no authority to grant permissions to the caller. Run `tests/postgres_personal_homes.psql` on a qualification database for two-owner, guest, suspended, expired and revoked-session checks.

The gateway still serves the existing UserStore. The Files cutover also requires its conditional revisions, file tree, quotas, transfer reservations, operation receipts, authorization challenges and package/restore tests.
