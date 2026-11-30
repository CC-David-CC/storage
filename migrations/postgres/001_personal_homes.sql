BEGIN;
CREATE SCHEMA webos_files;

CREATE TABLE webos_files.home (
    subject text PRIMARY KEY REFERENCES webos_identity.subject,
    state text NOT NULL CHECK (state IN ('pending', 'ready')),
    enabled boolean NOT NULL,
    created bigint NOT NULL CHECK (created >= 0),
    CHECK (subject ~ '^user:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
);
CREATE TABLE webos_files.home_permission (
    subject text NOT NULL REFERENCES webos_files.home,
    operation text NOT NULL CHECK (operation IN ('list','read','create','replace','mkdir','delete','rename')),
    allowed boolean NOT NULL,
    PRIMARY KEY (subject, operation)
);

-- The signed Files gateway supplies the session and subject in a transaction
-- after verifying the client's proof. The database rechecks account lifetime.
CREATE FUNCTION webos_files.active_subject() RETURNS text LANGUAGE sql STABLE
SECURITY DEFINER SET search_path = pg_catalog AS $session$
    SELECT s.subject
      FROM webos_identity.registered_session AS s
      JOIN webos_identity.account AS a USING(subject)
     WHERE s.sid::text = nullif(current_setting('webos_files.session', true), '')
       AND s.subject = nullif(current_setting('webos_files.subject', true), '')
       AND s.deadline > extract(epoch FROM statement_timestamp())
       AND s.account_generation = a.generation AND NOT a.disabled
$session$;
REVOKE ALL ON FUNCTION webos_files.active_subject() FROM PUBLIC;
ALTER TABLE webos_files.home ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.home_permission ENABLE ROW LEVEL SECURITY;
CREATE POLICY owner_home_read ON webos_files.home FOR SELECT
    USING (subject = (SELECT webos_files.active_subject()));
CREATE POLICY owner_permission_read ON webos_files.home_permission FOR SELECT
    USING (subject = (SELECT webos_files.active_subject()));
COMMIT;
