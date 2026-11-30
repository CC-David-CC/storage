BEGIN;

-- Each fact admits one immutable WebOS subject to one staged application.
-- Document permissions and lease-review decisions have independent lifetimes.
CREATE TABLE webos_files.app_preview (
    app text COLLATE "C" CHECK (app ~ '^[a-z][a-z0-9-]{0,63}$'),
    subject text REFERENCES webos_identity.subject,
    PRIMARY KEY (app, subject)
);
ALTER TABLE webos_files.app_preview ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION webos_files.preview_available(app_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $preview$
DECLARE actor text := webos_files.lock_actor();
BEGIN
    PERFORM FROM webos_files.app_preview p
      WHERE p.app=app_id AND p.subject=actor FOR SHARE;
    RETURN FOUND;
END;
$preview$;
REVOKE ALL ON FUNCTION webos_files.preview_available(text) FROM PUBLIC;
COMMIT;
