BEGIN;
-- A native file can opt in to its app's existing account preview gate. Its
-- preview follows its Files identity across renames and applies to no-op retries.
CREATE TABLE webos_files.preview_item (
    subject text, id uuid, app text NOT NULL CHECK (app ~ '^[a-z][a-z0-9-]{0,63}$'),
    PRIMARY KEY(subject,id), FOREIGN KEY(subject,id) REFERENCES webos_files.versioned_item
);
ALTER TABLE webos_files.preview_item ENABLE ROW LEVEL SECURITY;
CREATE OR REPLACE FUNCTION webos_files.check_expected(owner_id text, item uuid, version bigint, expected text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE required_app text;
BEGIN
    SELECT p.app INTO required_app FROM webos_files.preview_item p WHERE p.subject=owner_id AND p.id=item;
    IF FOUND AND NOT webos_files.preview_available(required_app) THEN
        RAISE EXCEPTION 'Project preview unavailable' USING ERRCODE='42501';
    END IF;
    IF expected IS NOT NULL THEN
        IF expected IS DISTINCT FROM item::text||'.'||version::text THEN
            RAISE EXCEPTION 'Stale file revision' USING ERRCODE='WF409';
        END IF;
    ELSIF EXISTS (SELECT FROM webos_files.versioned_item WHERE subject=owner_id AND id=item) THEN
        RAISE EXCEPTION 'Accepted revision required for project write' USING ERRCODE='WF409';
    END IF;
END;
$$;
COMMIT;
