BEGIN;

-- App release is independent of per-subject preview enrollment. Promotion
-- records one row per app, including for future registered subjects.
CREATE TABLE webos_files.released_app (
    app text PRIMARY KEY CHECK (app ~ '^[a-z][a-z0-9-]{0,31}$')
);
ALTER TABLE webos_files.released_app ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE webos_files.released_app FROM PUBLIC;

-- Callers reach this policy only after the gateway has authenticated the
-- actor. They still check ownership, team membership and command grants.
CREATE FUNCTION webos_files.app_available_to(app_id text, account_id text)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM webos_identity.account a WHERE a.subject=account_id AND NOT a.disabled FOR SHARE;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM FROM webos_files.released_app r WHERE r.app=app_id FOR SHARE;
    IF FOUND THEN RETURN true; END IF;
    PERFORM FROM webos_files.app_preview p WHERE (p.subject,p.app)=(account_id,app_id) FOR SHARE;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION webos_files.preview_available(app_id text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE actor text := webos_files.lock_actor();
BEGIN
    RETURN webos_files.app_available_to(app_id,actor);
END;
$$;

REVOKE ALL ON FUNCTION webos_files.app_available_to(text,text) FROM PUBLIC;
COMMIT;
