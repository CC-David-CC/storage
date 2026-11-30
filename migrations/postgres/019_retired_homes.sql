BEGIN;
CREATE TABLE webos_files.retired_home (
    subject text PRIMARY KEY REFERENCES webos_files.home
);
CREATE TABLE webos_files.home_import (
    singleton boolean PRIMARY KEY CHECK(singleton),
    source_digest bytea NOT NULL CHECK(octet_length(source_digest)=32)
);
REVOKE ALL ON TABLE webos_files.retired_home,webos_files.home_import FROM PUBLIC;

CREATE FUNCTION webos_files.guard_retired_home() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
    IF TG_TABLE_NAME='retired_home' THEN
        IF NOT EXISTS(SELECT FROM webos_files.home WHERE subject=NEW.subject AND NOT enabled FOR UPDATE)
          OR EXISTS(SELECT FROM webos_files.home_permission WHERE subject=NEW.subject) THEN
            RAISE EXCEPTION 'Retirement requires a disabled home with no permissions' USING ERRCODE='23514';
        END IF;
    ELSE
        IF TG_TABLE_NAME='home_permission' THEN
            PERFORM FROM webos_files.home WHERE subject=NEW.subject FOR UPDATE;
        END IF;
        IF EXISTS(SELECT FROM webos_files.retired_home WHERE subject=NEW.subject) THEN
            RAISE EXCEPTION 'Retired Files home cannot be enabled or granted permissions' USING ERRCODE='23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$guard$;
CREATE TRIGGER verify_home_retirement BEFORE INSERT OR UPDATE ON webos_files.retired_home
    FOR EACH ROW EXECUTE FUNCTION webos_files.guard_retired_home();
CREATE TRIGGER protect_retired_home BEFORE UPDATE OF enabled ON webos_files.home
    FOR EACH ROW WHEN (NEW.enabled) EXECUTE FUNCTION webos_files.guard_retired_home();
CREATE TRIGGER protect_retired_permission BEFORE INSERT OR UPDATE ON webos_files.home_permission
    FOR EACH ROW EXECUTE FUNCTION webos_files.guard_retired_home();
REVOKE ALL ON FUNCTION webos_files.guard_retired_home() FROM PUBLIC;

CREATE OR REPLACE FUNCTION webos_files.open_home() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $open$
DECLARE
    actor text := webos_files.lock_actor();
    home webos_files.home%ROWTYPE;
    capacity integer;
BEGIN
    SELECT * INTO home FROM webos_files.home WHERE subject=actor FOR SHARE;
    IF NOT FOUND THEN
        -- New home allocation is serialized across all gateway processes.
        SELECT maximum_homes INTO STRICT capacity FROM webos_files.volume FOR UPDATE;
        SELECT * INTO home FROM webos_files.home WHERE subject=actor FOR SHARE;
        IF NOT FOUND THEN
            IF (SELECT count(*) FROM webos_files.home h WHERE NOT EXISTS
                (SELECT FROM webos_files.retired_home r WHERE r.subject=h.subject)) >= capacity THEN
                RAISE EXCEPTION 'Home capacity reached' USING ERRCODE='42501';
            END IF;
            INSERT INTO webos_files.home VALUES(actor,'pending',true,floor(extract(epoch FROM clock_timestamp())))
                RETURNING * INTO home;
        END IF;
    END IF;
    IF NOT home.enabled THEN RAISE EXCEPTION 'Home disabled' USING ERRCODE='42501'; END IF;
    RETURN home.state;
END;
$open$;
COMMIT;
