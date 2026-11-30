BEGIN;
CREATE TABLE webos_files.volume (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    instance_id uuid NOT NULL UNIQUE,
    maximum_homes integer NOT NULL CHECK(maximum_homes BETWEEN 1 AND 100000)
);
-- Once bound, ordinary runtime connections cannot move a database to a different volume.
CREATE FUNCTION webos_files.bind_empty_volume(id uuid, capacity integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bind$
BEGIN
    LOCK TABLE webos_files.volume IN SHARE ROW EXCLUSIVE MODE;
    IF EXISTS(TABLE webos_files.volume) OR EXISTS(TABLE webos_files.home) THEN
        RAISE EXCEPTION 'Retained database needs its matching gateway volume';
    END IF;
    INSERT INTO webos_files.volume(instance_id,maximum_homes) VALUES(id,capacity);
END;
$bind$;

-- A storage operation takes share locks on the account, session and affected
-- ACL rows until its filesystem action finishes. Logout or revocation either
-- precedes the operation or waits for it. No session key is read by the caller.
CREATE FUNCTION webos_files.lock_actor() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $actor$
DECLARE
    actor text := current_setting('webos_files.subject', true);
    generation_now bigint;
BEGIN
    SELECT a.generation INTO generation_now FROM webos_identity.account a
       WHERE a.subject=actor AND NOT a.disabled FOR SHARE;
    IF FOUND THEN
        PERFORM 1 FROM webos_identity.registered_session s
         WHERE s.sid=nullif(current_setting('webos_files.session',true),'')::uuid
           AND s.subject=actor AND s.account_generation=generation_now
           AND s.key_x=current_setting('webos_files.key_x',true)
           AND s.key_y=current_setting('webos_files.key_y',true)
           AND s.deadline>extract(epoch FROM clock_timestamp()) FOR SHARE;
        IF FOUND THEN RETURN actor; END IF;
    END IF;
    RAISE EXCEPTION 'Fresh registered Files session required' USING ERRCODE='42501';
END;
$actor$;
CREATE FUNCTION webos_files.open_home() RETURNS text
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
            IF (SELECT count(*) FROM webos_files.home) >= capacity THEN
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
CREATE FUNCTION webos_files.finish_home() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $finish$
DECLARE
    actor text := webos_files.lock_actor();
BEGIN
    UPDATE webos_files.home SET state='ready' WHERE subject=actor AND state='pending' AND enabled;
    IF NOT FOUND THEN RAISE EXCEPTION 'Expected enabled pending home' USING ERRCODE='42501'; END IF;
    INSERT INTO webos_files.home_permission
        SELECT actor, op, true FROM unnest(ARRAY['list','read','create','replace','mkdir','delete','rename']) AS op;
END;
$finish$;
CREATE FUNCTION webos_files.permits(requested text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $permit$
DECLARE
    actor text := webos_files.lock_actor();
BEGIN
    PERFORM 1 FROM webos_files.home h JOIN webos_files.home_permission p USING(subject)
       WHERE h.subject=actor AND h.enabled AND h.state='ready' AND p.operation=requested AND p.allowed
       FOR SHARE OF h,p;
    RETURN FOUND;
END;
$permit$;
REVOKE ALL ON FUNCTION webos_files.bind_empty_volume(uuid,integer),webos_files.lock_actor(),
    webos_files.open_home(),webos_files.finish_home(),webos_files.permits(text) FROM PUBLIC;
COMMIT;
