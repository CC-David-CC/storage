BEGIN;
-- Fence a still-running or separately restored v2 writer at its next command.
ALTER FUNCTION webos_files.lock_actor() RENAME TO lock_identity_actor;
CREATE FUNCTION webos_files.lock_actor() RETURNS text LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $actor$
DECLARE active_epoch uuid;
BEGIN
    SELECT epoch INTO active_epoch FROM webos_files.tree_authority WHERE singleton;
    IF FOUND AND active_epoch::text IS DISTINCT FROM current_setting('webos_files.tree_epoch',true) THEN
        RAISE EXCEPTION 'Matching Files tree storage required' USING ERRCODE='42501';
    END IF;
    RETURN webos_files.lock_identity_actor();
END;
$actor$;
REVOKE ALL ON FUNCTION webos_files.lock_actor() FROM PUBLIC;
COMMIT;
