BEGIN;
-- Retain the writer lock until the calling transaction has committed the mutation.
CREATE FUNCTION webos_files.require_revision(names text[], expected_revision text, operation text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $check$
DECLARE owner_id text;
BEGIN
    IF operation IS NULL OR operation NOT IN ('replace','rename','delete') THEN
        RAISE EXCEPTION 'Invalid revision operation' USING ERRCODE='22023';
    END IF;
    owner_id := webos_files.actor_for(operation);
    PERFORM pg_advisory_xact_lock(4831,0);
    IF NOT EXISTS (
        SELECT FROM webos_files.find_entry(owner_id,names) entry
        WHERE entry.id::text || '.' || entry.ordinal::text = expected_revision
    ) THEN RAISE EXCEPTION 'Stale accepted file revision' USING ERRCODE='WF409';
    END IF;
END;
$check$;
REVOKE ALL ON FUNCTION webos_files.require_revision(text[],text,text) FROM PUBLIC;
COMMIT;
