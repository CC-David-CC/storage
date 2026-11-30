BEGIN;
-- A normalized project must supply its accepted revision even when a former
-- digest has returned. The owning application's enrollment inserts this fact.
CREATE TABLE webos_files.versioned_item (
    subject text, id uuid, PRIMARY KEY(subject,id),
    FOREIGN KEY(subject,id) REFERENCES webos_files.item
);
ALTER TABLE webos_files.versioned_item ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION webos_files.check_expected(owner_id text, item uuid, version bigint, expected text) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF expected IS NOT NULL THEN
        IF expected IS DISTINCT FROM item::text||'.'||version::text THEN
            RAISE EXCEPTION 'Stale file revision' USING ERRCODE='WF409';
        END IF;
    ELSIF EXISTS (SELECT FROM webos_files.versioned_item WHERE subject=owner_id AND id=item) THEN
        RAISE EXCEPTION 'Accepted revision required for project write' USING ERRCODE='WF409';
    END IF;
END;
$$;
CREATE FUNCTION webos_files.accept_file(names text[], expected text, body bytea, claimed text, expected_revision text)
RETURNS TABLE(id uuid,ordinal bigint,digest text,size bigint) LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for(CASE WHEN expected IS NULL THEN 'create' ELSE 'replace' END);
    old webos_files.current_entry%ROWTYPE; next_id uuid; next_version bigint; verified text; length integer:=octet_length(body);
BEGIN
    IF body IS NULL OR claimed IS NULL OR length>134217728 THEN RAISE EXCEPTION 'Invalid upload' USING ERRCODE='22023'; END IF;
    verified:=encode(sha256(body),'hex');
    IF verified<>claimed THEN RAISE EXCEPTION 'Content digest mismatch' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO old FROM webos_files.find_entry(owner_id,names);
    PERFORM webos_files.check_expected(owner_id,old.id,old.ordinal,expected_revision);
    IF expected IS DISTINCT FROM old.digest OR old.directory THEN RAISE EXCEPTION 'Stale file revision' USING ERRCODE='WF409'; END IF;
    IF old.id IS NOT NULL AND old.digest=verified THEN
        RETURN QUERY SELECT old.id,old.ordinal,old.digest,old.size;
        RETURN;
    END IF;
    PERFORM webos_files.check_quota(owner_id,length-coalesce(old.size,0),CASE WHEN old.id IS NULL THEN 1 ELSE 0 END);
    next_id:=old.id;
    IF next_id IS NULL THEN next_id:=webos_files.new_item(owner_id,names,false); END IF;
    next_version:=coalesce(old.ordinal,0)+1;
    IF NOT EXISTS(SELECT FROM webos_files.content c WHERE c.digest=verified) THEN
        INSERT INTO webos_files.content(bytes) VALUES(body);
    END IF;
    INSERT INTO webos_files.revision VALUES(owner_id,next_id,next_version,verified,owner_id,clock_timestamp());
    RETURN QUERY SELECT next_id,next_version,verified,length::bigint;
END;
$fn$;
CREATE FUNCTION webos_files.change_location(names text[], expected text, destination text[], expected_revision text) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for(CASE WHEN destination IS NULL THEN 'delete' ELSE 'rename' END);
    old webos_files.current_entry%ROWTYPE; parent_id uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO old FROM webos_files.find_entry(owner_id,names);
    IF NOT FOUND THEN RAISE EXCEPTION 'File missing' USING ERRCODE='WF404'; END IF;
    PERFORM webos_files.check_expected(owner_id,old.id,old.ordinal,expected_revision);
    IF old.digest IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Stale file revision' USING ERRCODE='WF409'; END IF;
    IF destination IS NULL THEN
        DELETE FROM webos_files.location WHERE subject=owner_id AND id=old.id;
    ELSE
        IF NOT cardinality(destination)>0 OR octet_length(array_to_string(destination,'/'))>2048 THEN
            RAISE EXCEPTION 'Invalid destination' USING ERRCODE='22023';
        END IF;
        parent_id:=webos_files.directory_id(owner_id,destination[1:cardinality(destination)-1]);
        UPDATE webos_files.location SET parent=parent_id,name=destination[cardinality(destination)] WHERE subject=owner_id AND id=old.id;
    END IF;
END;
$fn$;

CREATE OR REPLACE FUNCTION webos_files.accept_file(names text[], expected text, body bytea, claimed text)
RETURNS TABLE(id uuid,ordinal bigint,digest text,size bigint) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT * FROM webos_files.accept_file(names,expected,body,claimed,NULL);
$$;
CREATE OR REPLACE FUNCTION webos_files.change_location(names text[], expected text, destination text[])
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT webos_files.change_location(names,expected,destination,NULL);
$$;
REVOKE ALL ON FUNCTION webos_files.check_expected(text,uuid,bigint,text),
    webos_files.accept_file(text[],text,bytea,text,text),webos_files.change_location(text[],text,text[],text) FROM PUBLIC;
COMMIT;
