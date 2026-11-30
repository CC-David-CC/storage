BEGIN;

-- Opaque contents live in PostgreSQL's TOAST store. EXTERNAL allows a range
-- read without decompressing the entire value. The server verifies the digest.
CREATE TABLE webos_files.content (
    bytes bytea NOT NULL CHECK(octet_length(bytes) <= 134217728),
    digest text GENERATED ALWAYS AS (encode(sha256(bytes),'hex')) STORED PRIMARY KEY
);
ALTER TABLE webos_files.content ALTER bytes SET STORAGE EXTERNAL;

CREATE TABLE webos_files.item (
    subject text REFERENCES webos_files.home, id uuid NOT NULL DEFAULT gen_random_uuid(),
    directory boolean NOT NULL, PRIMARY KEY(subject,id)
);
-- A missing location retires the name. A new file at that name has a new ID.
CREATE TABLE webos_files.location (
    subject text NOT NULL, id uuid NOT NULL, parent uuid, name text COLLATE "C" NOT NULL,
    PRIMARY KEY(subject,id), FOREIGN KEY(subject,id) REFERENCES webos_files.item,
    FOREIGN KEY(subject,parent) REFERENCES webos_files.location(subject,id),
    UNIQUE NULLS NOT DISTINCT(subject,parent,name),
    CHECK(octet_length(name)>=1 AND octet_length(name)<=255 AND left(name,1)<>'.'
       AND name !~ '[[:cntrl:]/%?#]' AND strpos(name,chr(92))=0)
);
CREATE TABLE webos_files.revision (
    subject text NOT NULL, id uuid NOT NULL, ordinal bigint NOT NULL CHECK(ordinal>0),
    digest text NOT NULL REFERENCES webos_files.content,
    actor text REFERENCES webos_identity.subject, accepted_at timestamptz,
    PRIMARY KEY(subject,id,ordinal), FOREIGN KEY(subject,id) REFERENCES webos_files.item,
    CHECK ((actor IS NULL)=(accepted_at IS NULL))
);
CREATE FUNCTION webos_files.check_location() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $check$
BEGIN
    IF NEW.parent IS NULL THEN RETURN NEW; END IF;
    IF NOT EXISTS (SELECT FROM webos_files.item WHERE subject=NEW.subject AND id=NEW.parent AND directory) THEN
        RAISE EXCEPTION 'Expected a parent directory' USING ERRCODE='23514';
    END IF;
    IF NEW.id=NEW.parent OR EXISTS (
        WITH RECURSIVE ancestors(id,parent) AS (
            SELECT id,parent FROM webos_files.location WHERE subject=NEW.subject AND id=NEW.parent
            UNION SELECT l.id,l.parent FROM webos_files.location l JOIN ancestors a ON l.id=a.parent WHERE l.subject=NEW.subject
        ) SELECT FROM ancestors WHERE id=NEW.id
    ) THEN RAISE EXCEPTION 'Directory cycle' USING ERRCODE='23514'; END IF;
    RETURN NEW;
END;
$check$;
CREATE TRIGGER check_parent BEFORE INSERT OR UPDATE ON webos_files.location
FOR EACH ROW EXECUTE FUNCTION webos_files.check_location();
CREATE FUNCTION webos_files.check_revision() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $check$
BEGIN
    IF NOT EXISTS(SELECT FROM webos_files.item WHERE subject=NEW.subject AND id=NEW.id AND NOT directory) THEN
        RAISE EXCEPTION 'Expected file for revision' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$check$;
CREATE TRIGGER check_revision BEFORE INSERT OR UPDATE ON webos_files.revision
FOR EACH ROW EXECUTE FUNCTION webos_files.check_revision();

ALTER TABLE webos_files.location ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.item ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.revision ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.content ENABLE ROW LEVEL SECURITY;
CREATE POLICY personal_locations ON webos_files.location FOR SELECT USING(subject=(SELECT webos_files.active_subject()) AND (SELECT webos_files.permits('list')));
CREATE POLICY personal_items ON webos_files.item FOR SELECT USING(subject=(SELECT webos_files.active_subject()) AND (SELECT webos_files.permits('list')));
CREATE POLICY personal_revisions ON webos_files.revision FOR SELECT USING(subject=(SELECT webos_files.active_subject()) AND (SELECT webos_files.permits('read')));
-- No raw content policy or grant. Access goes through a signed subject's path.

CREATE TABLE webos_files.tree_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    home_bytes bigint NOT NULL CHECK(home_bytes>0), home_entries integer NOT NULL CHECK(home_entries>0),
    total_bytes bigint NOT NULL CHECK(total_bytes>=home_bytes), total_entries integer NOT NULL CHECK(total_entries>=home_entries)
);
INSERT INTO webos_files.tree_config(home_bytes,home_entries,total_bytes,total_entries)
VALUES(1073741824,1024,10737418240,100000);

CREATE VIEW webos_files.current_entry AS
SELECT l.subject,l.id,l.parent,l.name,i.directory,r.ordinal,r.digest,octet_length(c.bytes)::bigint AS size
FROM webos_files.location l JOIN webos_files.item i USING(subject,id)
LEFT JOIN LATERAL (SELECT ordinal,digest FROM webos_files.revision WHERE subject=l.subject AND id=l.id ORDER BY ordinal DESC LIMIT 1) r ON true
LEFT JOIN webos_files.content c ON c.digest=r.digest;

CREATE FUNCTION webos_files.actor_for(op text) RETURNS text LANGUAGE plpgsql VOLATILE
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
BEGIN
    IF NOT webos_files.permits(op) THEN RAISE EXCEPTION 'Files permission required' USING ERRCODE='42501'; END IF;
    RETURN current_setting('webos_files.subject');
END;
$fn$;
CREATE FUNCTION webos_files.directory_id(owner_id text, names text[]) RETURNS uuid LANGUAGE plpgsql STABLE
SET search_path=pg_catalog AS $fn$
DECLARE result uuid; part text;
BEGIN
    IF names IS NULL THEN RAISE EXCEPTION 'Missing path' USING ERRCODE='22023'; END IF;
    FOREACH part IN ARRAY names LOOP
        SELECT l.id INTO result FROM webos_files.location l JOIN webos_files.item i USING(subject,id)
         WHERE l.subject=owner_id AND l.parent IS NOT DISTINCT FROM result AND l.name=part AND i.directory;
        IF NOT FOUND THEN RAISE EXCEPTION 'Directory missing' USING ERRCODE='WF404'; END IF;
    END LOOP;
    RETURN result;
END;
$fn$;
CREATE FUNCTION webos_files.find_entry(owner_id text, names text[]) RETURNS SETOF webos_files.current_entry
LANGUAGE sql STABLE SET search_path=pg_catalog AS $fn$
    SELECT e.* FROM webos_files.current_entry e WHERE e.subject=owner_id
      AND e.parent IS NOT DISTINCT FROM webos_files.directory_id(owner_id,names[1:cardinality(names)-1])
      AND e.name=names[cardinality(names)]
$fn$;
CREATE FUNCTION webos_files.list_directory(names text[]) RETURNS TABLE(name text,directory boolean,size bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for('list'); dir uuid := webos_files.directory_id(owner_id,names);
BEGIN
    RETURN QUERY SELECT e.name,e.directory,e.size FROM webos_files.current_entry e
     WHERE e.subject=owner_id AND e.parent IS NOT DISTINCT FROM dir ORDER BY e.name;
END;
$fn$;
CREATE FUNCTION webos_files.file_info(names text[]) RETURNS TABLE(id uuid,ordinal bigint,digest text,size bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for('read');
BEGIN
    RETURN QUERY SELECT e.id,e.ordinal,e.digest,e.size FROM webos_files.find_entry(owner_id,names) e WHERE NOT e.directory;
    IF NOT FOUND THEN RAISE EXCEPTION 'File missing' USING ERRCODE='WF404'; END IF;
END;
$fn$;
CREATE FUNCTION webos_files.read_piece(names text[], item_id uuid, version bigint, pos integer, amount integer)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for('read'); result bytea;
BEGIN
    IF pos<0 OR amount NOT BETWEEN 1 AND 1048576 THEN RAISE EXCEPTION 'Invalid file range' USING ERRCODE='22023'; END IF;
    SELECT substring(c.bytes FROM pos+1 FOR amount) INTO result FROM webos_files.find_entry(owner_id,names) e
       JOIN webos_files.content c ON c.digest=e.digest WHERE e.id=item_id AND e.ordinal=version;
    IF NOT FOUND THEN RAISE EXCEPTION 'File revision changed' USING ERRCODE='WF409'; END IF;
    RETURN result;
END;
$fn$;
-- Namespace mutations share one short database lock because the visible-entry
-- quota spans all owners. A failure rolls back the name, bytes and revision.
CREATE FUNCTION webos_files.check_quota(owner_id text, extra_bytes bigint, extra_entries int)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
DECLARE cfg webos_files.tree_config%ROWTYPE; violated boolean;
BEGIN
    IF extra_bytes<=0 AND extra_entries<=0 THEN RETURN; END IF;
    SELECT * INTO STRICT cfg FROM webos_files.tree_config;
    SELECT coalesce(sum(size) FILTER (WHERE subject=owner_id),0)+extra_bytes>cfg.home_bytes
       OR coalesce(sum(size),0)+extra_bytes>cfg.total_bytes
       OR count(*) FILTER (WHERE subject=owner_id)+extra_entries>cfg.home_entries
       OR count(*)+extra_entries>cfg.total_entries INTO violated FROM webos_files.current_entry;
    IF violated THEN RAISE EXCEPTION 'Storage quota exceeded' USING ERRCODE='42501'; END IF;
END;
$fn$;
CREATE FUNCTION webos_files.new_item(owner_id text, names text[], folder boolean) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $fn$
DECLARE parent_id uuid; item_id uuid; leaf text := names[cardinality(names)];
BEGIN
    IF leaf IS NULL OR octet_length(array_to_string(names,'/'))>2048 THEN RAISE EXCEPTION 'Invalid file path' USING ERRCODE='22023'; END IF;
    parent_id := webos_files.directory_id(owner_id,names[1:cardinality(names)-1]);
    INSERT INTO webos_files.item(subject,directory) VALUES(owner_id,folder) RETURNING id INTO item_id;
    INSERT INTO webos_files.location VALUES(owner_id,item_id,parent_id,leaf);
    RETURN item_id;
END;
$fn$;
CREATE FUNCTION webos_files.accept_file(names text[], expected text, body bytea, claimed text)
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
CREATE FUNCTION webos_files.make_directory(names text[]) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for('mkdir');
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    PERFORM webos_files.check_quota(owner_id,0,1);
    PERFORM webos_files.new_item(owner_id,names,true);
END;
$fn$;
CREATE FUNCTION webos_files.change_location(names text[], expected text, destination text[]) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text := webos_files.actor_for(CASE WHEN destination IS NULL THEN 'delete' ELSE 'rename' END);
    old webos_files.current_entry%ROWTYPE; parent_id uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO old FROM webos_files.find_entry(owner_id,names);
    IF NOT FOUND THEN RAISE EXCEPTION 'File missing' USING ERRCODE='WF404'; END IF;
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
-- New registered homes obtain their starter entries and permissions in one transaction.
CREATE FUNCTION webos_files.finish_tree_home(starters text[]) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE owner_id text:=webos_files.lock_actor(); label text;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    PERFORM webos_files.finish_home();
    PERFORM webos_files.check_quota(owner_id,0,cardinality(starters));
    FOREACH label IN ARRAY starters LOOP PERFORM webos_files.new_item(owner_id,ARRAY[label],true); END LOOP;
END;
$fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_files FROM PUBLIC;
COMMIT;
