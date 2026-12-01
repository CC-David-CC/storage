BEGIN;

-- Catalog books and named files use the same immutable item. Preserve the
-- existing retirement behavior when a file's live location is removed.
ALTER TABLE webos_teams.project DROP CONSTRAINT project_owner_subject_item_fkey;
ALTER TABLE webos_teams.project ADD CONSTRAINT project_owner_subject_item_fkey
    FOREIGN KEY (owner_subject,item) REFERENCES webos_files.item ON DELETE CASCADE;

CREATE FUNCTION webos_teams.retire_removed_file_project() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    DELETE FROM webos_teams.project WHERE (owner_subject,item)=(OLD.subject,OLD.id);
    RETURN NULL;
END;
$$;
CREATE TRIGGER retire_removed_file_project AFTER DELETE ON webos_files.location
FOR EACH ROW EXECUTE FUNCTION webos_teams.retire_removed_file_project();

CREATE FUNCTION webos_teams.bind_project_item(team uuid, who text, item_id uuid, app text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE result uuid;
BEGIN
    INSERT INTO webos_teams.project (business,owner_subject,item,kind) VALUES(team,who,item_id,app)
        ON CONFLICT (owner_subject,item) DO NOTHING;
    SELECT p.project INTO result FROM webos_teams.project p WHERE p.owner_subject=who AND p.item=item_id
        AND p.business=team AND p.kind=app;
    IF NOT FOUND THEN RAISE EXCEPTION 'Project already assigned' USING ERRCODE='WF409'; END IF;
    RETURN result;
END;
$$;

CREATE OR REPLACE FUNCTION webos_teams.bind_project(team uuid,names text[],expected text,app text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.manager(team); entry record;
BEGIN
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO STRICT entry FROM webos_files.file_info(names);
    IF expected IS DISTINCT FROM entry.id::text||'.'||entry.ordinal::text THEN
        RAISE EXCEPTION 'Saved project changed' USING ERRCODE='WF409';
    END IF;
    RETURN webos_teams.bind_project_item(team,who,entry.id,app);
END;
$$;

CREATE FUNCTION webos_teams.bind_app_project(team uuid,item_id uuid,expected text,selected text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text := webos_teams.manager(team); entry webos_files.current_app_project; app text;
BEGIN
    PERFORM webos_files.require_app_project(selected,'read');
    PERFORM pg_advisory_xact_lock(4831,0);
    SELECT * INTO entry FROM webos_files.current_app_project p
        WHERE (p.subject,p.id,p.codec)=(who,item_id,selected);
    IF NOT FOUND THEN RAISE EXCEPTION 'Project unavailable' USING ERRCODE='WF404'; END IF;
    IF expected IS DISTINCT FROM entry.id::text||'.'||entry.ordinal::text THEN
        RAISE EXCEPTION 'Saved project changed' USING ERRCODE='WF409';
    END IF;
    SELECT c.app INTO STRICT app FROM webos_files.project_codec c WHERE c.codec=selected;
    RETURN webos_teams.bind_project_item(team,who,item_id,app);
END;
$$;

REVOKE ALL ON FUNCTION webos_teams.retire_removed_file_project(),
    webos_teams.bind_project_item(uuid,text,uuid,text),webos_teams.bind_app_project(uuid,uuid,text,text) FROM PUBLIC;
COMMIT;
