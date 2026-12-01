BEGIN;

-- Some apps already separate access to the editor's saved documents from
-- app admission and other commands. Let the owner check that narrower scope
-- on a Files open. Internal reconstruction still serves previously approved
-- revision references, integrity checks, and independent restores.
ALTER TABLE webos_files.project_codec ADD COLUMN read_guard name;

CREATE OR REPLACE FUNCTION webos_files.open_generated(names text[],item_id uuid,edition bigint)
RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE owner_id text:=webos_files.actor_for('read'); e webos_files.current_entry; spec webos_files.project_codec;
BEGIN
    SELECT * INTO e FROM webos_files.find_entry(owner_id,names);
    IF (e.id,e.ordinal) IS DISTINCT FROM (item_id,edition) THEN
        RAISE EXCEPTION 'File revision changed' USING ERRCODE='WF409';
    END IF;
    SELECT c.* INTO spec FROM webos_files.revision r JOIN webos_files.project_codec c USING(codec)
        WHERE (r.subject,r.id,r.ordinal)=(owner_id,item_id,edition);
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF NOT webos_files.preview_available(spec.app) THEN RAISE EXCEPTION 'Project preview unavailable' USING ERRCODE='42501'; END IF;
    IF spec.read_guard IS NOT NULL THEN
        EXECUTE format('SELECT %I.%I($1)',spec.function_schema,spec.read_guard) USING owner_id;
    END IF;
    RETURN webos_files.revision_bytes(owner_id,item_id,edition);
END;
$$;

COMMIT;
