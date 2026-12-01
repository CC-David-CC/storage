BEGIN;

-- A silo with exact-byte acknowledgements can retain the original wire form
-- when a worker takes an already archived edition. This reuses its content row.
ALTER TABLE webos_files.project_codec ADD COLUMN preserve_opaque_team_copy boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION webos_teams.take_document(app text,team uuid,target uuid,filename text,request_key uuid) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.document_actor(app,'create'); f webos_teams.document_location;
    prior webos_teams.working_copy; copy_id uuid; archived_digest text;
BEGIN
    IF request_key IS NULL OR filename IS NULL OR length(filename) NOT BETWEEN 1 AND 255 OR filename ~ '[/[:cntrl:]]'
       OR strpos(filename,chr(92))>0 OR NOT EXISTS(SELECT FROM webos_teams.document_format WHERE kind=app AND right(lower(filename),length(extension))=extension)
       THEN RAISE EXCEPTION 'Expected a project filename' USING ERRCODE='22023'; END IF;
    PERFORM pg_advisory_xact_lock(4831,0);
    f:=webos_teams.assigned_document(app,team,target,'read');
    SELECT * INTO prior FROM webos_teams.working_copy w WHERE (w.worker,w.request_id)=(who,request_key);
    IF FOUND THEN
        IF (prior.business,prior.project,prior.original_name) IS DISTINCT FROM (team,target,filename) THEN
            RAISE EXCEPTION 'Copy request differs' USING ERRCODE='WF409';
        END IF;
        RETURN prior.item;
    END IF;

    SELECT r.opaque_digest INTO archived_digest FROM webos_files.revision r
        WHERE (r.subject,r.id,r.ordinal)=(f.owner_subject,f.item,f.ordinal) AND r.codec IS NULL
          AND EXISTS(SELECT FROM webos_teams.document_format d JOIN webos_files.project_extension x USING(extension)
                     JOIN webos_files.project_codec c USING(codec)
                     WHERE d.kind=take_document.app AND c.app=take_document.app AND c.preserve_opaque_team_copy);
    IF archived_digest IS NULL THEN
        SELECT a.id INTO STRICT copy_id FROM webos_files.accept_file(ARRAY[filename],NULL,
            webos_files.revision_bytes(f.owner_subject,f.item,f.ordinal),f.digest,NULL) a;
    ELSE
        IF EXISTS(SELECT FROM webos_files.find_entry(who,ARRAY[filename])) THEN
            RAISE EXCEPTION 'File already exists' USING ERRCODE='WF409';
        END IF;
        PERFORM webos_files.check_quota(who,f.size,1);
        copy_id:=webos_files.new_item(who,ARRAY[filename],false);
        INSERT INTO webos_files.revision(subject,id,ordinal,digest,actor,accepted_at)
            VALUES(who,copy_id,1,archived_digest,who,clock_timestamp());
        IF f.document_key IS DISTINCT FROM webos_teams.native_key(app,who,copy_id,1)
           OR NOT EXISTS(SELECT FROM webos_files.preview_item p WHERE (p.subject,p.id,p.app)=(who,copy_id,take_document.app))
           OR NOT EXISTS(SELECT FROM webos_files.versioned_item v WHERE (v.subject,v.id)=(who,copy_id)) THEN
            RAISE EXCEPTION 'Archived working copy could not be admitted' USING ERRCODE='22023';
        END IF;
    END IF;

    INSERT INTO webos_teams.working_copy VALUES(who,copy_id,team,target,f.ordinal,request_key,filename);
    RETURN copy_id;
END;
$$;

COMMIT;
