BEGIN;

-- The retirement sweep has already decided whether to remove a project
-- binding. A named listing can be detached while receipts still need that
-- binding, even when no team member is entitled to an archive.
CREATE OR REPLACE FUNCTION webos_teams.retire_removed_file_project() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF EXISTS(SELECT FROM webos_files.retired_home h WHERE h.subject=OLD.subject) THEN
        RETURN NULL;
    END IF;
    DELETE FROM webos_teams.project p WHERE (p.owner_subject,p.item)=(OLD.subject,OLD.id)
      AND NOT EXISTS(SELECT FROM webos_teams.retired_project a WHERE (a.business,a.project)=(p.business,p.project));
    RETURN NULL;
END;
$$;

COMMIT;
