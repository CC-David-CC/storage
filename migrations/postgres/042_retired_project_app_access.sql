BEGIN;

-- Some apps manage team books themselves and have no generic document format.
-- Each app applies its own eligibility and calls this private, scoped reader.
CREATE OR REPLACE FUNCTION webos_teams.archived_project_read(team uuid,target uuid,app text,capability text)
RETURNS webos_files.current_entry
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE who text:=webos_teams.actor('read'); entry webos_files.current_entry;
BEGIN
    IF NOT webos_files.preview_available(app) THEN
        RAISE EXCEPTION 'Shared projects unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM FROM webos_teams.retired_project p
    JOIN webos_teams.project_grant g USING(business,project)
    JOIN webos_teams.member m ON (m.business,m.subject)=(g.business,g.subject)
    JOIN webos_teams.command c ON (c.kind,c.command)=(app,g.command)
    WHERE (p.business,p.project,g.subject,g.command)=(team,target,who,capability)
    FOR SHARE OF p,g,m,c;
    IF FOUND THEN
        SELECT r.subject,r.id,r.parent,r.name,r.directory,r.ordinal,r.digest,r.size INTO entry
        FROM webos_teams.retired_project_entry r WHERE (r.business,r.project,r.kind)=(team,target,app);
    END IF;
    RETURN entry;
END;
$$;

COMMIT;
