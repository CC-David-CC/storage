BEGIN;

-- A route or scoped command can bind a project without sharing its contents.
-- Apps using scoped retention can still archive an explicitly shared edition.
CREATE OR REPLACE FUNCTION webos_teams.capture_retired_projects() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS(SELECT FROM webos_ledger.retired r WHERE r.subject=NEW.subject)
        OR NOT webos_teams.available_to(NEW.subject) THEN
        RETURN NULL;
    END IF;
    PERFORM FROM webos_files.home h JOIN webos_files.home_permission hp USING(subject)
    WHERE h.subject=NEW.subject AND h.enabled AND h.state='ready' AND hp.operation='read' AND hp.allowed
    FOR SHARE OF h,hp;
    IF NOT FOUND THEN RETURN NULL; END IF;
    INSERT INTO webos_teams.retired_project (business,project,revision,title,catalog)
    SELECT p.business,p.project,webos_exchange.reference(p.owner_subject,p.item,e.ordinal),e.title,e.catalog
    FROM webos_teams.project p
    JOIN webos_teams.member m ON (m.business,m.subject,m.role)=(p.business,p.owner_subject,'manager')
    JOIN LATERAL (
        SELECT a.title,a.ordinal,true AS catalog FROM webos_files.current_app_project a
        JOIN webos_files.project_codec c USING(codec)
        WHERE (a.subject,a.id,c.app)=(p.owner_subject,p.item,p.kind)
        UNION ALL
        SELECT f.name,f.ordinal,false FROM webos_files.current_entry f
        WHERE (f.subject,f.id)=(p.owner_subject,p.item) AND NOT f.directory AND f.ordinal IS NOT NULL
    ) e ON true
    WHERE p.owner_subject=NEW.subject AND webos_files.app_available_to(p.kind,p.owner_subject)
      AND (
          NOT EXISTS(SELECT FROM webos_files.private_project_cleanup c WHERE c.app=p.kind AND NOT c.capture_full_project)
          OR EXISTS (
              SELECT FROM webos_teams.shared_document s
              JOIN webos_teams.project_grant g USING(business,project)
              JOIN webos_teams.member recipient ON (recipient.business,recipient.subject)=(g.business,g.subject)
              WHERE (s.business,s.project,g.command)=(p.business,p.project,p.kind||'.read-project')
          )
      )
      -- A design grant covers only shareable editions. The latest survey can,
      -- for example, have private answers that ended the team's access.
      AND NOT EXISTS(
          SELECT FROM webos_teams.shared_document s WHERE (s.business,s.project)=(p.business,p.project)
            AND s.document_key IS DISTINCT FROM webos_teams.native_key(p.kind,p.owner_subject,p.item,e.ordinal)
      )
    ORDER BY p.business,p.project
    ON CONFLICT (business,project) DO NOTHING;
    RETURN NULL;
END;
$$;

COMMIT;
