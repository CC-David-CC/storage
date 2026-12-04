BEGIN;
-- A signed-in person can read and export their accepted files during
-- recovery. Existing per-home grants still apply to every individual action.
CREATE OR REPLACE FUNCTION webos_files.permits(requested text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text := webos_files.lock_actor();
BEGIN
    IF requested NOT IN ('list','read') AND EXISTS(
        SELECT FROM webos_credit.account_lifetime l JOIN webos_credit.recovery_window w
          ON (w.subject,w.due)=(l.subject,l.paid_through) WHERE l.subject=who
          AND NOT EXISTS(SELECT FROM webos_management.am_retained r WHERE r.subject=who)
    ) THEN RETURN false; END IF;
    PERFORM FROM webos_files.home h JOIN webos_files.home_permission p USING(subject)
      WHERE h.subject=who AND h.enabled AND h.state='ready' AND p.operation=requested AND p.allowed FOR SHARE OF h,p;
    RETURN FOUND;
END $$;
COMMIT;
