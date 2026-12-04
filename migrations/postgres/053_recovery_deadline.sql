BEGIN;
CREATE OR REPLACE FUNCTION webos_files.permits(requested text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE who text:=webos_files.lock_actor(); recovery text:=webos_credit.recovery_status(who);
BEGIN
    IF recovery='expired' OR (recovery='recovering' AND requested NOT IN ('list','read')) THEN RETURN false; END IF;
    PERFORM FROM webos_files.home h JOIN webos_files.home_permission p USING(subject)
      WHERE h.subject=who AND h.enabled AND h.state='ready' AND p.operation=requested AND p.allowed FOR SHARE OF h,p;
    RETURN FOUND;
END $$;
COMMIT;
