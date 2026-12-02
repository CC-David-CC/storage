BEGIN;

-- Some apps also have independent migration and feature enrollments. The
-- ordinary release satisfies those requirements only for active accounts.
CREATE FUNCTION webos_files.app_released_to(app_id text, account_id text)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    PERFORM FROM webos_identity.account a CROSS JOIN webos_files.released_app r
    WHERE a.subject=account_id AND NOT a.disabled AND r.app=app_id FOR SHARE OF a,r;
    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION webos_files.app_released_to(text,text) FROM PUBLIC;
COMMIT;
