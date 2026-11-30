BEGIN;
CREATE TABLE webos_files.tree_authority (
    singleton boolean PRIMARY KEY REFERENCES webos_files.volume(singleton) CHECK(singleton),
    epoch uuid NOT NULL UNIQUE
);
CREATE FUNCTION webos_files.start_empty_tree(token uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $start$
BEGIN
    LOCK TABLE webos_files.tree_authority IN SHARE ROW EXCLUSIVE MODE;
    IF EXISTS(TABLE webos_files.home) OR EXISTS(TABLE webos_files.item) OR EXISTS(TABLE webos_files.tree_authority) THEN
        RAISE EXCEPTION 'Expected an unused Files tree';
    END IF;
    INSERT INTO webos_files.tree_authority VALUES(true,token);
END;
$start$;
REVOKE ALL ON FUNCTION webos_files.start_empty_tree(uuid) FROM PUBLIC;
COMMIT;
