BEGIN;

-- An app's period table can use either Files owner column and can be
-- partitioned. The pair (tableoid,ctid) identifies one row in a statement.
CREATE FUNCTION webos_files.prune_temporal_periods(periods regclass, who text, file_id uuid, kept bigint[], owner_column name)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog SET jit=off AS $$
DECLARE boundaries constant text := $query$
    WITH bounds AS MATERIALIZED (
        SELECT r.ordinal,min(r.ordinal) FILTER (WHERE r.ordinal=ANY($3))
            OVER (ORDER BY r.ordinal ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS boundary
        FROM webos_files.revision r WHERE (r.subject,r.id)=($1,$2)
    )
$query$;
BEGIN
    IF owner_column IS NULL OR owner_column NOT IN ('subject','home')
        OR NOT EXISTS(SELECT FROM pg_class WHERE oid=periods AND relkind IN ('r','p')) THEN
        RAISE EXCEPTION 'A scoped temporal table is required' USING ERRCODE='22023';
    END IF;
    -- Delete empty periods before changing endpoints on surviving periods.
    EXECUTE boundaries || format($query$
        , empty_periods AS (
            SELECT p.tableoid AS relation,p.ctid AS row_location FROM %1$s p
            JOIN bounds lo ON lo.ordinal=p.since LEFT JOIN bounds hi ON hi.ordinal=p.until
            WHERE (p.%2$I,p.item)=($1,$2) AND (lo.boundary IS NULL OR lo.boundary=hi.boundary)
        )
        DELETE FROM %1$s p USING empty_periods e
        WHERE (p.%2$I,p.item)=($1,$2) AND (p.tableoid,p.ctid)=(e.relation,e.row_location)
    $query$,periods,owner_column) USING who,file_id,kept;

    EXECUTE boundaries || format($query$
        , period_moves AS (
            SELECT p.tableoid AS relation,p.ctid AS row_location,lo.boundary AS start_at,hi.boundary AS end_at FROM %1$s p
            JOIN bounds lo ON lo.ordinal=p.since LEFT JOIN bounds hi ON hi.ordinal=p.until
            WHERE (p.%2$I,p.item)=($1,$2) AND (p.since,p.until) IS DISTINCT FROM (lo.boundary,hi.boundary)
        )
        UPDATE %1$s p SET since=m.start_at,until=m.end_at FROM period_moves m
        WHERE (p.%2$I,p.item)=($1,$2) AND (p.tableoid,p.ctid)=(m.relation,m.row_location)
    $query$,periods,owner_column) USING who,file_id,kept;
END;
$$;
REVOKE ALL ON FUNCTION webos_files.prune_temporal_periods(regclass,text,uuid,bigint[],name) FROM PUBLIC;

CREATE OR REPLACE FUNCTION webos_files.prune_temporal_periods(periods regclass, who text, file_id uuid, kept bigint[])
RETURNS void LANGUAGE sql SET search_path=pg_catalog AS $$
    SELECT webos_files.prune_temporal_periods(periods,who,file_id,kept,'subject'::name)
$$;

COMMIT;
