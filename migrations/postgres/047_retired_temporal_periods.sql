BEGIN;

-- App-owned temporal tables use half-open periods with endpoints in the
-- Files revision sequence. Call under the same write lock as the sweep and
-- before deleting any revision. Use only an app's registered base tables.
CREATE FUNCTION webos_files.prune_temporal_periods(periods regclass, who text, file_id uuid, kept bigint[])
RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog SET jit=off AS $$
DECLARE boundaries constant text := $query$
    WITH bounds AS MATERIALIZED (
        SELECT r.ordinal,min(r.ordinal) FILTER (WHERE r.ordinal=ANY($3))
            OVER (ORDER BY r.ordinal ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS boundary
        FROM webos_files.revision r WHERE (r.subject,r.id)=($1,$2)
    )
$query$;
BEGIN
    IF NOT EXISTS (SELECT FROM pg_class WHERE oid=periods AND relkind='r') THEN
        RAISE EXCEPTION 'A temporal base table is required' USING ERRCODE='22023';
    END IF;
    -- Drop intervals with no kept edition first. This releases uniqueness
    -- for an earlier interval that will become the current one.
    EXECUTE boundaries || format($query$
        , empty_periods AS (
            SELECT p.ctid AS row_location FROM %1$s p
            JOIN bounds lo ON lo.ordinal=p.since LEFT JOIN bounds hi ON hi.ordinal=p.until
            WHERE (p.subject,p.item)=($1,$2) AND (lo.boundary IS NULL OR lo.boundary=hi.boundary)
        )
        DELETE FROM %1$s p USING empty_periods e WHERE p.ctid=e.row_location
    $query$,periods) USING who,file_id,kept;

    -- ctid identifies the same row inside this statement only. The app
    -- retains its own logical keys and its original edition numbering.
    EXECUTE boundaries || format($query$
        , period_moves AS (
            SELECT p.ctid AS row_location,lo.boundary AS start_at,hi.boundary AS end_at FROM %1$s p
            JOIN bounds lo ON lo.ordinal=p.since LEFT JOIN bounds hi ON hi.ordinal=p.until
            WHERE (p.subject,p.item)=($1,$2) AND (p.since,p.until) IS DISTINCT FROM (lo.boundary,hi.boundary)
        )
        UPDATE %1$s p SET since=m.start_at,until=m.end_at FROM period_moves m WHERE p.ctid=m.row_location
    $query$,periods) USING who,file_id,kept;
END;
$$;
REVOKE ALL ON FUNCTION webos_files.prune_temporal_periods(regclass,text,uuid,bigint[]) FROM PUBLIC;

COMMIT;
