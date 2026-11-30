BEGIN;

CREATE TABLE webos_files.gateway_challenge (
    nonce text PRIMARY KEY CHECK(nonce ~ '^[A-Za-z0-9_-]{43}$'),
    key_thumb text NOT NULL CHECK(key_thumb ~ '^[A-Za-z0-9_-]{43}$'),
    request_sha text NOT NULL CHECK(request_sha ~ '^[A-Za-z0-9_-]{43}$'),
    expires bigint NOT NULL CHECK(expires>=0)
);
CREATE INDEX gateway_challenge_thumb ON webos_files.gateway_challenge(key_thumb);
CREATE TABLE webos_files.spent_grant (
    id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
    expires bigint NOT NULL CHECK(expires>=0)
);
CREATE TABLE webos_files.transfer_day (
    day bigint PRIMARY KEY CHECK(day>=0)
);
CREATE TABLE webos_files.transfer_usage (
    day bigint REFERENCES webos_files.transfer_day,
    subject text REFERENCES webos_identity.subject,
    bytes bigint NOT NULL CHECK(bytes>=0),
    PRIMARY KEY(day,subject)
);
CREATE TABLE webos_files.active_transfer (
    id text PRIMARY KEY CHECK(id ~ '^[A-Za-z0-9_-]{43}$'),
    subject text NOT NULL, day bigint NOT NULL,
    reserved bigint NOT NULL CHECK(reserved>=0), expires bigint NOT NULL CHECK(expires>=0),
    FOREIGN KEY(day,subject) REFERENCES webos_files.transfer_usage(day,subject)
);
-- Preserve a recorded day with zero subjects. The shared daily total is derived.
CREATE VIEW webos_files.gateway_usage_export AS
SELECT day,subject,bytes FROM webos_files.transfer_usage UNION ALL
SELECT d.day,'*',coalesce(sum(u.bytes),0)::bigint
FROM webos_files.transfer_day d LEFT JOIN webos_files.transfer_usage u USING(day) GROUP BY d.day;

CREATE TABLE webos_files.admission_checkpoint (
    singleton boolean PRIMARY KEY CHECK(singleton),
    tree_epoch uuid NOT NULL REFERENCES webos_files.tree_authority(epoch)
);
ALTER TABLE webos_files.gateway_challenge ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.spent_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.transfer_day ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.transfer_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE webos_files.active_transfer ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON webos_files.gateway_challenge,webos_files.spent_grant,webos_files.transfer_day,
 webos_files.transfer_usage,webos_files.active_transfer,webos_files.gateway_usage_export,
 webos_files.admission_checkpoint FROM PUBLIC;
COMMIT;
