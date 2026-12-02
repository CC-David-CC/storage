"""Exercise retirement and scoped reads on an isolated migrated database."""
from contextlib import contextmanager
from hashlib import sha256
import json
import secrets
import time
from uuid import uuid4

import psycopg


def verify(database, handbook):
    if database not in ("webos_qa_lantern_financing_verified01", "webos_qa_retired_business01"):
        raise ValueError("Use the isolated business-project restore")
    checks = []
    with psycopg.connect(dbname=database) as db:
        db.execute("SET LOCAL statement_timeout='40s'")
        epochs = db.execute("SELECT t.epoch,a.epoch FROM webos_files.tree_authority t "
                            "CROSS JOIN webos_files.admission_authority a").fetchone()
        db.execute("INSERT INTO webos_files.released_app VALUES('workspace-wiki')")
        db.execute("INSERT INTO webos_teams.registered_access VALUES(true)")

        def one(statement, *args):
            return db.execute(statement, args).fetchone()[0]

        def check(label, result):
            assert result, label
            checks.append(label)

        def deny(label, operation):
            deny_with_state(label, "42501", operation)

        def deny_with_state(label, state, operation):
            try:
                with db.transaction():
                    operation()
            except psycopg.Error as failure:
                assert failure.sqlstate == state, (label, failure)
                checks.append(label)
            else:
                raise AssertionError(label)

        def account():
            subject, session = "user:" + str(uuid4()), str(uuid4())
            x, y = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            db.execute("INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,%s,1)",
                       (subject, "qaexpire" + uuid4().hex[:16], "synthetic-unusable-hash"))
            db.execute("INSERT INTO webos_identity.registered_session VALUES(%s,%s,%s,0,%s,%s,%s)",
                       (secrets.token_urlsafe(32), session, subject, int(time.time()) + 600, x, y))
            return subject, session, x, y, *map(str, epochs)

        @contextmanager
        def signed(actor, ready=True):
            with db.transaction():
                db.execute("SET LOCAL ROLE webos_live_files")
                for key, value in zip(("subject", "session", "key_x", "key_y", "tree_epoch", "admission_epoch"), actor, strict=True):
                    one("SELECT set_config(%s,%s,true)", "webos_files." + key, value)
                assert db.execute("SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user").fetchone() == (False, False)
                if ready and one("SELECT webos_files.open_home()") == "pending":
                    one("SELECT webos_files.finish_tree_home(ARRAY['Documents'])")
                yield
                db.execute("RESET ROLE")

        def sequence_due(subject):
            one("SELECT webos_credit.finish_signup(%s)", subject)
            charge = str(uuid4())
            one("SELECT webos_ledger.reserve_charge(%s,%s,9801,'Synthetic prior service')", charge, subject)
            one("SELECT webos_ledger.finish_charge(%s,%s,'posted')", charge, subject)
            return one("UPDATE webos_credit.account_lifetime SET paid_through="
                       "floor(extract(epoch FROM clock_timestamp()))-60 WHERE subject=%s RETURNING paid_through", subject)

        def process_due(actor, due):
            with db.transaction():
                db.execute("SET LOCAL ROLE webos_live_renewal")
                outcome = one("SELECT webos_credit.process_due(%s,%s)", actor[0], due)
                db.execute("RESET ROLE")
                return outcome

        def sources():
            return db.execute("SELECT project,permission,catalog FROM webos_teams.document_sources('workspace-wiki')").fetchall()

        app = "workspace-wiki"
        manager, worker, outsider = account(), account(), account()
        business, item, private_item = uuid4(), uuid4(), uuid4()
        name = "Receiving handbook.workspacewiki"
        with signed(manager):
            one("SELECT webos_teams.create_business(%s,'Synthetic receiving team')", business)
            one("SELECT webos_teams.set_worker(%s,%s,true)", business, worker[0])
            catalog = db.execute("SELECT * FROM webos_wiki.save_project(%s,'Catalog handbook',NULL,%s)", (item, handbook)).fetchone()
            private = one("SELECT id FROM webos_wiki.save_project(%s,'Private notes',NULL,%s)", private_item, handbook)
            named = db.execute("SELECT * FROM webos_files.accept_transfer(%s,NULL,%s,%s,NULL)",
                               ([name], handbook, sha256(handbook).hexdigest())).fetchone()
            catalog_scope = one("SELECT webos_teams.share_app_document(%s,%s,%s,%s,%s,'edit')",
                                app, business, item, catalog[2], worker[0])
            named_revision = f"{named[0]}.{named[1]}"
            named_scope = one("SELECT webos_teams.share_document(%s,%s,%s,%s,%s,'read')",
                              app, business, [name], named_revision, worker[0])
        with signed(worker):
            check("Current grant exposes edit and read separately",
                  set(sources()) == {(catalog_scope, "edit", True), (named_scope, "read", False)})
        unrelated_revision = one("SELECT webos_exchange.reference(%s,%s,1)", manager[0], private)
        deny_with_state("The archive cannot point a business project at an unrelated private revision", "23503",
                        lambda: db.execute("INSERT INTO webos_teams.retired_project VALUES(%s,%s,%s,'Wrong item',true)",
                                           (business, catalog_scope, unrelated_revision)))

        due = sequence_due(manager[0])
        db.execute("INSERT INTO webos_management.am_retained VALUES(%s)", (manager[0],))
        check("Retained owner skips retirement and no archive is captured", process_due(manager, due) == "skipped"
              and one("SELECT count(*) FROM webos_teams.retired_project WHERE business=%s", business) == 0)
        db.execute("DELETE FROM webos_management.am_retained WHERE subject=%s", (manager[0],))
        with db.transaction(force_rollback=True):
            db.execute("UPDATE webos_identity.account SET disabled=true WHERE subject=%s", (manager[0],))
            check("Retirement of an already suspended owner cannot publish the team's prior projects",
                  process_due(manager, due) == "retiring"
                  and one("SELECT count(*) FROM webos_teams.retired_project WHERE business=%s", business) == 0)
        with db.transaction(force_rollback=True):
            db.execute("UPDATE webos_files.home_permission SET allowed=false WHERE subject=%s AND operation='read'", (manager[0],))
            check("Retirement cannot bypass a pre-existing Files read restriction",
                  process_due(manager, due) == "retiring"
                  and one("SELECT count(*) FROM webos_teams.retired_project WHERE business=%s", business) == 0)
        check("Exhausted owner retires once and the repeat is skipped",
              process_due(manager, due) == "retiring" and process_due(manager, due) == "skipped")
        rows = db.execute("SELECT id,ordinal,digest FROM webos_teams.retired_project_entry WHERE business=%s", (business,)).fetchall()
        check("Only the two bound business revisions are archived with accepted hashes",
              set(rows) == {(item, 1, catalog[3]), (named[0], named[1], named[2])} and all(r[0] != private for r in rows))
        deny_with_state("The archive cannot be moved to a different accepted edition", "23514",
                        lambda: db.execute("UPDATE webos_teams.retired_project SET revision=%s WHERE (business,project)=(%s,%s)",
                                           (unrelated_revision, business, catalog_scope)))
        with signed(manager, ready=False):
            deny("Retired owner cannot reopen their private project",
                 lambda: one("SELECT body FROM webos_wiki.open_project(%s,NULL)", private))
        with signed(outsider):
            check("Ordinary outsider sees no archived business projects", sources() == [])
            deny("A guessed archived project ID grants no right to copy it",
                 lambda: one("SELECT webos_teams.take_app_document(%s,%s,%s,'Guess',%s)", app, business, catalog_scope, uuid4()))

        # Mimic removal of the two owner-facing locations. The runtime role
        # can still read only the exact edition authorized by its team grant.
        db.execute("DELETE FROM webos_files.location WHERE (subject,id)=(%s,%s)", (manager[0], named[0]))
        db.execute("DELETE FROM webos_files.app_project WHERE (subject,id)=(%s,%s)", (manager[0], item))
        with signed(worker):
            check("Both archived entries are read-only after removing the owner's locations",
                  set(sources()) == {(catalog_scope, "read", True), (named_scope, "read", False)})
            copied = one("SELECT webos_teams.take_app_document(%s,%s,%s,'Accepted archived copy',%s)",
                         app, business, catalog_scope, uuid4())
            generated = one("SELECT body FROM webos_wiki.open_project(%s,NULL)", copied)
            check("Catalog copy regenerates the exact accepted digest", sha256(generated).hexdigest() == catalog[3])
            named_copy = "Accepted archive.workspacewiki"
            copied_item = one("SELECT webos_teams.take_document(%s,%s,%s,%s,%s)", app, business, named_scope, named_copy, uuid4())
            from_files = one("SELECT webos_files.open_generated(%s,%s,1)", [named_copy], copied_item)
            check("Named copy regenerates the exact accepted digest", sha256(from_files).hexdigest() == named[2])
            deny("Prior edit grant cannot submit to an archived project",
                 lambda: one("SELECT webos_teams.submit_app_document(%s,%s,%s,%s,%s,%s)",
                             app, business, catalog_scope, copied, f"{copied}.1", catalog[2]))
            deny("Files runtime cannot read the archive table directly",
                 lambda: one("SELECT count(*) FROM webos_teams.retired_project"))
            deny("Files runtime cannot execute an internal unprojected read",
                 lambda: one("SELECT webos_teams.archived_project_read(%s,%s,%s,'workspace-wiki.read-project')",
                             business, catalog_scope, app))
        db.execute("DELETE FROM webos_teams.member WHERE (business,subject)=(%s,%s)", (business, worker[0]))
        with signed(worker):
            check("Membership revocation removes the archived listing and preserves the worker's private copy",
                  sources() == [] and one("SELECT body FROM webos_wiki.open_project(%s,NULL)", copied) == generated)
            deny("Revoked worker cannot copy the original again",
                 lambda: one("SELECT webos_teams.take_app_document(%s,%s,%s,'Revoked',%s)", app, business, catalog_scope, uuid4()))
        db.rollback()
    print(json.dumps({"count": len(checks), "checks": checks}), flush=True)
