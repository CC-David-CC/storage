"""Use two database connections against a disposable, signed-in Files test account."""
import re
import subprocess
import sys

database, username = sys.argv[1:]
if not re.fullmatch(r'webos_qa_restore_[0-9]{8}_[a-z0-9]+',database) or not re.fullmatch(r'qahome[a-f0-9]{12}',username):
    raise ValueError('A restored database and a disposable Files test login are required')
args=['psql','-XqAt','-v','ON_ERROR_STOP=1','-v','username='+username,'-d',database]
fixture="""
SELECT to_regclass('webos_files.tree_authority') IS NOT NULL AS tree_schema \\gset
\\if :tree_schema
SELECT set_config('webos_files.tree_epoch',epoch::text,true) FROM webos_files.tree_authority \\g /dev/null
\\endif
SELECT s.subject, s.sid::text, s.key_x AS x, s.key_y AS y
  FROM webos_identity.registered_session s JOIN webos_identity.account a USING(subject)
 WHERE a.username=:'username' AND NOT a.disabled AND s.deadline>extract(epoch FROM now())
 ORDER BY s.deadline DESC, s.sid LIMIT 1 \\gset
"""
holder=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
try:
    holder.stdin.write("BEGIN;\n"+fixture+"""
SET LOCAL ROLE webos_qa_files;
SELECT set_config('webos_files.subject',:'subject',true),set_config('webos_files.session',:'sid',true),
       set_config('webos_files.key_x',:'x',true),set_config('webos_files.key_y',:'y',true) \\g /dev/null
SELECT webos_files.permits('create');
""")
    holder.stdin.flush()
    if holder.stdout.readline().strip() != 't':
        raise ValueError('Required owner grant unavailable')
    for relation, predicate in [
        ('webos_identity.account',"subject=:'subject'"),
        ('webos_identity.registered_session',"sid=:'sid'"),
        ('webos_files.home',"subject=:'subject'"),
        ('webos_files.home_permission',"subject=:'subject' AND operation='create'"),
    ]:
        sql=fixture+'\nSELECT 1 FROM '+relation+' WHERE '+predicate+' FOR UPDATE NOWAIT;\n'
        busy=subprocess.run(args,input=sql,text=True,capture_output=True)
        if busy.returncode==0 or 'could not obtain lock' not in busy.stderr:
            raise AssertionError('Expected an in-flight Files operation to hold '+relation)
        print('Concurrent change serialized on',relation)
finally:
    holder.stdin.write('ROLLBACK;\n')
    holder.stdin.close()
    holder.wait(timeout=10)
if holder.returncode:
    raise SystemExit('Failed to close the holding transaction')
final=subprocess.run(args,input=fixture+"\nSELECT 1 FROM webos_files.home_permission WHERE subject=:'subject' AND operation='create' FOR UPDATE NOWAIT;",text=True,capture_output=True,check=True)
assert final.stdout.strip()=='1'
print('Permission row available immediately after the Files transaction')
