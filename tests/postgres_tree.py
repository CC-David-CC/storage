"""Two independent runtime transactions exercise content isolation, reconstruction and conditional writes."""
from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import json
import re
import sys
from threading import Barrier
import uuid

import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

db_name=sys.argv[1]
if not re.fullmatch(r'webos_qa_restore_[0-9]{8}_[a-z0-9]+',db_name):
    raise ValueError('Dedicated Files rehearsal database required')
def digest(data):
    return hashlib.sha256(data).hexdigest()

def as_b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def fixture(operator):
    sid=uuid.uuid4()
    subject='user:'+str(uuid.uuid4())
    public=ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    x,y=(as_b64(n.to_bytes(32,'big')) for n in (public.x,public.y))
    operator.execute("INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,'fixture-unusable',0)",
                     (subject,'qatree'+sid.hex[:18]))
    operator.execute("""INSERT INTO webos_identity.registered_session(token_digest,sid,subject,account_generation,deadline,key_x,key_y)
                VALUES(%s,%s,%s,0,extract(epoch FROM now())::bigint+1200,%s,%s)""", (as_b64(hashlib.sha256(sid.bytes).digest()),sid,subject,x,y))
    return subject,str(sid),x,y

def connect(actor, bind=True):
    conn=psycopg.connect(dbname=db_name)
    conn.execute('SET LOCAL ROLE webos_qa_files')
    conn.execute("""SELECT set_config('webos_files.subject',%s,true),set_config('webos_files.session',%s,true),
                set_config('webos_files.key_x',%s,true),set_config('webos_files.key_y',%s,true)""",actor)
    if bind:
        conn.execute("SELECT set_config('webos_files.tree_epoch',epoch::text,true) FROM webos_files.tree_authority")
    return conn

def accept(conn,names,before,data,claim=None):
    return conn.execute('SELECT * FROM webos_files.accept_file(%s,%s,%s,%s)',(names,before,data,claim or digest(data))).fetchone()

def refused(conn, state, sql, args=()):
    try:
        with conn.transaction():
            conn.execute(sql,args)
    except psycopg.Error as error:
        assert error.sqlstate==state,(error.sqlstate,state)
    else:
        raise AssertionError('Expected '+state)

with psycopg.connect(dbname=db_name) as operator:
    owner,other=fixture(operator),fixture(operator)
for actor in (owner,other):
    with connect(actor) as conn:
        assert conn.execute('SELECT webos_files.open_home()').fetchone()==('pending',)
        conn.execute("SELECT webos_files.finish_tree_home(ARRAY['Documents'])")
        assert conn.execute("SELECT row_security_active('webos_files.revision'),row_security_active('webos_files.location')").fetchone()==(True,True)
with connect(owner,False) as old:
    refused(old,'42501','SELECT webos_files.open_home()')

names=['Documents','Lease','Ågreement.pdf']
binary=b'%PDF-1.4\r\n% Fictional QA\x00\xff\r\n%%EOF'
with connect(owner) as one:
    one.execute('SELECT webos_files.make_directory(%s)',(names[:2],))
    f,seq,sha,length=accept(one,names,None,binary)
    assert (seq,sha,length)==(1,digest(binary),len(binary))
    assert one.execute('SELECT webos_files.read_piece(%s,%s,1,0,1048576)',(names,f)).fetchone()==(binary,)
    refused(one,'22023','SELECT webos_files.accept_file(%s,%s,%s,%s)',(names,sha,b'x',digest(b'y')))
    assert accept(one,['Empty.txt'],None,b'')[3]==0
with connect(other) as two:
    assert two.execute('SELECT count(*) FROM webos_files.revision WHERE id=%s',(f,)).fetchone()==(0,)
    refused(two,'42501','SELECT bytes FROM webos_files.content WHERE digest=%s',(sha,))
    refused(two,'WF409','SELECT webos_files.read_piece(%s,%s,1,0,10)',(['Documents','known.pdf'],f))
    two.execute('SELECT webos_files.make_directory(%s)',(names[:2],))
    assert accept(two,names,None,b'Other owner')[0]!=f

# Both writers begin with the same accepted digest. One wins under the SQL lock.
barrier=Barrier(2)
def compete(value):
    with connect(owner) as conn:
        assert conn.execute('SELECT digest FROM webos_files.file_info(%s)',(names,)).fetchone()==(sha,)
        barrier.wait(timeout=10)
        try: row=accept(conn,names,sha,value)
        except psycopg.Error as error:
            assert error.sqlstate=='WF409'
            conn.rollback()
            return None
        return row[2]
with ThreadPoolExecutor(max_workers=2) as pool:
    winners=[v for v in pool.map(compete,[b'Edition one',b'Edition two']) if v]
assert len(winners)==1
winner=winners[0]
with connect(owner) as one:
    # A server-side transaction aborts after writing a candidate, before acknowledgement.
    try:
        with one.transaction():
            assert accept(one,names,winner,b'interrupted')[1]==3
            raise InterruptedError()
    except InterruptedError:
        pass
    assert one.execute('SELECT ordinal,digest FROM webos_files.file_info(%s)',(names,)).fetchone()==(2,winner)
    one.execute('SELECT webos_files.change_location(%s,%s,%s)',(names,winner,['Documents','Final.pdf']))
    refused(one,'WF404','SELECT * FROM webos_files.file_info(%s)',(names,))
    assert one.execute('SELECT id,ordinal FROM webos_files.file_info(%s)',(['Documents','Final.pdf'],)).fetchone()==(f,2)
    refused(one,'23505','SELECT webos_files.change_location(%s,%s,%s)',(['Documents','Final.pdf'],winner,['Empty.txt']))
    refused(one,'23503','SELECT webos_files.change_location(%s,NULL,NULL)',(['Documents'],))
    one.execute('SELECT webos_files.change_location(%s,%s,NULL)',(['Documents','Final.pdf'],winner))
    assert accept(one,['Documents','Final.pdf'],None,b'Reused path')[0]!=f
# A repeated digest and a reused name each require the separately accepted revision.
condition = 'SELECT webos_files.require_revision(%s,%s,%s)'
path = ['Revision fixture.pdf']
with connect(owner) as one:
    first = accept(one,path,None,b'Original')
    second = accept(one,path,first[2],b'Changed')
    third = accept(one,path,second[2],b'Original')
    token = lambda row: f'{row[0]}.{row[1]}'
    assert first[0] == third[0] and first[2] == third[2] and third[1] == 3
    for op in ('replace','rename','delete'):
        refused(one,'WF409',condition,(path,token(first),op))
        one.execute(condition,(path,token(third),op))
    assert accept(one,path,third[2],b'Original') == third
    one.execute('SELECT webos_files.change_location(%s,%s,NULL)',(path,third[2]))
    recreated = accept(one,path,None,b'Original')
    assert recreated[0] != first[0] and recreated[1] == 1
    refused(one,'WF409',condition,(path,token(first),'replace'))
    one.execute(condition,(path,token(recreated),'replace'))
with connect(other) as two:
    accept(two,path,None,b'Original')
    refused(two,'WF409',condition,(path,token(recreated),'replace'))
with psycopg.connect(dbname=db_name) as audit:
    assert audit.execute('SELECT ordinal,digest,actor FROM webos_files.revision WHERE subject=%s AND id=%s ORDER BY ordinal',(owner[0],f)).fetchall()==[(1,sha,owner[0]),(2,winner,owner[0])]
    assert audit.execute('SELECT bytes FROM webos_files.content WHERE digest=%s',(sha,)).fetchone()==(binary,)
    assert audit.execute('SELECT count(*) FROM webos_files.content WHERE digest=%s',(digest(b'interrupted'),)).fetchone()==(0,)
    audit.execute('DELETE FROM webos_identity.registered_session WHERE sid IN (%s,%s)',(owner[1],other[1]))
print(json.dumps({'twoOwnerIsolation':True,'opaquePdfAndEmptyBytes':True,'concurrentWinners':len(winners),
    'precommitFailureRolledBack':True,'renameRetainedIdentity':True,'deleteAndRecreateNewIdentity':True,
    'returnedBytesRequireNewOrdinal':True,'recreatedFileRequiresNewId':True,'foreignRevisionRefused':True,
    'originalEvidenceRetained':True,'wrongDigestAndOldGatewayRefused':True}))
