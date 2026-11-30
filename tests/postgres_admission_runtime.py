"""Verify grant consumption and quota serialization using independent SQL connections."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import json
import secrets
from threading import Barrier
import time
import uuid

import psycopg
from cryptography.hazmat.primitives.asymmetric import ec

DATABASE='webos_qa_restore_20261130_runtimefixture01'
def opaque():
    return secrets.token_urlsafe(32)

def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def fixture(db):
    sid=uuid.uuid4()
    sub='user:'+str(uuid.uuid4())
    point=ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    x,y=(b64(i.to_bytes(32,'big')) for i in (point.x,point.y))
    db.execute("INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,'fixture-unusable',0)",
               (sub,'qaflow'+sid.hex[:18]))
    db.execute("""INSERT INTO webos_identity.registered_session(token_digest,sid,subject,account_generation,deadline,key_x,key_y)
        VALUES(%s,%s,%s,0,%s,%s,%s)""",(opaque(),sid,sub,int(time.time())+1200,x,y))
    key=json.dumps({'crv':'P-256','kty':'EC','x':x,'y':y},separators=(',',':')).encode()
    return (sub,str(sid),x,y),b64(hashlib.sha256(key).digest())

with psycopg.connect(dbname=DATABASE) as db:
    db.execute('TRUNCATE webos_files.gateway_challenge,webos_files.spent_grant,webos_files.transfer_day,webos_files.transfer_usage,webos_files.active_transfer,webos_files.transfer_session')
    db.execute('UPDATE webos_files.admission_limits SET owner_slots=2,shared_slots=3,owner_bytes=1000,shared_bytes=1400,per_use=900,challenge_capacity=12')
    owner,owner_thumb=fixture(db)
    other,other_thumb=fixture(db)
    tree,epoch=db.execute('SELECT t.epoch::text,a.epoch::text FROM webos_files.tree_authority t CROSS JOIN webos_files.admission_authority a').fetchone()

@contextmanager
def runtime(actor,active=True):
    with psycopg.connect(dbname=DATABASE) as conn:
        conn.execute('SET LOCAL ROLE webos_qa_files')
        for name,value in zip(('subject','session','key_x','key_y','tree_epoch'),(*actor,tree),strict=True):
            conn.execute('SELECT set_config(%s,%s,true)',('webos_files.'+name,value))
        if active:
            conn.execute("SELECT set_config('webos_files.admission_epoch',%s,true)",(epoch,))
        yield conn

def run(actor, sql, args, *, active=True):
    with runtime(actor,active) as db:
        return db.execute(sql,args).fetchone()[0]

def refused(state, actor, sql, args, *, active=True):
    try:
        run(actor,sql,args,active=active)
    except psycopg.Error as error:
        assert error.sqlstate==state,(error.sqlstate,state)
    else:
        raise AssertionError('Expected '+state)

issue='SELECT webos_files.issue_challenge(%s,%s,%s)'
spend='SELECT webos_files.spend_grant(%s,%s,%s,%s,%s)'
begin='SELECT webos_files.begin_transfer(%s,%s,%s)'
extend='SELECT webos_files.extend_transfer(%s,%s)'
finish='SELECT webos_files.finish_transfer(%s)'
def race(actor,sql,choices,conflict):
    ready=Barrier(len(choices))
    def contender(args):
        try:
            with runtime(actor) as db:
                ready.wait(timeout=10)
                db.execute(sql,args)
            return True
        except psycopg.Error as error:
            assert error.sqlstate==conflict,error.sqlstate
            return False
    with ThreadPoolExecutor(max_workers=len(choices)) as pool:
        return list(pool.map(contender,choices))

refused('42501',owner,issue,(opaque(),owner_thumb,opaque()),active=False)
refused('42501',owner,'SELECT webos_files.open_home()',(),active=False)
nonce,body,grant=opaque(),opaque(),opaque()
end=int(time.time())+30
run(owner,issue,(nonce,owner_thumb,body))
refused('42501',other,spend,(nonce,body,grant,end,end))
refused('42501',owner,spend,(nonce,opaque(),grant,end,end))
params=(nonce,body,grant,end,end)
assert sum(race(owner,spend,[params,params],'42501'))==1
next_nonce=opaque()
run(owner,issue,(next_nonce,owner_thumb,body))
refused('42501',owner,spend,(next_nonce,body,grant,end,end))
run(owner,spend,(next_nonce,body,opaque(),end,end))
for _ in range(8):
    run(owner,issue,(opaque(),owner_thumb,body))
refused('42501',owner,issue,(opaque(),owner_thumb,body))
for _ in range(4):
    run(other,issue,(opaque(),other_thumb,body))
refused('42501',other,issue,(opaque(),other_thumb,body))
with psycopg.connect(dbname=DATABASE) as db:
    db.execute('UPDATE webos_files.gateway_challenge SET expires=0')
run(owner,issue,(opaque(),owner_thumb,body))

deadline=int(time.time())+300
slots=[opaque() for _ in range(3)]
winners=race(owner,begin,[(ticket,200,deadline) for ticket in slots],'WF429')
assert sum(winners)==2
accepted=[slot for slot,won in zip(slots,winners) if won]
other_slot=opaque()
run(other,begin,(other_slot,200,deadline))
refused('WF429',other,begin,(opaque(),100,deadline))
refused('42501',other,extend,(accepted[0],1))
run(other,finish,(accepted[0],))
run(owner,extend,(accepted[0],600))
refused('WF429',owner,extend,(accepted[1],1))
run(other,extend,(other_slot,200))
refused('WF429',other,extend,(other_slot,1))
refused('42501',owner,extend,(accepted[0],101))
with psycopg.connect(dbname=DATABASE) as db:
    db.execute('DELETE FROM webos_identity.registered_session WHERE sid=%s',(owner[1],))
refused('42501',owner,extend,(accepted[0],0))
for ticket in accepted:
    run(owner,finish,(ticket,))
run(owner,finish,(accepted[0],))
with psycopg.connect(dbname=DATABASE) as db:
    db.execute('UPDATE webos_files.active_transfer SET expires=0 WHERE id=%s',(other_slot,))
refused('42501',other,extend,(other_slot,0))
run(other,begin,(opaque(),0,deadline))
with psycopg.connect(dbname=DATABASE) as db:
    assert db.execute("SELECT bytes FROM webos_files.gateway_usage_export WHERE subject='*'").fetchone()==(1400,)
    assert db.execute('SELECT count(*) FROM webos_files.active_transfer').fetchone()==(1,)
    assert db.execute('SELECT count(*) FROM webos_files.transfer_session').fetchone()==(1,)
    assert db.execute('SELECT count(*) FROM webos_files.spent_grant').fetchone()==(2,)
print(json.dumps({'grantRaceWinners':1,'quotaRaceWinners':2,'serverVerifiedKey':True,'challengeLimitsAndExpiry':True,
    'globalAndOwnerSlots':True,'globalAndOwnerBytes':True,'revocationAndExpiry':True,
    'mismatchedEpochRefused':True,'cleanupAfterLogout':True,'chargedAfterFinish':1400}))
