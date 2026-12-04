"""Run against a migrated rehearsal database with a funded Ledger. The transaction rolls back."""
import argparse
import secrets
import time
from uuid import uuid4

import psycopg
from psycopg.types.json import Jsonb


def verify(service):
    with psycopg.connect(service=service) as db, db.transaction(force_rollback=True):
        def one(statement, *args):
            return db.execute(statement, args).fetchone()[0]

        def person():
            subject, session = 'user:' + str(uuid4()), uuid4()
            name = 'qabooks' + uuid4().hex[:12]
            db.execute('INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,%s,1)',
                       (subject, name, 'unusable fixture hash'))
            db.execute('INSERT INTO webos_identity.registered_session VALUES(%s,%s,%s,0,%s,%s,%s)',
                       (secrets.token_urlsafe(32), session, subject, int(time.time())+600,
                        secrets.token_urlsafe(32), secrets.token_urlsafe(32)))
            return subject, session, name

        def change(actor, business, details, request=None):
            return one('SELECT webos_business.change(%s,%s,%s,%s,%s)', *actor[:2], business, request or uuid4(), Jsonb(details))

        def refused(state, action):
            try:
                with db.transaction():
                    action()
            except psycopg.Error as error:
                assert error.sqlstate == state, (error.sqlstate, state, error.diag.message_primary)
            else:
                raise AssertionError('Expected refusal ' + state)

        def detail(actor, business):
            return one('SELECT webos_business.detail(%s,%s,%s)', *actor[:2], business)

        db.execute('INSERT INTO webos_teams.registered_access VALUES(true) ON CONFLICT DO NOTHING')
        db.execute("SELECT set_config('webos_credit.quoted_offer',coalesce(webos_credit.public_offer()->>'id',''),true)")
        owner, steward, outsider = person(), person(), person()
        one('SELECT webos_credit.finish_signup(%s)', steward[0])
        business, other, north, south = (uuid4() for _ in range(4))
        change(owner, business, {'action':'create','name':'District supplier'}, business)
        change(outsider, other, {'action':'create','name':'Neighboring firm'}, other)
        for scope, name in ((north,'North branch'),(south,'South counter')):
            change(owner,business,{'action':'branch','name':name},scope)
        for scope, duty in ((north,'manage'),(south,'work'),(business,'bookkeep')):
            invitation=change(owner,business,{'action':'invite','recipient':steward[2],'kind':'appointment',
                                              'scope':str(scope),'assignment':duty})
            change(steward,business,{'action':'answer','invitation':invitation['reference'],'accept':True})
        assert not one('SELECT EXISTS(SELECT FROM webos_teams.member WHERE business=%s AND subject=%s)',business,steward[0])
        refused('42501',lambda: detail(steward,other))
        refused('42501',lambda: change(steward,business,{'action':'invite','recipient':outsider[2],'kind':'appointment',
                                                          'scope':str(south),'assignment':'manage'}))
        quote=one('SELECT webos_business.opening_quote(%s,%s,%s,%s)',*steward[:2],business,steward[0])
        assert quote['price']=='1' and quote['funding']=='trial'
        refused('42501',lambda: one('SELECT webos_business.opening_quote(%s,%s,%s,%s)',
                                    *steward[:2],business,'party:'+str(business)))
        draft={'action':'open-book','currency':'EUR','calendar':'Gregorian','effective':'2026-12-01',
               'payer':steward[0],'price':'1','funding':'trial','lines':[
                   {'account':'Cash','amount':'125.50'},{'account':'Equity','amount':'-125.49'}]}
        refused('WB422',lambda: change(steward,business,draft))
        ref=uuid4()
        draft['lines'][1]['amount']='-125.50'
        first=change(steward,business,draft,ref)
        assert change(steward,business,draft,ref)==first
        refused('WB409',lambda: change(steward,business,{**draft,'currency':'USD'},ref))
        posted=detail(owner,business)['statement']
        assert posted['enteredName']==steward[2] and posted['charge']['payerName']==steward[2]
        assert posted['charge']['reference'].endswith(str(ref))
        assert db.execute('SELECT m.source,m.destination,m.amount FROM webos_ledger.movements m '
                          'JOIN webos_ledger.operations o ON o.seq=m.operation WHERE reference=%s',
                          (posted['charge']['reference'],)).fetchall()==[('trial:'+steward[0],'treasury',1)]
        change(owner,business,{'action':'end-appointment','scope':str(business),'assignment':'bookkeep','person':steward[0]})
        assert detail(steward,business)['statement'] is None
        def affiliate(kind):
            invite = change(owner, business, {'action':'invite', 'recipient':steward[2],
                                               'kind':'affiliation', 'assignment':kind})
            change(steward, business, {'action':'answer', 'invitation':invite['reference'], 'accept':True})

        def end(actor, request, details):
            return one('SELECT webos_business.end_affiliation(%s,%s,%s,%s,%s)',
                       *actor[:2], business, request, Jsonb(details))

        for kind in ('customer', 'supplier'):
            affiliate(kind)
        memberships = detail(steward, business)['affiliations']
        supplier = next(a for a in memberships if a['relationship'] == 'supplier')
        ending = {'action':'end-affiliation', 'relationship':'supplier', 'person':steward[0], 'since':supplier['from']}
        end_ref = uuid4()
        refused('42501', lambda: end(outsider, end_ref, ending))
        receipt = end(owner, end_ref, ending)
        affiliate('supplier')
        assert end(owner, end_ref, ending) == receipt
        refused('WB409', lambda: end(owner, uuid4(), ending))
        periods = detail(steward, business)['affiliations']
        assert sorted(a['relationship'] for a in periods if a['until'] is None) == ['customer', 'supplier']
        ended, = (a for a in periods if a['until'] is not None)
        assert (ended['relationship'], ended['from']) == ('supplier', supplier['from'])
        assert sorted(a['duty'] for a in detail(steward,business)['appointments'] if a['person']==steward[0] and not a['until']) == ['manage','work']
        change(steward,business,{'action':'leave'})
        refused('42501',lambda: detail(steward,business))
        assert detail(owner,business)['statement']==posted
        assert db.execute('SELECT bucket,balance,held FROM webos_ledger.wallets WHERE subject=%s',
                          ('party:'+str(business),)).fetchall()==[('regular',0,0)]


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('service',help='PostgreSQL service for the disposable rehearsal')
    verify(parser.parse_args().service)
    print('Verified scoped appointments, two tenants, a balanced opening, retry, payment and revocation.')
