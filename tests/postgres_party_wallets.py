"""Party settlement and appointment regressions in a funded, migrated rehearsal. Roll back all fixtures."""
import argparse
from datetime import date, timedelta
import secrets
import time
from uuid import uuid4

import psycopg
from psycopg.types.json import Jsonb


def verify(service):
    with psycopg.connect(service=service) as db, db.transaction(force_rollback=True):
        def one(query,*params):
            return db.execute(query,params).fetchone()[0]

        def identity(subject=None):
            if subject is None:
                subject='user:'+str(uuid4())
                name='qawallet'+uuid4().hex[:12]
                db.execute('INSERT INTO webos_identity.account(subject,username,password_hash,created) VALUES(%s,%s,%s,1)',
                           (subject,name,'test fixture',))
            else:
                name=one('SELECT username FROM webos_identity.account WHERE subject=%s',subject)
            session=uuid4()
            db.execute('INSERT INTO webos_identity.registered_session VALUES(%s,%s,%s,0,%s,%s,%s)',
                       (secrets.token_urlsafe(32),session,subject,int(time.time())+600,secrets.token_urlsafe(32),secrets.token_urlsafe(32)))
            return subject,session,name

        def change(actor,b,action,reference=None,**fields):
            return one('SELECT webos_business.change(%s,%s,%s,%s,%s)',*actor[:2],b,reference or uuid4(),Jsonb(dict(action=action,**fields)))

        def wallet(actor,operation,enabled=True,**fields):
            return one('SELECT webos_business.wallet_command(%s,%s,%s,%s)',*actor[:2],
                       Jsonb(dict(resource='ledger',operation=operation,**fields)),enabled)

        def personal(actor,operation,**fields):
            return one('SELECT webos_ledger.account_command(%s,%s,%s,true)',*actor[:2],
                       Jsonb(dict(resource='ledger',operation=operation,**fields)))

        def refused(code,fn):
            try:
                with db.transaction():
                    fn()
            except psycopg.Error as error:
                assert code==error.sqlstate,(code,error.sqlstate,error.diag.message_primary)
            else:
                raise AssertionError('Expected refusal '+code)

        def appointment(b,owner,signer,duty):
            offered=change(owner,b,'invite',kind='appointment',recipient=signer[2],scope=str(b),assignment=duty)
            change(signer,b,'answer',invitation=offered['reference'],accept=True)

        db.execute('INSERT INTO webos_teams.registered_access VALUES(true) ON CONFLICT DO NOTHING')
        db.execute("SELECT set_config('webos_credit.quoted_offer',coalesce(webos_credit.public_offer()->>'id',''),true)")
        operator=identity(one('SELECT operator FROM webos_ledger.treasury'))
        owner,signer,payee,bookkeeper,outsider=(identity() for i in range(5))
        town,company=uuid4(),uuid4()
        change(owner,town,'create',town,name='Town repair fund')
        change(owner,company,'create',company,name='Other trading company')
        appointment(town,owner,signer,'pay');appointment(town,owner,bookkeeper,'bookkeep')
        assert not wallet(outsider,'party-wallets')['wallets']
        refused('42501',lambda:wallet(outsider,'party-statement',business=str(town)))
        first=wallet(owner,'party-statement',business=str(town))
        assert first['transferable']==first['trial']==first['held']=='0' and first['isOwner']
        slot,=first['payers']
        mandate=dict(business=str(town),person=signer[0],since=slot['from'],previous=None,expires=(date.today()+timedelta(days=7)).isoformat())
        refused('42501',lambda:wallet(bookkeeper,'party-set-mandate',**mandate,reference=str(uuid4()),limit='15000'))
        grant=personal(operator,'grant',target=owner[0],amount='50000',reference=str(uuid4()))
        assert grant['status']=='posted'
        funding=dict(business=None,target='party:'+str(town),amount='30000',purpose='Fund this town repair')
        fund_quote=wallet(owner,'party-quote',**funding)
        assert fund_quote['totalDebit']=='40000'
        deposit=wallet(owner,'party-pay',**funding,fee='10000',mandate=None,reference=str(uuid4()))
        assert deposit['sender']==owner[0] and deposit['authorizedBy']==owner[0]
        invoice=dict(business=str(town),target=payee[0],amount='5000',purpose='Repair invoice 80 EUR')
        refused('42501',lambda:wallet(signer,'party-quote',**invoice))
        refused('42501',lambda:wallet(bookkeeper,'party-quote',**invoice))
        narrow=str(uuid4());authority=str(uuid4())
        wallet(owner,'party-set-mandate',**mandate,reference=narrow,limit='14999')
        q=wallet(signer,'party-quote',**invoice)
        assert q['mandate']==narrow and q['reason'] and q['available']=='30000'
        refused('WB409',lambda:wallet(signer,'party-pay',**invoice,fee='10000',mandate=narrow,reference=str(uuid4())))
        new=dict(mandate,previous=narrow,reference=authority,limit='15000')
        authorized=wallet(owner,'party-set-mandate',**new);assert wallet(owner,'party-set-mandate',**new)==authorized
        refused('WB409',lambda:wallet(owner,'party-set-mandate',**dict(new,reference=str(uuid4()))))
        q=wallet(signer,'party-quote',**invoice);assert q['reason'] is None and q['mandate']==authority
        payment=dict(invoice,fee='10000',mandate=authority,reference=str(uuid4()))
        refused('WB409',lambda:wallet(signer,'party-pay',**dict(payment,fee='9999')))
        refused('WB409',lambda:wallet(signer,'party-pay',**dict(payment,mandate=narrow)))
        refused('42501',lambda:wallet(signer,'party-pay',False,**payment))
        before=personal(operator,'statement',treasury=True)['balance']
        receipt=wallet(signer,'party-pay',**payment)
        assert receipt['status']=='posted' and receipt['authorizedBy']==signer[0] and receipt['totalDebit']=='15000'
        assert wallet(signer,'party-pay',**payment)==wallet(signer,'party-payment-receipt',reference=payment['reference'])==receipt
        assert wallet(outsider,'party-payment-receipt',reference=payment['reference'])=={'status':'unposted'}
        refused('WB409',lambda:wallet(signer,'party-pay',**dict(payment,purpose='Different repair')))
        assert int(personal(operator,'statement',treasury=True)['balance'])==int(before)+10000
        assert personal(payee,'statement')['transferable']=='5000' and personal(signer,'statement')['transferable']=='0'
        current=wallet(bookkeeper,'party-statement',business=str(town))
        assert current['transferable']=='15000' and current['entries'][0]['authorizedBy']==signer[0]
        assert current['entries'][0]['reference']==receipt['reference'] and current['mandates']==[]
        accounting=one('SELECT webos_business.detail(%s,%s,%s)',*bookkeeper[:2],town)['wallet']
        assert (accounting['regular'],accounting['available'],accounting['regularHeld'],accounting['trial'])==('15000','15000','0','0')
        assert wallet(owner,'party-statement',business=str(company))['transferable']=='0'
        assert wallet(signer,'party-quote',**dict(invoice,amount='1'))['reason']
        change(owner,town,'end-appointment',scope=str(town),person=signer[0],assignment='pay')
        refused('42501',lambda:wallet(signer,'party-statement',business=str(town)))
        assert wallet(signer,'party-payment-receipt',False,reference=payment['reference'])==receipt
        appointment(town,owner,signer,'pay')
        refused('42501',lambda:wallet(signer,'party-quote',**invoice))
        historical=wallet(owner,'party-statement',business=str(town))['mandates']
        assert all(not m['active'] for m in historical) and next(m for m in historical if m['id']==authority)['debited']=='15000'
        # Force the ledger's deferred conservation checks before the fixture rolls back.
        db.execute('SET CONSTRAINTS ALL IMMEDIATE')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('service')
    verify(parser.parse_args().service)
    print('Verified party funding, full-debit limits, payer identity, retry, independent statements and reappointment.')
