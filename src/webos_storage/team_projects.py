"""Working copies for applications that register validated native editions in Storage."""
from uuid import UUID

from .policy import Denied, exact, parts


def _uuid(value):
    try:
        if isinstance(value,str) and str(UUID(value))==value:
            return value
    except ValueError:
        pass
    raise Denied('Expected an immutable identifier')


TEAM_FIELDS = {
    'team-list': (), 'team-create': ('business','name'), 'team-member': ('business','worker','active'),
    'team-grants': ('business','path'), 'team-share': ('business','path','revision','worker','permission'),
    'team-take': ('business','project','name','requestId'), 'team-copy': ('path',),
    'team-submit': ('business','project','path','revision','baseRevision'),
}


def dispatch_project(store, principal, request, *, app):
    if request.get('resource') != app:
        raise Denied('Expected the owning application')
    op = request['operation']
    exact(request, ['resource','operation',*TEAM_FIELDS[op]])
    team = _uuid(request['business']) if 'business' in request else None
    project = _uuid(request['project']) if 'project' in request else None
    path = list(parts(request['path'])) if 'path' in request else None
    if 'worker' in request:
        worker = request['worker']
        if not isinstance(worker,str) or not worker.startswith('user:'):
            raise Denied('Expected an immutable WebOS account ID')
        _uuid(worker[5:])
    with store.tree(principal) as db:
        if op in ('team-list','team-create','team-member'):
            projects = db.execute('SELECT * FROM webos_teams.documents(%s)',(app,)).fetchall()
            if op == 'team-create':
                name = request['name']
                if not isinstance(name,str) or name != name.strip() or not 1 <= len(name) <= 120:
                    raise Denied('Expected a business name')
                db.execute('SELECT webos_teams.create_business(%s,%s)',(team,name))
                return {'business':team}
            if op == 'team-member':
                if type(request['active']) is not bool:
                    raise Denied('Expected a membership state')
                db.execute('SELECT webos_teams.set_worker(%s,%s,%s)',(team,worker,request['active']))
                return {'active':request['active']}
            businesses = db.execute('SELECT * FROM webos_teams.my_businesses()').fetchall()
            return {'businesses':[{'id':str(k),'name':n,'role':r} for k,n,r in businesses],
                    'projects':[{'business':str(t),'project':str(p),'name':n,'permission':a} for t,p,n,a in projects]}
        if op == 'team-grants':
            rows = db.execute('SELECT * FROM webos_teams.document_grants(%s,%s,%s)',(app,team,path)).fetchall()
            return {'grants':[{'worker':w,'permission':p} for w,p in rows]}
        if op == 'team-share':
            if request['permission'] not in ('read','edit','none'):
                raise Denied('Unknown project permission')
            value, = db.execute('SELECT webos_teams.share_document(%s,%s,%s,%s,%s,%s)',
                (app,team,path,request['revision'],worker,request['permission'])).fetchone()
            return {'project':str(value) if value else None}
        if op == 'team-take':
            key = _uuid(request['requestId'])
            if not isinstance(request['name'],str):
                raise Denied('Expected a working copy filename')
            item, = db.execute('SELECT webos_teams.take_document(%s,%s,%s,%s,%s)',(app,team,project,request['name'],key)).fetchone()
            return {'item':str(item)}
        if op == 'team-copy':
            row = db.execute('SELECT * FROM webos_teams.document_copy(%s,%s)',(app,path)).fetchone()
            return {'copy':{'business':str(row[0]),'project':str(row[1]),'baseRevision':row[2],
                            'permission':row[3],'name':row[4]} if row else None}
        accepted, = db.execute('SELECT webos_teams.submit_document(%s,%s,%s,%s,%s,%s)',
            (app,team,project,path,request['revision'],request['baseRevision'])).fetchone()
        return {'acceptedRevision':accepted}
