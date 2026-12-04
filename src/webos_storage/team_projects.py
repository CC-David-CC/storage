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


TEAM_CATALOG_FIELDS = {
    'team-app-grants': ('business','item'), 'team-app-share': ('business','item','revision','worker','permission'),
    'team-app-take': ('business','project','name','requestId'), 'team-app-copy': ('item',),
    'team-app-submit': ('business','project','item','revision','baseRevision'),
}


def set_worker_membership(db, team, worker, active):
    """Apply the enrollment policy of this business and report pending invitations."""
    if db.execute("SELECT to_regprocedure('webos_teams.worker_membership(uuid,text,boolean)') IS NOT NULL").fetchone()[0]:
        state, = db.execute('SELECT webos_teams.worker_membership(%s,%s,%s)', (team, worker, active)).fetchone()
        return {'active': state == 'active', 'invited': state == 'invited'}
    db.execute('SELECT webos_teams.set_worker(%s,%s,%s)', (team, worker, active))
    return {'active': active}


def dispatch_project(store, principal, request, *, app, catalog_projects=False):
    if request.get('resource') != app:
        raise Denied('Expected the owning application')
    op = request['operation']
    is_catalog = op in TEAM_CATALOG_FIELDS
    if is_catalog and not catalog_projects:
        raise Denied('Catalog working copies are unavailable')
    fields = TEAM_CATALOG_FIELDS if is_catalog else TEAM_FIELDS
    exact(request, ['resource','operation',*fields[op]])
    team = _uuid(request['business']) if 'business' in request else None
    project = _uuid(request['project']) if 'project' in request else None
    location = _uuid(request['item']) if 'item' in request else list(parts(request['path'])) if 'path' in request else None
    if 'worker' in request:
        worker = request['worker']
        if not isinstance(worker,str) or not worker.startswith('user:'):
            raise Denied('Expected an immutable WebOS account ID')
        _uuid(worker[5:])
    with store.tree(principal) as db:
        if op in ('team-list','team-create','team-member'):
            query = ('SELECT * FROM webos_teams.document_sources(%s)' if catalog_projects else
                     'SELECT * FROM webos_teams.documents(%s)')
            projects = db.execute(query,(app,)).fetchall()
            if op == 'team-create':
                name = request['name']
                if not isinstance(name,str) or name != name.strip() or not 1 <= len(name) <= 120:
                    raise Denied('Expected a business name')
                db.execute('SELECT webos_teams.create_business(%s,%s)',(team,name))
                return {'business':team}
            if op == 'team-member':
                if type(request['active']) is not bool:
                    raise Denied('Expected a membership state')
                return set_worker_membership(db, team, worker, request['active'])
            businesses = db.execute('SELECT * FROM webos_teams.my_businesses()').fetchall()
            return {'businesses':[{'id':str(k),'name':n,'role':r} for k,n,r in businesses],
                    'projects':[{'business':str(t),'project':str(p),'name':n,'permission':a,
                                 **({'catalog':mode[0]} if mode else {})} for t,p,n,a,*mode in projects]}
        if op in ('team-grants','team-app-grants'):
            query = ('SELECT * FROM webos_teams.app_document_grants(%s,%s,%s)' if is_catalog else
                     'SELECT * FROM webos_teams.document_grants(%s,%s,%s)')
            rows = db.execute(query,(app,team,location)).fetchall()
            return {'grants':[{'worker':w,'permission':p} for w,p in rows]}
        if op in ('team-share','team-app-share'):
            if request['permission'] not in ('read','edit','none'):
                raise Denied('Unknown project permission')
            query = ('SELECT webos_teams.share_app_document(%s,%s,%s,%s,%s,%s)' if is_catalog else
                     'SELECT webos_teams.share_document(%s,%s,%s,%s,%s,%s)')
            value, = db.execute(query,(app,team,location,request['revision'],worker,request['permission'])).fetchone()
            return {'project':str(value) if value else None}
        if op in ('team-take','team-app-take'):
            key = _uuid(request['requestId'])
            if not isinstance(request['name'],str):
                raise Denied('Expected a working copy name')
            query = ('SELECT webos_teams.take_app_document(%s,%s,%s,%s,%s)' if is_catalog else
                     'SELECT webos_teams.take_document(%s,%s,%s,%s,%s)')
            item, = db.execute(query,(app,team,project,request['name'],key)).fetchone()
            return {'item':str(item)}
        if op in ('team-copy','team-app-copy'):
            query = ('SELECT * FROM webos_teams.app_document_copy(%s,%s)' if is_catalog else
                     'SELECT * FROM webos_teams.document_copy(%s,%s)')
            row = db.execute(query,(app,location)).fetchone()
            return {'copy':{'business':str(row[0]),'project':str(row[1]),'baseRevision':row[2],
                            'permission':row[3],'name':row[4]} if row else None}
        query = ('SELECT webos_teams.submit_app_document(%s,%s,%s,%s,%s,%s)' if is_catalog else
                 'SELECT webos_teams.submit_document(%s,%s,%s,%s,%s,%s)')
        accepted, = db.execute(query,(app,team,project,location,request['revision'],request['baseRevision'])).fetchone()
        return {'acceptedRevision':accepted}
