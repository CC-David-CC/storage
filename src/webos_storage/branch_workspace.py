"""Signed project publications and order receipts for company branches."""
import base64
import re
from uuid import UUID

from .policy import Denied, exact, integer


APPS = ('accounting', 'property-management', 'field-service')
OPERATIONS = {
    'locations': ('app',),
    'editions': ('business', 'scope', 'app', 'before'),
    'orders': ('business', 'scope', 'before'),
    'publish': ('business', 'scope', 'app', 'reference', 'project', 'revision', 'nativeBranch', 'previous'),
    'read': ('business', 'scope', 'app', 'edition'),
    'accept-order': ('business', 'scope', 'reference', 'edition', 'job'),
}


def uuid_field(value):
    try:
        if isinstance(value, str) and str(UUID(value)) == value:
            return value
    except ValueError:
        pass
    raise Denied('Choose a valid branch or project reference.')


def dispatch(store, principal, request):
    operation = request.get('operation')
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise Denied('Choose a branch workspace operation.')
    exact(request, ('resource', 'operation', *OPERATIONS[operation]))
    if request['resource'] != 'branch-workspace':
        raise Denied('Use the branch workspace.')
    app = request.get('app')
    if 'app' in request and app not in APPS:
        raise Denied('Choose an app supported by branch workspaces.')
    if operation == 'locations':
        with store.tree(principal) as db:
            locations, = db.execute('SELECT webos_files.branch_locations(%s)', (app,)).fetchone()
        return {'branches': locations}

    business, scope = (uuid_field(request[key]) for key in ('business', 'scope'))
    if operation in ('editions', 'orders'):
        before = request['before']
        if before is not None:
            integer(before, 1, (2**53)-1)
        with store.tree(principal) as db:
            if operation == 'editions':
                editions, = db.execute('SELECT webos_files.branch_editions(%s,%s,%s,%s)',
                                       (business, scope, app, before)).fetchone()
                return {'editions': editions}
            orders, = db.execute('SELECT webos_files.branch_orders(%s,%s,%s)', (business, scope, before)).fetchone()
            return {'orders': orders}

    if operation == 'read':
        edition = uuid_field(request['edition'])
        with store.tree(principal) as db:
            receipt, body = db.execute('SELECT * FROM webos_files.read_branch_edition(%s,%s,%s,%s)',
                                       (business, scope, app, edition)).fetchone()
        return {**receipt, 'data': base64.b64encode(body).decode('ascii')}

    reference = uuid_field(request['reference'])
    if operation == 'publish':
        project = uuid_field(request['project'])
        previous = request['previous'] if request['previous'] is None else uuid_field(request['previous'])
        revision, branch = request['revision'], request['nativeBranch']
        if not isinstance(revision, str) or not re.fullmatch(re.escape(project)+r'\.[1-9][0-9]{0,18}', revision):
            raise Denied('Choose a saved project revision.')
        if (not isinstance(branch, str) or not re.fullmatch(r'[A-Za-z0-9_-]{0,64}', branch) or
                bool(branch) != (app == 'field-service')):
            raise Denied('Choose the native Field Service branch to publish.')
        with store.mutation(principal) as db:
            receipt, = db.execute('SELECT webos_files.publish_branch(%s,%s,%s,%s,%s,%s,%s,%s)',
                                  (business, scope, app, reference, project, revision, branch, previous)).fetchone()
        return receipt

    edition, job = uuid_field(request['edition']), request['job']
    if not isinstance(job, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', job):
        raise Denied('Choose a job from the published Field Service branch.')
    with store.mutation(principal) as db:
        receipt, = db.execute('SELECT webos_files.accept_branch_order(%s,%s,%s,%s,%s)',
                              (business, scope, reference, edition, job)).fetchone()
    return receipt
