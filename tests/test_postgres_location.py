from contextlib import nullcontext
from unittest import TestCase
from unittest.mock import Mock

from webos_storage.postgres_tree import PostgresTreeStore


class LocationRevisionTests(TestCase):
    def test_versioned_database_receives_the_selected_revision_for_rename_and_delete(self):
        store = object.__new__(PostgresTreeStore)
        db = Mock()
        store.mutation = lambda principal: nullcontext(db)
        store.versioned_writes = True
        digest = 'c' * 64
        store.rename(None, 'before', 'Documents/after', previous_sha256=digest, previous_revision='test.1')
        self.assertEqual(db.execute.call_args.args[1], (['before'], digest, ['Documents','after'], 'test.1'))
        store.delete(None, 'Documents/after', previous_sha256=digest, previous_revision='test.1')
        self.assertEqual(db.execute.call_args.args[1], (['Documents','after'], digest, None, 'test.1'))

    def test_earlier_database_checks_selected_revision_before_legacy_rename(self):
        store = object.__new__(PostgresTreeStore)
        db = Mock()
        store.mutation = lambda principal: nullcontext(db)
        store.versioned_writes = False
        digest = 'c' * 64
        store.rename(None, 'one', 'two', previous_sha256=digest, previous_revision='test.1')
        self.assertEqual([call.args[1] for call in db.execute.call_args_list],
                         [(['one'], 'test.1', 'rename'), (['one'], digest, ['two'])])
