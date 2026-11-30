import io
import json
import unittest
from webos_storage.json_wire import emit_json


def render(model, original):
    stream = io.BytesIO()
    emit_json(model, original, stream.write)
    return stream.getvalue()


class JsonWireTests(unittest.TestCase):
    def test_exact_original_spelling_including_nested_order_and_large_integers(self):
        original = b' \r\n{ "z": [3e2, -0, 1234567890123456789, "a\\u00E9\\/c",true], "\\u0061" : { }, "q":[] }\t'
        model = '{"q":[],"a":{},"z":[300,0,1234567890123456789,"aé/c",true]}'
        self.assertEqual(render(model, original), original)

    def test_emits_the_database_values_even_if_original_scalar_was_different(self):
        self.assertEqual(render('{"a":[false,301,"new",null]}', b'{"a":[true,3e2,"old",false]}'),
                         b'{"a":[false,301,"new",null]}')

    def test_refuses_changed_shape_duplicate_keys_and_trailing_data(self):
        for raw in (b'{"b":3}', b'{"a":3,"a":4}', b'{}', b'{"a":3}x'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                render('{"a":3}',raw)

    def test_large_value_spans_multiple_output_writes(self):
        value = ['x' * 17000] * 15
        source = json.dumps(value, indent=2).encode()
        blocks = []
        emit_json(json.dumps(value), source, blocks.append)
        self.assertGreater(len(blocks),1)
        self.assertEqual(b''.join(blocks),source)
