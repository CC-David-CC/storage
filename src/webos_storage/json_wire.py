"""Emit a SQL-reconstructed JSON value using a previously accepted file's JSON spelling.

Object order, whitespace and equivalent scalar spellings participate in the Files
digest. The template supplies those details. The reconstructed model supplies the
values. A changed shape or any mismatch with the accepted digest fails the read.
"""
import json
import re
from decimal import Decimal

_SPACE = re.compile(r'[ \n\t\r]*')
_TOKEN = re.compile(r'(?:null|true|false|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)')


def emit_json(model_text, template, write):
    model = json.loads(model_text, parse_int=Decimal, parse_float=Decimal)
    source = template.decode('utf-8')
    cursor = 0
    output = []
    length = 0

    def append(token):
        nonlocal length
        output.append(token)
        length += len(token)
        if length >= 65536:
            write(''.join(output).encode('utf-8'))
            output.clear()
            length = 0

    def space():
        nonlocal cursor
        end = _SPACE.match(source, cursor).end()
        if end != cursor:
            append(source[cursor:end])
            cursor = end

    def punctuation(character):
        nonlocal cursor
        if not source.startswith(character, cursor):
            raise ValueError('JSON wire shape differs from the accepted file')
        cursor += 1
        append(character)

    def read_string():
        nonlocal cursor
        if not source.startswith('"', cursor):
            raise ValueError('Expected a JSON string')
        start = cursor
        decoded, cursor = json.decoder.scanstring(source, cursor + 1)
        return decoded, source[start:cursor]

    def scalar(value):
        nonlocal cursor
        if isinstance(value, str):
            original, spelling = read_string()
            standard = json.dumps(value, ensure_ascii=False)
            append(spelling if original == value and spelling != standard else standard)
            return
        match = _TOKEN.match(source, cursor)
        if not match:
            raise ValueError('Expected a JSON scalar')
        cursor = match.end()
        old = match[0]
        if isinstance(value, Decimal):
            # Carry a formatting choice such as 3e2 or -0 only when it
            # represents exactly the reconstructed number. Decimal avoids float loss.
            standard = str(value)
            if old != standard and old[0] in '-0123456789' and Decimal(old) == value:
                append(old)
            else:
                append(standard)
        else:
            append(json.dumps(value, allow_nan=False))

    def emit(value):
        space()
        if isinstance(value, dict):
            punctuation('{')
            seen = set()
            for i in range(len(value)):
                if i:
                    punctuation(',')
                space()
                key, spelling = read_string()
                if key not in value or key in seen:
                    raise ValueError('Reconstructed object keys differ from the accepted file')
                seen.add(key)
                append(spelling)
                space()
                punctuation(':')
                emit(value[key])
                space()
            space()
            punctuation('}')
        elif isinstance(value, list):
            punctuation('[')
            for i, entry in enumerate(value):
                if i:
                    punctuation(',')
                emit(entry)
                space()
            space()
            punctuation(']')
        else:
            scalar(value)

    emit(model)
    space()
    if cursor != len(source):
        raise ValueError('Trailing JSON wire data')
    if output:
        write(''.join(output).encode('utf-8'))
