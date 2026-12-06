import argparse
import base64
import binascii
from fractions import Fraction
import json
from pathlib import Path
import re
import sys
from .core import check_message

HEX = re.compile(r'0[xX](?:[0-9a-fA-F]{2}){3,}\Z')
B64 = re.compile(r'[A-Za-z0-9+/]+={0,2}\Z')
NUMBER = re.compile(r'(?:[0-9]+(?:\.[0-9]+)?|[0-9]+/[1-9][0-9]*)\Z')
SIGNED = re.compile(r'-?(?:[0-9]+(?:\.[0-9]+)?|[0-9]+/[1-9][0-9]*)\Z')


def message(line):
    if line.startswith('#EXT-X-DATERANGE:'):
        attrs = line[len('#EXT-X-DATERANGE:'):]
        found = {}
        pos = 0
        while pos < len(attrs):
            match = re.match(r'([A-Z0-9-]+)=', attrs[pos:])
            if not match:
                raise ValueError('invalid attribute list')
            name = match.group(1)
            if name in found:
                raise ValueError('duplicate attribute')
            pos += match.end()
            quoted = pos < len(attrs) and attrs[pos] == '"'
            if quoted:
                stop = attrs.find('"', pos + 1)
                if stop < 0:
                    raise ValueError('unterminated attribute')
                value = attrs[pos + 1:stop]
                pos = stop + 1
            else:
                stop = attrs.find(',', pos)
                if stop < 0:
                    stop = len(attrs)
                value = attrs[pos:stop]
                if not re.fullmatch(r'[^",\s]+', value):
                    raise ValueError('invalid attribute value')
                pos = stop
            found[name] = (value, quoted)
            if pos < len(attrs):
                if attrs[pos] != ',' or pos + 1 == len(attrs):
                    raise ValueError('invalid attribute separator')
                pos += 1
        selected = [found[k] for k in ('SCTE35-CMD', 'SCTE35-OUT', 'SCTE35-IN') if k in found]
        if len(selected) != 1 or selected[0][1] or not HEX.fullmatch(selected[0][0]):
            raise ValueError('invalid SCTE attribute')
        line = selected[0][0]
    if HEX.fullmatch(line):
        return bytes.fromhex(line[2:])
    if B64.fullmatch(line) and len(line) >= 4 and len(line) % 4 == 0:
        try:
            raw = base64.b64decode(line, validate=True)
        except binascii.Error:
            raise ValueError('invalid base64') from None
        if len(raw) >= 3 and base64.b64encode(raw).decode('ascii') == line:
            return raw
    raise ValueError('malformed message line')


def read_lines(path):
    text = Path(path).read_bytes().decode('utf-8')
    if not text or any(c in text for c in '\x0b\x0c\u2028\u2029'):
        raise ValueError('invalid message file')
    if text.endswith('\n'):
        text = text[:-1]
    lines = text.split('\n')
    result = []
    for line in lines:
        if line.endswith('\r'):
            line = line[:-1]
        if not line or '\r' in line or line != line.strip():
            raise ValueError('invalid message line whitespace')
        result.append(message(line))
    return result


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def reject(value):
    raise ValueError('invalid JSON number')


def sidecar(path, count):
    obj = json.loads(Path(path).read_bytes().decode('utf-8'), parse_float=reject, parse_constant=reject, object_pairs_hook=pairs)
    if not isinstance(obj, dict):
        raise ValueError('sidecar must be an object')
    result = {}
    for key, fields in obj.items():
        if not re.fullmatch(r'[1-9][0-9]*', key) or int(key) > count or not isinstance(fields, dict):
            raise ValueError('invalid sidecar line')
        converted = {}
        for name, value in fields.items():
            if name in ('event_state', 'event_type'):
                if not isinstance(value, str) or not re.fullmatch(r'[a-z0-9_-]+', value):
                    raise ValueError('invalid event field')
                converted[name] = value
            elif name in ('pts_seconds', 'elapsed_s', 'remain_s'):
                if (name == 'pts_seconds' and (value is None or value == 'none')) or (name != 'pts_seconds' and value == 'not-applicable'):
                    converted[name] = None
                elif type(value) is int and (value >= 0 or name == 'remain_s'):
                    converted[name] = Fraction(value)
                elif isinstance(value, str) and (SIGNED if name == 'remain_s' else NUMBER).fullmatch(value):
                    converted[name] = Fraction(value)
                else:
                    raise ValueError('invalid stated number')
            else:
                raise ValueError('unknown sidecar field')
        result[int(key)] = converted
    return result


def main():
    parser = argparse.ArgumentParser(description='Check offline SCTE cue messages', allow_abbrev=False)
    parser.add_argument('--stated')
    parser.add_argument('file')
    args = parser.parse_args()
    try:
        lines = read_lines(args.file)
        stated = sidecar(args.stated, len(lines)) if args.stated is not None else {}
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    errors = False
    for index, raw in enumerate(lines, 1):
        for check, severity, detail in check_message(raw, stated.get(index)):
            print(f'{index} {check} {severity}: {detail}')
            errors |= severity == 'error'
    return int(errors)


if __name__ == '__main__':
    sys.exit(main())
