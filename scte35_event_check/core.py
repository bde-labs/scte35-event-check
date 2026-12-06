from dataclasses import dataclass, field
from fractions import Fraction

SENTINEL_NA = (1 << 40) - 1
STATES = ('start', 'active', 'paused', 'resume', 'fetch')
TYPES = ('network', 'program', 'chapter', 'break', 'opportunity', 'advertisement')


def crc32_mpeg2(data: bytes) -> int:
    crc = 0xffffffff
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ (0x04c11db7 if crc & 0x80000000 else 0)) & 0xffffffff
    return crc


def format_seconds(value: Fraction) -> str:
    value = Fraction(value)
    den = value.denominator
    while den % 2 == 0:
        den //= 2
    while den % 5 == 0:
        den //= 5
    if den != 1:
        return str(value)
    n, d = value.numerator, value.denominator
    sign = '-' if n < 0 else ''
    n = abs(n)
    whole, remainder = divmod(n, d)
    if not remainder:
        return sign + str(whole)
    digits = ''
    while remainder:
        digit, remainder = divmod(remainder * 10, d)
        digits += str(digit)
    return f'{sign}{whole}.{digits}'


class Truncated(Exception):
    pass


@dataclass(frozen=True)
class EventDescriptor:
    event_identifier: int
    event_state: str
    event_type: str
    elapsed: Fraction | None
    remain: Fraction | None
    ignored: bool


@dataclass
class DecodedMessage:
    findings: list[tuple[str, str, str]] = field(default_factory=list)
    command: int | None = None
    pts_seconds: Fraction | None = None
    event_descriptors: list[EventDescriptor] = field(default_factory=list)


def decode_message(raw: bytes, stated: dict | None = None) -> DecodedMessage:
    result = DecodedMessage()
    findings = result.findings
    stated = stated or {}
    def add(check, severity, detail):
        findings.append((check, severity, detail))
    if len(raw) < 3:
        add('section', 'error', 'section shorter than three bytes')
        return result
    length = ((raw[1] & 15) << 8) | raw[2]
    if raw[0] != 0xfc:
        add('section', 'error', 'table_id must be 0xFC')
    if raw[1] & 0xc0:
        add('section', 'error', 'section syntax and private indicators must be zero')
    if length > 4093 or length != len(raw) - 3:
        add('section', 'error', 'invalid section_length')
    if len(raw) >= 4:
        residue = crc32_mpeg2(raw)
        if residue:
            add('section', 'error', f'CRC expected 0x{crc32_mpeg2(raw[:-4]):08X}, wire 0x{int.from_bytes(raw[-4:], "big"):08X}, residue 0x{residue:08X}')
    if raw[0] != 0xfc or length > 4093 or length != len(raw) - 3 or len(raw) < 18:
        if len(raw) < 18:
            add('section', 'error', 'section too short for header')
        return result
    protocol_version = raw[3]
    if protocol_version not in (0, 1):
        add('section', 'error', f'protocol_version must be 0 or 1, got {protocol_version}')
        return result
    adjustment = int.from_bytes(raw[4:9], 'big') & ((1 << 33) - 1)
    if raw[4] & 0x80:
        add('section', 'info', f'encrypted packet: algorithm {(raw[4] >> 1) & 63}, cw_index {raw[9]}; not decoded further')
        return result
    if len(raw) < 20:
        add('section', 'error', 'section too short for descriptor loop')
        return result
    command_length = ((raw[11] & 15) << 8) | raw[12]
    command = raw[13]
    result.command = command
    end = len(raw) - 4
    pos = 14
    pts = None
    unwrapped = None
    def take(count):
        nonlocal pos
        if pos + count > end:
            raise Truncated
        result = raw[pos:pos + count]
        pos += count
        return result
    def splice_time():
        first = take(1)[0]
        if first & 0x80:
            return ((first & 1) << 32) | int.from_bytes(take(4), 'big')
        return None
    try:
        if command in (0, 7):
            pass
        elif command == 6:
            ticks = splice_time()
            if ticks is not None:
                unwrapped = ticks + adjustment
                pts = Fraction(unwrapped & ((1 << 33) - 1), 90000)
                result.pts_seconds = pts
        elif command == 5:
            take(4)
            cancel = take(1)[0]
            if not cancel & 0x80:
                flags = take(1)[0]
                program, duration, immediate = flags & 0x40, flags & 0x20, flags & 0x10
                if program and not immediate:
                    splice_time()
                elif not program:
                    count = take(1)[0]
                    for _ in range(count):
                        take(1)
                        if not immediate:
                            splice_time()
                if duration:
                    take(5)
                take(4)
        elif command == 4:
            count = take(1)[0]
            for _ in range(count):
                take(4)
                cancel = take(1)[0]
                if not cancel & 0x80:
                    flags = take(1)[0]
                    if flags & 0x40:
                        take(4)
                    else:
                        components = take(1)[0]
                        take(components * 5)
                    if flags & 0x20:
                        take(5)
                    take(4)
        elif command == 0xff:
            if command_length == 0xfff or command_length < 4:
                add('section', 'error', 'invalid private command length')
                return result
            take(command_length)
        else:
            add('section', 'error', f'unknown splice command 0x{command:02X}')
            return result
        parsed = pos - 14
        if command_length == 0xfff:
            add('section', 'warn', 'legacy splice_command_length 0xFFF')
        elif command_length != parsed:
            add('section', 'error', 'splice_command_length mismatch')
            return result
        loop_length = int.from_bytes(take(2), 'big')
        if loop_length > end - pos:
            add('section', 'error', 'descriptor_loop_length mismatch')
            return result
        # Bytes after the declared loop and before the CRC are
        # alignment_stuffing (SCTE 35-1 section 9.6.1), not descriptors.
        loop_end = pos + loop_length
        descriptors = []
        while pos < loop_end:
            if pos + 2 > loop_end:
                raise Truncated
            tag, size = take(2)
            if size < 4 or pos + size > loop_end:
                raise Truncated
            descriptors.append((tag, take(size)))
    except Truncated:
        add('section', 'error', 'truncated command or invalid descriptor framing')
        return result
    if 'pts_seconds' in stated:
        expected = stated['pts_seconds']
        if command != 6:
            add('time', 'error', 'stated PTS requires time_signal')
        elif expected != pts:
            detail = f'PTS expected {format_seconds(pts) if pts is not None else "none"}s, stated {format_seconds(expected) if expected is not None else "none"}s'
            if unwrapped is not None and unwrapped >= 1 << 33 and expected == Fraction(unwrapped, 90000):
                detail += ' (33-bit wrap ignored)'
            add('time', 'error', detail)
    first_seen = False
    first = None
    for tag, body in descriptors:
        # Tag values are assigned per identifier; tag 5 is an event
        # descriptor only under CUEI. Receivers skip other identifiers.
        if tag != 5 or body[:4] != b'CUEI':
            continue
        is_first = not first_seen
        first_seen = True
        if protocol_version != 1:
            add('event-descriptor', 'error', f'event_descriptor requires protocol_version 1, got {protocol_version}')
        if command != 6:
            add('event-descriptor', 'error', f'command expected time_signal (0x06), got 0x{command:02X}')
        if len(body) < 21:
            add('event-descriptor', 'error', 'event descriptor too short')
            continue
        state, kind = body[8], body[9]
        elapsed = int.from_bytes(body[10:15], 'big')
        remain = int.from_bytes(body[15:20], 'big')
        p = 21
        malformed = False
        for _ in range(body[20]):
            if p >= len(body):
                malformed = True
                break
            name_len = body[p]
            p += 1 + name_len
            if p + 2 > len(body):
                malformed = True
                break
            data_type, value_len = body[p:p + 2]
            p += 2 + value_len
            if data_type > 2:
                add('event-descriptor', 'error', 'invalid property data type')
                malformed = True
            if p > len(body):
                malformed = True
                break
        if p != len(body):
            malformed = True
        if malformed:
            add('event-descriptor', 'error', 'invalid property framing')
            continue
        ignored = state >= len(STATES) or kind >= len(TYPES)
        state_name = STATES[state] if state < len(STATES) else 'ignore'
        type_name = TYPES[kind] if kind < len(TYPES) else 'ignore'
        if state_name == 'ignore':
            add('event-descriptor', 'info', 'reserved event state: ignore')
        if type_name == 'ignore':
            add('event-descriptor', 'info', 'reserved event type: ignore')
        result.event_descriptors.append(EventDescriptor(
            event_identifier=int.from_bytes(body[4:8], 'big'),
            event_state=state_name,
            event_type=type_name,
            elapsed=None if elapsed == SENTINEL_NA else Fraction(elapsed, 10000),
            remain=None if remain == SENTINEL_NA else Fraction(remain, 10000),
            ignored=ignored,
        ))
        if not ignored and elapsed == 0 and state != 0:
            add('elapsed-remain', 'error', f'elapsed 0 allowed only with start, got {state_name}')
        if is_first:
            first = (state_name, type_name, elapsed, remain, ignored)
    event_keys = ('event_state', 'event_type')
    counter_keys = ('elapsed_s', 'remain_s')
    if not first_seen:
        if protocol_version == 1:
            if command != 6:
                add('event-descriptor', 'error', f'command expected time_signal (0x06), got 0x{command:02X}')
            add('event-descriptor', 'error', 'protocol_version 1 requires an event_descriptor')
        if any(k in stated for k in event_keys):
            add('event-descriptor', 'error', 'no event descriptor for stated fields')
        if any(k in stated for k in counter_keys):
            add('elapsed-remain', 'error', 'no event descriptor for stated counters')
    elif first is not None:
        state_name, type_name, elapsed, remain, ignored = first
        for key, actual in zip(event_keys, (state_name, type_name)):
            if key in stated and stated[key] != actual:
                add('event-descriptor', 'error', f'{key} expected {actual}, stated {stated[key]}')
        if not ignored:
            for key, value in zip(counter_keys, (elapsed, remain)):
                actual = None if value == SENTINEL_NA else Fraction(value, 10000)
                if key in stated and stated[key] != actual:
                    expected = stated[key]
                    if key == 'remain_s' and remain != SENTINEL_NA and elapsed != SENTINEL_NA and elapsed > 0 and expected is not None and expected == Fraction(remain - elapsed, 10000):
                        add('remain-double-subtracted', 'error', f'remain expected {format_seconds(actual)}s, stated {format_seconds(expected)}s')
                    else:
                        show = lambda x: 'not-applicable' if x is None else format_seconds(x) + 's'
                        add('elapsed-remain', 'error', f'{key} expected {show(actual)}, stated {show(expected)}')
    return result


def check_message(raw: bytes, stated: dict | None = None) -> list[tuple[str, str, str]]:
    return decode_message(raw, stated).findings
