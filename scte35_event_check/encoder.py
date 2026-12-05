"""Synthetic cue builder for examples and tests."""
from .core import crc32_mpeg2


def build(*, pts_time=900000, pts_adjustment=0, state=0, event_type=4, elapsed=0, remain=1500000, event_identifier=44, properties=(), command=6, command_bytes=None, command_length=None, identifier=b'CUEI', protocol_version=1, encrypted_packet=0, encryption_algorithm=0, cw_index=0, sap_type=3, tier=0xfff, descriptor_body=None, before=(), after=(), stuffing=b''):
    if descriptor_body is None:
        descriptor_body = identifier + event_identifier.to_bytes(4, 'big') + bytes((state, event_type)) + elapsed.to_bytes(5, 'big') + remain.to_bytes(5, 'big') + bytes((len(properties),))
        for name, kind, value in properties:
            descriptor_body += bytes((len(name),)) + name + bytes((kind, len(value))) + value
    descriptor = bytes((5, len(descriptor_body))) + descriptor_body
    descriptor = b''.join(bytes((tag, len(data))) + data for tag, data in before) + descriptor + b''.join(bytes((tag, len(data))) + data for tag, data in after)
    if command_bytes is None:
        command_bytes = bytes((0xfe | (pts_time >> 32),)) + (pts_time & 0xffffffff).to_bytes(4, 'big') if command == 6 else (b'\x00\x00\x00\x01\x80' if command == 5 else b'')
    if command_length is None:
        command_length = len(command_bytes)
    header = bytes((protocol_version,)) + ((encrypted_packet << 39) | (encryption_algorithm << 33) | pts_adjustment).to_bytes(5, 'big') + bytes((cw_index,)) + ((tier << 12) | command_length).to_bytes(3, 'big') + bytes((command,))
    body = header + command_bytes + len(descriptor).to_bytes(2, 'big') + descriptor + stuffing
    length = len(body) + 4
    raw = bytes((0xfc, (sap_type << 4) | (length >> 8), length & 255)) + body
    return raw + crc32_mpeg2(raw).to_bytes(4, 'big')
