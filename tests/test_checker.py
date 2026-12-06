import base64
from contextlib import redirect_stdout, redirect_stderr
from fractions import Fraction
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from scte35_event_check import check_message, crc32_mpeg2, decode_message
from scte35_event_check.encoder import build
from scte35_event_check.__main__ import main, message, sidecar


def findings(raw, stated=None):
    return check_message(raw, stated)


def has(items, check, severity):
    return any(item[:2] == (check, severity) for item in items)


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'scte35_event_check', *args], text=True, capture_output=True)


def fake_cli(text, stated=None):
    files = {'input': text.encode()}
    if stated is not None:
        files['side'] = stated.encode()
    args = ['checker'] + (['--stated', 'side'] if stated is not None else []) + ['input']
    out, err = io.StringIO(), io.StringIO()
    with patch.object(Path, 'read_bytes', lambda self: files[str(self)]), patch.object(sys, 'argv', args), redirect_stdout(out), redirect_stderr(err):
        code = main()
    return code, out.getvalue(), err.getvalue()


class CheckerTests(unittest.TestCase):
    def test_crc_mpeg2_residue_zero_own_fixture(self):
        raw = build()
        self.assertEqual(raw[2], 45)
        self.assertEqual(raw[3], 1)
        self.assertEqual(int.from_bytes(raw[-4:], 'big'), 0x5675d1c1)
        self.assertEqual(crc32_mpeg2(raw), 0)
        self.assertEqual(base64.b64encode(raw).decode(), '/DAtAQAAAAAAAP/wBQb+AA27oAAXBRVDVUVJAAAALAAEAAAAAAAAABbjYABWddHB')
        part1 = bytearray(build(protocol_version=0))
        part1[19:21] = b'\0\0'
        part1 = bytes(part1[:21])
        part1 = part1[:2] + bytes([len(part1) + 4 - 3]) + part1[3:]
        part1 += crc32_mpeg2(part1).to_bytes(4, 'big')
        self.assertEqual(findings(part1, {'pts_seconds': Fraction(10)}), [])
    def test_bad_crc_flagged(self):
        raw = build()
        self.assertTrue(has(findings(raw[:-1] + bytes([raw[-1] ^ 1])), 'section', 'error'))
    def test_pts_wrap_0x1ffffff00_plus_0x200_is_0x100(self):
        self.assertEqual(findings(build(pts_time=0x1ffffff00, pts_adjustment=0x200), {'pts_seconds': Fraction(256, 90000)}), [])
    def test_time_signal_10s_900000_ticks(self):
        self.assertEqual(findings(build(), {'pts_seconds': Fraction(10)}), [])
    def test_active_remain_90s_not_30s(self):
        raw = build(state=1, elapsed=600000, remain=900000)
        descriptor = decode_message(raw).event_descriptors[0]
        self.assertEqual(descriptor.elapsed, Fraction(60))
        self.assertEqual(descriptor.remain, Fraction(90))
        self.assertFalse(descriptor.ignored)
        self.assertEqual(findings(raw, {'remain_s': Fraction(90)}), [])
        self.assertTrue(has(findings(raw, {'remain_s': Fraction(30)}), 'remain-double-subtracted', 'error'))
    def test_sentinel_ffffffffff_not_applicable(self):
        raw = build(elapsed=0xffffffffff, remain=0xffffffffff)
        descriptor = decode_message(raw).event_descriptors[0]
        self.assertIsNone(descriptor.elapsed)
        self.assertIsNone(descriptor.remain)
        self.assertEqual(findings(raw, {'elapsed_s': None, 'remain_s': None}), [])
        for key in ('elapsed_s', 'remain_s'):
            for val in (Fraction('109951162.7775'), Fraction(0)):
                self.assertTrue(has(findings(raw, {key: val}), 'elapsed-remain', 'error'))
    def test_reserved_state_0x05_ignored_no_crash(self):
        raw = build(state=5)
        decoded = decode_message(raw)
        self.assertTrue(has(decoded.findings, 'event-descriptor', 'info'))
        self.assertTrue(decoded.event_descriptors[0].ignored)
        self.assertEqual(decoded.event_descriptors[0].event_state, 'ignore')
        code, out, err = fake_cli(base64.b64encode(raw).decode())
        self.assertEqual((code, err), (0, ''))
        self.assertIn('1 event-descriptor info:', out)
        self.assertIn('ignore', out)
    def test_event_descriptor_on_splice_insert_error(self):
        self.assertTrue(has(findings(build(command=5)), 'event-descriptor', 'error'))
    def test_legacy_command_length_fff_warn(self):
        raw = build(command_length=0xfff)
        self.assertEqual([x[:2] for x in findings(raw)], [('section', 'warn')])
        code, out, err = fake_cli(base64.b64encode(raw).decode())
        self.assertEqual((code, err), (0, ''))
        self.assertIn('1 section warn:', out)
    def test_daterange_scte35_out_hex_extracted(self):
        raw = build()
        self.assertEqual(message('#EXT-X-DATERANGE:ID="a,b",SCTE35-OUT=0x'+raw.hex()), raw)
    def test_float_or_garbage_input_exit_2(self):
        for text in ('10.5', 'not-base64!'):
            code, out, _ = fake_cli(text)
            self.assertEqual((code, out), (2, ''))
    def test_cli_clean_sample_exit_0(self):
        result = cli('--stated', 'samples/clean_stated.json', 'samples/clean_messages.txt')
        self.assertEqual((result.returncode, result.stdout), (0, ''))
    def test_cli_bad_sample_exit_1(self):
        result = cli('--stated', 'samples/bad_stated.json', 'samples/bad_messages.txt')
        self.assertEqual(result.returncode, 1)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 5)
        for item in ('1 section error', '2 time error', '2 remain-double-subtracted error', '3 event-descriptor error', '4 elapsed-remain error'):
            self.assertTrue(any(item in line for line in lines), item)
    def test_cli_missing_file_arg_exit_2(self):
        self.assertEqual(cli().returncode, 2)
    def test_cli_unknown_option_and_missing_stated_exit_2(self):
        for args in (('--bad',), ('--sta', 'samples/clean_stated.json', 'samples/clean_messages.txt'), ('--stated',), ('--stated', 'missing', 'samples/clean_messages.txt')):
            result = cli(*args)
            self.assertEqual((result.returncode, result.stdout), (2, ''))
    def test_encrypted_packet_info_not_decoded(self):
        result = findings(build(encrypted_packet=1), {'pts_seconds': Fraction(5)})
        self.assertEqual([x[:2] for x in result], [('section', 'info')])
    def test_section_header_and_loop_length_errors(self):
        raw = build()
        for offset, mask in ((0, 1), (2, 1), (3, 2), (20, 1)):
            altered = bytearray(raw)
            altered[offset] ^= mask
            altered[-4:] = crc32_mpeg2(altered[:-4]).to_bytes(4, 'big')
            self.assertTrue(has(findings(bytes(altered)), 'section', 'error'))
        self.assertTrue(has(findings(build(protocol_version=0)), 'event-descriptor', 'error'))
        for cmd in (0, 5, 6, 7):
            empty_v1 = bytearray(build(protocol_version=1, command=cmd))
            loop_pos = 14 + (((empty_v1[11] & 15) << 8) | empty_v1[12])
            empty_v1[loop_pos:loop_pos + 2] = b'\0\0'
            empty_v1 = bytes(empty_v1[:loop_pos + 2])
            empty_v1 = empty_v1[:2] + bytes([len(empty_v1) + 4 - 3]) + empty_v1[3:]
            empty_v1 += crc32_mpeg2(empty_v1).to_bytes(4, 'big')
            self.assertTrue(has(findings(empty_v1), 'event-descriptor', 'error'))
        max_desc = build(properties=[(b'a' * 230, 2, b'v')])
        self.assertEqual(findings(max_desc), [])
    def test_alignment_stuffing_after_descriptor_loop_is_not_a_loop_error(self):
        for stuffing in (b'\xff', b'\xff' * 3, b'\x00\x05\x15'):
            with self.subTest(stuffing=stuffing):
                raw = build(stuffing=stuffing)
                result = decode_message(raw, {'event_state': 'start', 'remain_s': Fraction(150)})
                self.assertEqual(result.findings, [])
                self.assertEqual(len(result.event_descriptors), 1)
                self.assertEqual(result.event_descriptors[0].event_identifier, 44)
        # Stuffing bytes that look like a descriptor are not parsed as one.
        fake = bytes((5, 21)) + b'CUEI' + bytes(17)
        result = decode_message(build(stuffing=fake))
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.event_descriptors), 1)
        code, out, err = fake_cli('0x' + build(stuffing=b'\xff\xff').hex())
        self.assertEqual((code, out, err), (0, '', ''))
    def test_descriptor_loop_longer_than_section_or_descriptor_past_loop_end(self):
        raw = bytearray(build())
        raw[19:21] = (int.from_bytes(raw[19:21], 'big') + 1).to_bytes(2, 'big')
        raw[-4:] = crc32_mpeg2(raw[:-4]).to_bytes(4, 'big')
        self.assertIn(('section', 'error', 'descriptor_loop_length mismatch'), findings(bytes(raw)))
        # A declared loop that ends inside a descriptor is a framing error,
        # even when stuffing bytes follow.
        raw = bytearray(build(stuffing=b'\xff\xff'))
        raw[19:21] = (int.from_bytes(raw[19:21], 'big') - 1).to_bytes(2, 'big')
        raw[-4:] = crc32_mpeg2(raw[:-4]).to_bytes(4, 'big')
        self.assertIn(('section', 'error', 'truncated command or invalid descriptor framing'), findings(bytes(raw)))
        raw = bytearray(build(stuffing=b'\xff'))
        raw[19:21] = (int.from_bytes(raw[19:21], 'big') + 1).to_bytes(2, 'big')
        raw[-4:] = crc32_mpeg2(raw[:-4]).to_bytes(4, 'big')
        self.assertIn(('section', 'error', 'truncated command or invalid descriptor framing'), findings(bytes(raw)))
    def test_tag5_descriptor_with_other_identifier_is_skipped(self):
        private = (5, b'ABCD' + bytes(17))
        for placement in ({'before': [private]}, {'after': [private]}, {'before': [private, (5, b'WXYZ\x01')]}):
            with self.subTest(placement=placement):
                result = decode_message(build(state=0, event_type=3, **placement), {'event_state': 'start', 'event_type': 'break'})
                self.assertEqual(result.findings, [])
                self.assertEqual([d.event_type for d in result.event_descriptors], ['break'])
        # The CUEI event descriptor is still required for protocol_version 1.
        alone = build(descriptor_body=b'ABCD' + bytes(17))
        result = decode_message(alone, {'event_state': 'start'})
        self.assertIn(('event-descriptor', 'error', 'protocol_version 1 requires an event_descriptor'), result.findings)
        self.assertIn(('event-descriptor', 'error', 'no event descriptor for stated fields'), result.findings)
        self.assertEqual(result.event_descriptors, [])
        # Part 1 (protocol_version 0) with only a private tag 5 is clean.
        self.assertEqual(findings(build(protocol_version=0, descriptor_body=b'ABCD' + bytes(17))), [])
    def test_stated_pts_wrap_ignored_error(self):
        result = findings(build(pts_time=0x1ffffff00, pts_adjustment=0x200), {'pts_seconds': Fraction(8589934848, 90000)})
        self.assertTrue(has(result, 'time', 'error'))
        self.assertIn('wrap ignored', result[0][2])
    def test_event_descriptor_identifier_property_and_reserved_type(self):
        for raw in (build(identifier=b'NOPE'), build(properties=[(b'a', 3, b'b')]), build(descriptor_body=b'CUEI'+b'\0'*16+b'\x01'), build(descriptor_body=b'CUEI'+b'\0'*16+b'\x00\x01')):
            self.assertTrue(has(findings(raw), 'event-descriptor', 'error'))
        self.assertTrue(has(findings(build(event_type=6)), 'event-descriptor', 'info'))
    def test_elapsed_zero_non_start_error(self):
        self.assertTrue(has(findings(build(state=1)), 'elapsed-remain', 'error'))
    def test_daterange_cmd_in_and_invalid_rejected(self):
        raw = build()
        for name in ('SCTE35-CMD', 'SCTE35-IN'):
            line = f'#EXT-X-DATERANGE:ID="a,b",{name}=0x{raw.hex()}'
            self.assertEqual(message(line), raw)
            code, out, err = fake_cli(line)
            self.assertEqual((code, out, err), (0, '', ''))
        for attrs in ('ID=a,ID=b,SCTE35-OUT=0x123456', 'ID=a', 'SCTE35-OUT=0x123456,SCTE35-IN=0x123456', 'SCTE35-OUT="0x123456"', 'SCTE35-OUT=0x12'):
            line = '#EXT-X-DATERANGE:' + attrs
            with self.assertRaises(ValueError):
                message(line)
            code, out, err = fake_cli(line)
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err.strip())
    def test_stated_sidecar_float_and_unknown_key_exit_2(self):
        line = base64.b64encode(build()).decode()
        for data in ('{"1":{"pts_seconds":1.0}}', '{"1":{"pts_seconds":NaN}}', '{"1":{"elapsed_s":true}}', '{"1":{},"1":{}}', '{"1":{"other":1}}', '{"2":{}}'):
            code, out, _ = fake_cli(line, data)
            self.assertEqual((code, out), (2, ''))
        raw = bytearray(build())
        raw[19:21] = b'\0\0'
        raw = raw[:21] + raw[-4:]
        raw[2] = len(raw)-3
        raw[-4:] = crc32_mpeg2(raw[:-4]).to_bytes(4, 'big')
        result = findings(raw, {'event_state': 'start', 'elapsed_s': Fraction(0)})
        self.assertTrue(has(result, 'event-descriptor', 'error'))
        self.assertTrue(has(result, 'elapsed-remain', 'error'))
