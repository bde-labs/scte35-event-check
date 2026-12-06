# scte35-event-check

Offline checker for synthetic SCTE 35 Part 1 and Part 2 cue messages, CRC framing, and event counters.

[![Checks](https://github.com/bde-labs/scte35-event-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/scte35-event-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/scte35-event-check scte35-event-check path/to/messages.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/scte35-event-check
scte35-event-check --stated path/to/stated.json path/to/messages.txt

# Or clone the repository and run on bundled samples
git clone https://github.com/bde-labs/scte35-event-check.git && cd scte35-event-check
python3 -B -m scte35_event_check --stated samples/clean_stated.json samples/clean_messages.txt
python3 -B -m scte35_event_check --stated samples/bad_stated.json samples/bad_messages.txt
```

Clean input produces no stdout and exits 0. Running on the bundled error sample exits 1 with findings:

```
1 section error: CRC expected 0x5675D1C1, wire 0x5675D1C0, residue 0x04C11DB7
2 time error: PTS expected 16/5625s, stated 178956976/1875s (33-bit wrap ignored)
2 remain-double-subtracted error: remain expected 90s, stated 30s
3 event-descriptor error: command expected time_signal (0x06), got 0x05
4 elapsed-remain error: elapsed 0 allowed only with start, got active
```

## Overview

This offline engineering checker examines synthetic SCTE 35 cue messages. It is not an SCTE certification. It needs Python 3.10 or later and uses only the standard library.

Run from this directory:

```sh
python3 -B -m scte35_event_check samples/clean_messages.txt
python3 -B -m scte35_event_check --stated samples/clean_stated.json samples/clean_messages.txt
bash check
```

Each input line is canonical Base64, prefixed hexadecimal, or an `#EXT-X-DATERANGE` attribute list with one unquoted SCTE cue attribute. Lines and sidecar JSON use strict validation. The optional sidecar maps line numbers to expected `pts_seconds`, `elapsed_s`, `remain_s`, `event_state`, and `event_type` values. Seconds can be integers or quoted exact decimal or fraction strings. Use `"none"` or `null` for an immediate PTS and `"not-applicable"` for an absent counter. See the samples for examples.

Findings appear on stdout as `line check-id severity: detail`, with a numeric line number. Clean input produces no stdout. Exit 0 means no errors, including when warnings or informational findings exist. Exit 1 means at least one error finding. Exit 2 means invalid usage, unreadable input, or malformed input; a diagnostic appears on stderr and stdout is empty.

SCTE 35-1 sections 9.6, 9.6.1, 9.7, and 10.2 define the framing, commands, and CRC checked here (`protocol_version` `0` denotes Part 1). Time signals use the 33-bit adjustment wrap described in sections 9.6.1, 9.7.4, and 9.8.1. Encrypted packets are reported without payload decoding. The descriptor loop is parsed for exactly `descriptor_loop_length` bytes; any bytes between the loop and the CRC are `alignment_stuffing` and are not reported. A loop longer than the section is an error, and a descriptor that runs past the loop end is a framing error. SCTE 35-2 sections 9.3.1, 10.3.1, 10.3.1.1, and 10.3.1.2 select Part 2 event-based signaling with `protocol_version` `1` (required for `event_descriptor`) and cover event descriptors, their properties, and the elapsed and remaining counters. Tag `0x05` is an event descriptor only under the `CUEI` identifier; descriptors with any other identifier are skipped, and `protocol_version` `1` still needs a separate `CUEI` event descriptor. Reserved states and types are ignored. The checker reports a stated remaining time that appears to subtract elapsed time a second time.

The range text in SCTE 35-2 section 10.3.1.1 has arithmetic inconsistencies: `0xFFFFFFFFFE / 10_000 = 109,951,162.7774 s`, about 3.48 years, rather than the prose value `16777215.29483` and “over seven months”. Likewise, `2^32 / 10_000` is about 119.3 hours, rather than “18 hours 12 minutes”. The prose also refers to an “end” state absent from Table 12.

Python callers can use `decode_message(raw, stated=None)` from `scte35_event_check`. It returns findings, the command, the effective `pts_seconds`, and a list of decoded event descriptors. Each descriptor exposes its identifier, state, type, `elapsed`, `remain`, and `ignored` flag. Counter values are exact `Fraction` seconds; the not-applicable sentinel is `None`. Malformed descriptors are omitted. Parsing can stop early on framing errors or encrypted packets, so the list can be incomplete. `check_message` returns just the findings.

## Contributing

Bug reports, edge cases, and pull requests are welcome via [GitHub Issues](https://github.com/bde-labs/scte35-event-check/issues) and [Discussions](https://github.com/bde-labs/scte35-event-check/discussions). Run `bash check` before submitting changes.
