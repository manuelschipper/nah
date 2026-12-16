# Nap state file

A tool that wants to honor a nap, or show it, can read the nap state without
running nah. Only nah writes it; a reader treats anything it cannot verify as
no nap, as nah does.

On a user install the nap is `~/.nah/nap.json`, one JSON object and a
newline, owner-only, beside `nap.key` (32 random bytes, mode 0600) and
`nap.lock`. No file means no nap.

```json
{"v":3,"mode":"all","started_at":1797369919,"expires_at":1797370519,"mac":[115,33,...]}
```

- `v`: 3. Version 2 is a nah 1.x nap, which nah 2.0 converts once and
  otherwise ignores; any other version pauses nothing.
- `mode`: `"self-protection"`, `"all"`, or `{"guards": [...]}` with the
  guard and `guard/rule` names `nah guards` lists, sorted and unique.
- `started_at`, `expires_at`: Unix seconds; `expires_at` is exactly
  `started_at + 600`. The nap is active while `started_at <= now < expires_at`.
- `mac`: the 32 bytes of HMAC-SHA256, keyed with `nap.key`, as a JSON array.

The MAC covers fixed-width fields, not the JSON text, all integers big-endian:
the 17 bytes `nah nap state v2\0` (the domain, unchanged since version 2);
`v` as 4 bytes; the mode as one byte, 0 for `self-protection`, 1 for `all`, 2
for guards, the last followed by the number of names as 8 bytes and each
name as its UTF-8 length in 8 bytes and its bytes; then `started_at` and
`expires_at`, 8 bytes each. A file whose MAC does not verify, whose timing
is invalid, or that is a symlink grants no nap.

On a managed install the nap is `nap.json` in the managed directory, version
4, written by root and carrying no MAC: its integrity is root ownership. It
holds `mode`, `started_at_ns` (Unix nanoseconds), `expires_at` (Unix
seconds) and `accounts`, the sorted uids it pauses. An account's
`~/.nah/woke-at`, one decimal Unix-nanosecond time and a newline, ends every
nap that started at or before it for that account.
