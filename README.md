# credtriage

Offline triage for mixed credential-dump output. Pure Python 3 stdlib, one file, no
network calls, no pip installs.

You dump credentials with several tools and get back a wall of output in different
formats. `credtriage` sorts it into what is actionable, what to park, and what is
noise — with a short reason for each verdict — and accumulates hashcat-ready files
across runs.

```
$ credtriage -f dump.txt        # or just `credtriage`, paste, Ctrl-D
```

## The three-tier model

Material differs in how many steps sit between you and a login. The tiers sort by
that step count, not by how impressive the string looks.

| tier | meaning | examples |
|---|---|---|
| **ACT NOW** | zero or one step from an auth attempt | cleartext, NT hashes, AES256 keys |
| **PARK** | real material, gated behind more work | DCC2, machine accounts, DPAPI keys, roastable tickets |
| **NOISE** | costs time, returns nothing | empty-LM constant, aes128/des-cbc, redundant entries |

`ACT NOW` does not mean "do not crack". Replay asks *can I authenticate?*; cracking
asks *what else does this password open?* — RDP, SSH, web, VPN, and reuse sprayed at
other accounts, none of which accept a hash. A local account that is not RID 500
usually cannot be pass-the-hashed at all (remote UAC token filtering), so there
cracking is the only road.

## Formats recognised

pwdump/secretsdump SAM quads · the same shape without a RID (`$MACHINE.ACC`) ·
bare `user:nthash` · lone 32-hex · lsassy space-separated · nanodump colon-separated ·
MSCache v2 (`$DCC2$`) with or without a realm qualifier · Kerberos long-term keys
(aes256/aes128/des-cbc/rc4) · `plain_password_hex` · DPAPI machine/user keys ·
`NL$KM` · LSA cleartext (prefixed or bare) · `$krb5tgs$` · `$krb5asrep$`

Tolerates nxc/crackmapexec column prefixes, impacket `[*]` markers, lsassy module
columns, ANSI colour, shell prompts pasted in with the output, trailing timestamps,
and nxc's `(Pwn3d!)` decoration.

## Persistent crack files

One file per hashcat mode — never a combined file, because hashcat infers the format
from the first line and applies it to the whole file.

| file | mode |
|---|---|
| `crack_ntlm_m1000.txt` | `-m 1000 --username` |
| `crack_dcc2_m2100.txt` | `-m 2100` |
| `crack_krb5tgs_m13100.txt` | `-m 13100` |
| `crack_krb5asrep_m18200.txt` | `-m 18200` |

Writes are read-merge-dedupe-sort-`os.replace`, never a naive append: running the
same dump twice is byte-identical, and an interrupted run cannot corrupt a file.
Malformed lines left by anything else are healed on the next merge.

Excluded from crack files, each decision printed: the empty-LM constant, the
empty-password NT hash, accounts whose plaintext is already held, machine accounts
(~120 random chars — they never crack), and anything already in your hashcat potfile.
Solved pairs land in `cracked.txt`.

`manifest.json` records what the stripped crack file cannot: each hash's username,
its original scope (`EXAMPLE\web_svc` vs `SAM-local`), the source line, and when it
was first seen.

## Flags

```
-f FILE          read a file instead of stdin
-o DIR           output directory (default ./triage_out)
-n / --noise     expand the NOISE tier (collapsed to counts by default)
-u / --unparsed  expand the UNPARSED list
-v               everything: all notes, source lines, both tiers
--no-files       terminal only, write nothing
--color          auto | always | never  (NO_COLOR honoured)
--selftest       92 embedded checks
```

## Testing

```
python3 credtriage.py --selftest   # 92 checks: every format, dedupe, crack stage
python3 tests/fuzz.py              # 383 adversarial probes
```

The fuzz harness covers malformed and binary input, unicode, 10MB lines, corrupt or
binary JSON state, unreadable potfiles, read-only output directories, SIGPIPE and
CLI misuse. A perf guard in `--selftest` fails if a 500KB line takes over a second,
so catastrophic regex backtracking cannot creep back in.

## What it does not do

It does not tell you what to run and it does not pick a target. Every `next` line is
a commented-out shape with `<PLACEHOLDERS>`. Sorting is mechanical and the script is
good at it; choosing where to point the result is yours.

## Note on the test fixtures

All hashes, passwords, realms and hostnames in the selftest and fuzz harness are
synthetic. No credentials from any real engagement are included, and `.gitignore`
excludes `triage_out/` so the tool's own output never gets committed.

Intended for authorised penetration testing, CTFs, and lab work on systems you have
permission to test.
