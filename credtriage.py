#!/usr/bin/env python3
"""
credtriage.py — offline triage of mixed credential-dump output.

Pure stdlib. No network. Nothing leaves this box.

WHY THREE TIERS
---------------
A credential dump is not a list of wins. It is a list of *material*, and material
differs in how many steps sit between you and code execution. The tiers sort by
that step count, not by how impressive the string looks.

  [ACT NOW]  Zero or one step from a live authentication attempt.
             cleartext  -> zero steps, it is already the secret
             NT hash    -> one step, replay it (pass-the-hash)
             AES key    -> one step, replay it (pass-the-key / request a TGT)
             Common thread: the value you hold IS the thing the protocol checks.

             ACT NOW does not mean "do not crack". Replay and cracking answer
             different questions. Replay asks "can I authenticate?" and the
             answer is yes, immediately, over NTLM. Cracking asks "what else
             does this password open?" — RDP, SSH, web logins, VPN, and reuse
             sprayed at other accounts, none of which accept a hash. Two more
             cases make cracking the only road: a local account that is not
             RID 500 (remote UAC token filtering usually blocks its PtH), and
             any estate where NTLM is switched off. That is why the crack
             files are written even though the tier says one step.

  [PARK]     Real credential material, but the payoff is gated behind more work
             or behind data you do not have yet.
             DCC2       -> a PBKDF2 verifier. Not a key. Crack or nothing.
             machine $  -> 120 chars of random. Never cracks. Useful only for
                           ticket forging / DCSync style paths, which is several
                           steps and needs domain context.
             DPAPI keys -> a key with no lock. Useless until you also have the
                           masterkey blobs and the protected blobs themselves.
             roastables -> $krb5tgs / $krb5asrep are ciphertext. Crack or nothing.

  [NOISE]    Costs you time and returns nothing.
             the empty LM constant, aes128 and des-cbc-md5 alongside aes256,
             and anything you already hold in a stronger form.

THE RULE THAT MATTERS MOST
--------------------------
If an account shows up as both a DCC2 hash and an NT hash, the DCC2 entry is
demoted to NOISE. DCC2 is *derived from* the NT hash. Cracking it, at maybe
tens of kH/s, to recover a password you could already replay instantly, is
pure loss. Never queue a crack for something you can replay.

MACHINE ACCOUNT PRECEDENCE
--------------------------
Machine accounts (name ends in $) are PARK regardless of material type, even
when the material is an NT hash or an AES key that would otherwise be ACT NOW.
The material is replayable, but what it gets you is a computer identity, and
turning that into execution is a multi-step domain problem, not a one-step
replay. Different question, different tier.

WHAT THIS SCRIPT DOES NOT DO
----------------------------
It does not tell you what to run, and it does not pick a target. Every "next"
line is a shape with <PLACEHOLDERS>, never a runnable command. Sorting is a
mechanical problem and the script is good at it. Choosing where to point the
result is a judgement problem and it is yours.

Usage:
    python3 credtriage.py              # paste, then Ctrl-D
    python3 credtriage.py -f dump.txt
    python3 credtriage.py --selftest
"""

import argparse
import datetime
import json
import os
import re
import shutil
import sys
import tempfile
import textwrap
from collections import OrderedDict

# --------------------------------------------------------------------------
# colour
# --------------------------------------------------------------------------

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
GREY = "\033[90m"
WHITE = "\033[97m"

_COLOUR = False


def use_colour(mode):
    """mode: 'auto' | 'always' | 'never'. NO_COLOR always wins."""
    global _COLOUR
    if mode == "never" or os.environ.get("NO_COLOR"):
        _COLOUR = False
    elif mode == "always":
        _COLOUR = True
    else:
        _COLOUR = sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"
    return _COLOUR


def c(text, *styles):
    """Wrap text in ANSI styles. Pad BEFORE calling this, never after."""
    if not _COLOUR or not styles:
        return text
    return "".join(styles) + text + RESET


def wrap(text, width):
    """Wrap to width, never returning an empty list."""
    return textwrap.wrap(text, max(20, width)) or [text]


def term_width(default=100):
    try:
        return max(60, min(shutil.get_terminal_size((default, 24)).columns, 160))
    except (OSError, ValueError):
        return default

# --------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------

EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"  # NT hash of the empty password

ACT, PARK, NOISE = "ACT NOW", "PARK", "NOISE"
TIER_ORDER = [ACT, PARK, NOISE]

# hashcat modes, for the file-writing report
MODE_NT = 1000
MODE_DCC2 = 2100
MODE_LM = 3000
MODE_TGS = 13100
MODE_ASREP = 18200

# --------------------------------------------------------------------------
# line cleaning
# --------------------------------------------------------------------------

ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
ANSI_MISC = re.compile(r"\x1b[@-Z\\-_]")

# nxc / crackmapexec column prefix:  SMB  192.168.1.5  445  HOST01  <payload>
NXC_PREFIX = re.compile(
    r"^[A-Z][A-Z0-9_]{1,15}\s+"
    r"\S{1,64}\s+\d{1,5}\s+(?P<host>[A-Za-z0-9._\-]{1,64})\s+"
)
# impacket / lsassy status markers:  [*]  [+]  [-]  [!]
STATUS_PREFIX = re.compile(r"^\[[*+!\-]\]\s*")
# lsassy-style module column:  MSV  /  KERBEROS  /  MSCACHE  /  DPAPI  /  TSPKG
MODULE_PREFIX = re.compile(
    r"^(?:MSV|WDIGEST|KERBEROS|MSCACHE|MSCACHEV2|DPAPI|TSPKG|SSP|LIVESSP|CLOUDAP|CREDMAN)\s+"
)
# Kali's two-line prompt, and the command typed at it. Scrollback pasted
# straight from a terminal is full of these.
PROMPT_LINE = re.compile(
    r"^(?:[\u250c\u2514\u251c\u2500\u2502\u2570\u256d]|\$\s|#\s|>\s"
    r"|PS [A-Z]:|\w+@\w+[:~])"
)

# trailing "  : (2024-01-01 12:00:00)"  or  "  (2024-01-01 12:00:00)"
TRAILING_TS = re.compile(r"\s*:?\s*\(\s*\d{4}-\d{2}-\d{2}[^)]*\)\s*$")

# nxc decorates a successful line with "(Pwn3d!)". It is a status marker, not
# part of the password — leaving it attached writes a wrong credential into
# cleartext.txt and every spray built from it fails.
NXC_STATUS_SUFFIX = re.compile(
    r"\s+\((?:Pwn3d!|Guest|admin|SIGNING[^)]*|SMBv[^)]*)\)\s*$", re.I)

# Tool chatter. Not credential material and not malformed either, so it is
# dropped silently rather than dumped into UNPARSED — UNPARSED is meant to be
# short enough that you actually read it.
BANNER_LINE = re.compile(
    r"^(?:"
    r"Dumping\b|Dumped\b|Cleaning up|Target system bootKey|Kerberos keys (?:grabbed|from)|"
    r"Service \w+ is|Restoring|Using the (?:DRSUAPI|VSS)|Policy SPN target|Done\b|"
    r"Skipping history|Searching for|Reading and decrypting|Decrypting|"
    r"Impacket v|Password history|Remaining|Connecting to|Starting|Stopping|"
    r"No entries|Received|Requesting|Trying to|Saved|Writing|Found \d+|"
    r"Windows \d|\d+-bit|Created|Creating|Executing|Getting|Copying|Copied|"
    r"Deleted|Deleting|Added|Adding|Process \w+|Dumpfile|Transferred|"
    r"Enumerated|Executed|Uploaded|Downloaded|Wrote|Got |Running|Killed|"
    r"[-=_*#]{3,}"
    r")",
    re.I,
)


def strip_ansi(text):
    """Remove ANSI colour / control sequences."""
    text = ANSI_OSC.sub("", text)
    text = ANSI_CSI.sub("", text)
    return ANSI_MISC.sub("", text)


def strip_prefixes(line):
    """Peel tool columns and trailing timestamps. Returns (payload, hostname|None)."""
    host = None
    changed = True
    while changed:
        changed = False
        m = NXC_PREFIX.match(line)
        if m:
            host = m.group("host")
            line = line[m.end():]
            changed = True
            continue
        m = STATUS_PREFIX.match(line)
        if m:
            line = line[m.end():]
            changed = True
            continue
        m = MODULE_PREFIX.match(line)
        if m:
            line = line[m.end():]
            changed = True
            continue
    line = TRAILING_TS.sub("", line)
    prev = None
    while prev != line:                    # "...:pw (Pwn3d!) (SIGNING:True)"
        prev = line
        line = NXC_STATUS_SUFFIX.sub("", line)
    return line.strip(), host


# --------------------------------------------------------------------------
# format regexes  (numbered to match the spec)
# --------------------------------------------------------------------------

# 1. user:RID:lmhash:nthash:::
RE_SAM = re.compile(
    r"^(?P<acct>[^\s:]{1,256}):(?P<rid>\d{1,10}):"
    r"(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::(?P<tail>.*)$"
)
# 1b. acct:lmhash:nthash:::  — same shape as 1 but with no RID. secretsdump
#     emits this for $MACHINE.ACC. Without it, RE_BARE_NT matches the LM field
#     and reports the empty-LM constant as the account's NT hash.
RE_SAM_NORID = re.compile(
    r"^(?P<acct>[^\s:]{1,256}):(?P<lm>[0-9a-fA-F]{32}):"
    r"(?P<nt>[0-9a-fA-F]{32}):::(?P<tail>.*)$"
)
# 2. DOMAIN\user <32hex>   or   DOMAIN\user:<32hex>
RE_BARE_NT = re.compile(
    r"(?P<acct>[A-Za-z0-9._\-]{1,64}\\[A-Za-z0-9._$\-]{1,64})"
    r"[\s:]{1,8}(?P<nt>[0-9a-fA-F]{32})(?![0-9a-fA-F])"
)
# 3. $DCC2$10240#username#<32hex>
RE_DCC2 = re.compile(
    r"(?P<full>\$DCC2\$(?P<iter>\d{1,10})#(?P<user>[^#\s]{1,256})#"
    r"(?P<hash>[0-9a-fA-F]{32}))"
)
# secretsdump prefixes the blob with the realm:  EXAMPLE.LOCAL/web_svc:$DCC2$...
# That qualifier is the only thing proving the entry is a DOMAIN logon, which
# the dedupe rule needs in order not to confuse it with a same-named SAM account.
RE_DCC2_QUALIFIER = re.compile(
    r"^(?P<dom>[A-Za-z0-9][A-Za-z0-9.\-]{0,254})[/\\](?P<user>[^\s:]{1,256}):\s*\$DCC2\$"
)
# 4. DOMAIN\NAME$:aes256-cts-hmac-sha1-96:<64hex>
RE_KERB_KEY = re.compile(
    r"^(?P<acct>[^\s:]{1,256}):"
    r"(?P<etype>aes256-cts-hmac-sha1-96|aes128-cts-hmac-sha1-96|"
    r"des-cbc-md5|des-cbc-crc|rc4-hmac(?:-nt)?):"
    r"(?P<key>[0-9a-fA-F]{16,8192})\s*$"
)
# 5. NAME$:plain_password_hex:<long hex>
RE_PLAIN_HEX = re.compile(
    r"^(?P<acct>[^\s:]{1,256}):plain_password_hex:(?P<val>[0-9a-fA-F]{1,65536})\s*$"
)
# 6. dpapi_machinekey:0x...  /  dpapi_userkey:0x...
RE_DPAPI = re.compile(
    r"(?P<key>dpapi_(?:machine|user)key)\s*:\s*(?P<val>0x[0-9a-fA-F]{1,8192})", re.I
)
# 7. domain\user:PlainTextPassword
#    The bare "account:password" form has no backslash — nxc --lsa emits LSA
#    secrets that way (cloudbase-init:..., $MACHINE.ACC:...). Dropping those
#    would throw away cleartext, which is the single most valuable thing here,
#    so the pattern allows a bare name and leans on looks_like_password().
RE_CLEARTEXT = re.compile(
    r"^(?P<acct>(?:[^\s:\\]{1,256}\\[^\s:]{1,256}|\(Unknown User\)"
    r"|[A-Za-z0-9._$\-]{2,64}))"
    r":(?P<pw>\S.*)$"
)
# 8 / 9. roastable tickets
RE_TGS = re.compile(r"(?P<full>\$krb5tgs\$\d{1,3}\$\S{1,32768})")
RE_ASREP = re.compile(r"(?P<full>\$krb5asrep\$\d{1,3}\$\S{1,32768})")
# NL$KM — the LSA key that decrypts the DCC2 cache.
RE_NLKM = re.compile(r"^NL\$KM:(?P<val>[0-9a-fA-F]{32,8192})\s*$", re.I)

# 2b. bare "user:<32hex>" with no domain and no RID — pwdump-lite, and the
#     shape this script itself writes to crack_ntlm_m1000.txt.
RE_BARE_USER_NT = re.compile(
    r"^(?P<acct>[A-Za-z0-9._$\-]{1,64}):(?P<nt>[0-9a-fA-F]{32})\s*$")

# 2c. a lone 32-hex line: a hash list whose usernames were stripped
RE_LONE_NT = re.compile(r"^(?P<nt>[0-9a-fA-F]{32})\s*$")

# 10. the empty LM constant standing alone
RE_LONE_EMPTY_LM = re.compile(r"^(?P<val>%s)\s*$" % EMPTY_LM, re.I)

HEXISH = re.compile(r"^[0-9a-fA-F]+$")
HEX32 = re.compile(r"[0-9a-fA-F]{32}")

# Longest thing that can legitimately appear on one line is a Kerberos ticket
# blob, a few KB at most. Past this we do not even start matching: a megabyte
# line is a paste accident, and no regex should be asked to chew on it.
MAX_LINE = 32768


# --------------------------------------------------------------------------
# entry model
# --------------------------------------------------------------------------

class Entry(object):
    """One piece of credential material lifted from one line."""

    __slots__ = (
        "account", "bare_user", "prefix", "kind", "value", "lineno",
        "raw", "host", "rid", "tier", "why", "nextshape", "scope",
        "is_machine", "notes", "from_sam",
    )

    def __init__(self, account, kind, value, lineno, raw, host=None, rid=None):
        self.account = account
        self.kind = kind
        self.value = value
        self.lineno = lineno
        self.raw = raw
        self.host = host
        self.rid = rid
        if "\\" in account:
            self.prefix, self.bare_user = account.rsplit("\\", 1)
        else:
            self.prefix, self.bare_user = "", account
        self.is_machine = self.bare_user.endswith("$")
        self.from_sam = False        # came from a SAM/LSA acct:...:nt::: line
        self.tier = None
        self.why = ""
        self.nextshape = "-"
        self.scope = "UNKNOWN"
        self.notes = []

    def key(self):
        # keyless material has no real account, only a label we made up, so the
        # value alone decides identity
        if self.kind.startswith("DPAPI") or self.kind.startswith("NL$KM"):
            return (self.kind, "", self.value.lower())
        return (self.kind, self.bare_user.lower(), self.value.lower())

    def note(self, text, level="i"):
        """level '!' = always shown; 'i' = informational, needs -v."""
        self.notes.append((level, text))

    def notes_at(self, verbose):
        return [t for lvl, t in self.notes if verbose or lvl == "!"]

    def short_kind(self):
        k = self.kind
        if k.startswith("kerberos key "):
            e = k[len("kerberos key "):]
            if e.startswith("aes256"):
                return "aes256"
            if e.startswith("aes128"):
                return "aes128"
            if e.startswith("rc4"):
                return "rc4(=NT)"
            return e
        return {
            "NT hash": "NT",
            "LM hash": "LM",
            "cleartext password": "cleartext",
            "MSCache v2 (DCC2)": "DCC2",
            "machine password (plain_password_hex)": "machine-pw",
            "DPAPI machine key": "dpapi-machine",
            "DPAPI user key": "dpapi-user",
            "kerberoast $krb5tgs": "krb5tgs",
            "as-rep roast $krb5asrep": "krb5asrep",
        }.get(k, k)

    def shown_value(self, budget=48):
        v = self.value
        if len(v) > budget:
            keep = max(12, budget - 14)
            return v[:keep] + "..(%d)" % len(v)
        return v


# --------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------

def looks_like_password(pw):
    """Guard for format 7: a cleartext password has no hex/ticket structure."""
    if not pw or len(pw) > 256:
        return False
    if not all(32 <= ord(c) < 127 for c in pw):
        return False
    if pw.startswith("$"):
        return False              # a ticket / DCC2 blob, not a password
    if ":::" in pw or pw.endswith(":::"):
        return False
    if HEXISH.match(pw) and len(pw) in (32, 64) or len(pw) >= 96 and HEXISH.match(pw):
        return False              # a hash wearing a password's clothes
    if pw.lower() in ("(null)", "null", "none", "(none)", "<empty>"):
        return False
    # a path or a URL, not a secret — guards the bare "name:value" form against
    # swallowing things like "C:\Windows\Temp" or "http://host"
    if pw[:1] in ("/", "\\") or pw[:2] in ("//", "\\\\"):
        return False
    return True


def parse_line(line, lineno):
    """Return (entries, recognised). recognised=False means send it to UNPARSED."""
    raw = strip_ansi(line).strip()
    if len(raw) > MAX_LINE:
        return [], False                     # too long to be real: to UNPARSED
    if PROMPT_LINE.match(raw):
        return [], True                      # shell prompt / typed command
    payload, host = strip_prefixes(raw)
    if not payload:
        return [], True                      # blank lines are not failures
    if BANNER_LINE.match(payload) or PROMPT_LINE.match(payload):
        return [], True                      # tool chatter, not a parse failure

    # Structural filter, worth more than any keyword list: every one of the ten
    # formats carries a colon, a $DCC2$/$krb5 marker, or a 32-hex run. A line
    # with none of those cannot be credential material — it is a section header
    # ("$MACHINE.ACC"), a hexdump gutter, or prose. Drop it silently.
    if (":" not in payload and "$krb5" not in payload
            and "$DCC2$" not in payload and not HEX32.search(payload)):
        return [], True

    out = []

    # 8 / 9 — roastable tickets. Checked first: they contain '$' and ':' and
    # would otherwise be misread as a cleartext password.
    m = RE_TGS.search(payload)
    if m:
        blob = m.group("full")
        acct = kerb_acct_from_blob(blob, "tgs")
        out.append(Entry(acct, "kerberoast $krb5tgs", blob, lineno, line, host))
        return out, True
    m = RE_ASREP.search(payload)
    if m:
        blob = m.group("full")
        acct = kerb_acct_from_blob(blob, "asrep")
        out.append(Entry(acct, "as-rep roast $krb5asrep", blob, lineno, line, host))
        return out, True

    # 3 — DCC2
    m = RE_DCC2.search(payload)
    if m:
        acct = m.group("user")
        q = RE_DCC2_QUALIFIER.match(payload)
        if q:
            acct = "%s\\%s" % (q.group("dom"), q.group("user"))
        e = Entry(acct, "MSCache v2 (DCC2)", m.group("full"), lineno, line, host)
        e.note("iterations=%s" % m.group("iter"))
        out.append(e)
        return out, True

    # 6 — DPAPI keys
    m = RE_DPAPI.search(payload)
    if m:
        which = m.group("key").lower()
        label = "DPAPI machine key" if "machine" in which else "DPAPI user key"
        acct = host + "$" if (host and "machine" in which) else (host or "SYSTEM")
        out.append(Entry(acct, label, m.group("val"), lineno, line, host))
        return out, True

    # 5 — machine password as hex
    m = RE_PLAIN_HEX.match(payload)
    if m:
        out.append(Entry(m.group("acct"), "machine password (plain_password_hex)",
                         m.group("val"), lineno, line, host))
        return out, True

    # 4 — Kerberos keys
    m = RE_KERB_KEY.match(payload)
    if m:
        etype = m.group("etype")
        out.append(Entry(m.group("acct"), "kerberos key %s" % etype,
                         m.group("key"), lineno, line, host))
        return out, True

    # 1 — SAM / NTDS quad
    m = RE_SAM.match(payload)
    if m:
        acct, rid = m.group("acct"), int(m.group("rid"))
        lm, nt = m.group("lm").lower(), m.group("nt").lower()
        for e in (Entry(acct, "LM hash", lm, lineno, line, host, rid),
                  Entry(acct, "NT hash", nt, lineno, line, host, rid)):
            e.from_sam = True
            out.append(e)
        return out, True

    # 1b — acct:lm:nt::: with no RID. Checked before RE_BARE_NT on purpose.
    m = RE_SAM_NORID.match(payload)
    if m:
        acct = m.group("acct")
        lm, nt = m.group("lm").lower(), m.group("nt").lower()
        for e in (Entry(acct, "LM hash", lm, lineno, line, host),
                  Entry(acct, "NT hash", nt, lineno, line, host)):
            e.from_sam = True
            out.append(e)
        return out, True

    # NL$KM — real LSA material, but secretsdump has already spent it
    m = RE_NLKM.match(payload)
    if m:
        out.append(Entry("NL$KM", "NL$KM (LSA cache key)", m.group("val"),
                         lineno, line, host))
        return out, True

    # 10 — the empty LM constant on its own
    m = RE_LONE_EMPTY_LM.match(payload)
    if m:
        out.append(Entry("(unattributed)", "LM hash", m.group("val").lower(),
                         lineno, line, host))
        return out, True

    # 2b — bare "user:<32hex>"
    m = RE_BARE_USER_NT.match(payload)
    if m:
        out.append(Entry(m.group("acct"), "NT hash", m.group("nt").lower(),
                         lineno, line, host))
        return out, True

    # 2c — lone 32-hex, no account attached
    m = RE_LONE_NT.match(payload)
    if m:
        e = Entry("unknown", "NT hash", m.group("nt").lower(), lineno, line, host)
        e.note("no username on this line — PtH needs one; the manifest may "
               "already know it from an earlier run", "!")
        out.append(e)
        return out, True

    # 2 — bare 32-hex NT beside a DOMAIN\user
    m = RE_BARE_NT.search(payload)
    if m:
        out.append(Entry(m.group("acct"), "NT hash", m.group("nt").lower(),
                         lineno, line, host))
        return out, True

    # 7 — LSA cleartext, last because it is the loosest pattern
    m = RE_CLEARTEXT.match(payload)
    if m and looks_like_password(m.group("pw")):
        out.append(Entry(m.group("acct"), "cleartext password",
                         m.group("pw"), lineno, line, host))
        return out, True

    return [], False


def kerb_acct_from_blob(blob, flavour):
    """Best-effort principal extraction from a roastable blob's header."""
    head = blob.split("$")
    try:
        if flavour == "tgs":
            # $krb5tgs$23$*user$REALM$spn*$checksum$...
            star = blob.split("*")
            if len(star) > 1:
                bits = star[1].split("$")
                if bits and bits[0]:
                    return bits[0]
        else:
            # $krb5asrep$23$user@REALM:checksum$...
            if len(head) > 3:
                cand = head[3].split(":")[0]
                if cand:
                    return cand
    except (IndexError, ValueError):
        pass
    return "(principal in blob)"


def parse_blob(text):
    entries, unparsed, hosts = [], [], OrderedDict()
    for i, line in enumerate(text.splitlines(), 1):
        clean = strip_ansi(line).strip()
        if not clean:
            continue
        _, host = strip_prefixes(strip_ansi(line))
        if host:
            hosts[host.upper()] = True
        got, ok = parse_line(line, i)
        if ok:
            entries.extend(got)
        else:
            unparsed.append((i, clean[:500]))
    return entries, unparsed, set(hosts.keys())


# --------------------------------------------------------------------------
# scope detection
# --------------------------------------------------------------------------

LOCAL_BUILTIN_RIDS = {500, 501, 502, 503, 504}


def detect_scope(e, hostnames):
    """Set e.scope / e.notes from the prefix, the name and the RID."""
    if e.is_machine:
        # shown inline as a [machine] tag, so this stays informational
        e.note("machine account ($) — ~120 random chars, it will never crack; "
               "the value is an identity, not a password")

    if e.prefix:
        pfx = e.prefix.upper()
        if pfx in hostnames:
            e.scope = "LOCAL"
            e.note("prefix matches a hostname seen in this dump")
        elif "." in e.prefix:
            e.scope = "DOMAIN"
        else:
            e.scope = "DOMAIN"
            e.note("prefix '%s' is NetBIOS-style — confirm it is a domain and "
                   "not this host's own name" % e.prefix)
    else:
        if e.rid is not None:
            e.scope = "LOCAL"
            if e.rid in LOCAL_BUILTIN_RIDS:
                e.note("RID %d — built-in local account" % e.rid)
            else:
                e.note("no domain prefix + RID present — reads as a SAM dump")
        elif e.is_machine:
            e.scope = "DOMAIN"
        else:
            e.scope = "UNKNOWN"
            e.note("no prefix and no RID — scope is not determinable from the line")

    if e.scope == "LOCAL" and not e.is_machine:
        e.note("local — password reuse only, unless this host is the target", "!")


# --------------------------------------------------------------------------
# classification
# --------------------------------------------------------------------------

SHAPE_PTH = "nxc smb <TARGET> -u '<USER>' -H '<NTHASH>'"
SHAPE_PW = "nxc smb <TARGET> -u '<USER>' -p '<PASSWORD>'"
SHAPE_PTK = "getTGT.py '<DOMAIN>/<USER>' -aesKey '<AESKEY>'   # then KRB5CCNAME=<CCACHE>"
SHAPE_DCC2 = "hashcat -m 2100 ./triage_out/crack_dcc2_m2100.txt <WORDLIST>"
SHAPE_LM = "hashcat -m 3000 <LMFILE> <MASK>"
SHAPE_TGS = "hashcat -m 13100 ./triage_out/crack_krb5tgs_m13100.txt <WORDLIST>"
SHAPE_ASREP = "hashcat -m 18200 ./triage_out/crack_krb5asrep_m18200.txt <WORDLIST>"
SHAPE_DPAPI = "dpapi.py masterkey -file <MASTERKEYBLOB> -key '<DPAPIKEY>'"
SHAPE_MACHINE = "ticketer.py / secretsdump.py '<DOMAIN>/<HOST>$' -hashes ':<NTHASH>' <TARGET>"
SHAPE_NONE = "-"


def classify(e):
    k = e.kind

    if k == "LM hash":
        if e.value.lower() == EMPTY_LM:
            e.tier, e.nextshape = NOISE, SHAPE_NONE
            e.why = ("constant LM of an empty string — LM storage is off, "
                     "this is not a hash of anything")
        else:
            e.tier, e.nextshape = PARK, SHAPE_LM
            e.why = ("real LM — cracks fast but returns UPPERCASE, "
                     "so it still needs a case-fixup pass")
        return

    if k == "NT hash":
        if e.is_machine:
            e.tier, e.nextshape = PARK, SHAPE_MACHINE
            e.why = ("replayable, but it authenticates as a computer — "
                     "that is a domain path, not a login")
        else:
            e.tier, e.nextshape = ACT, SHAPE_PTH
            e.why = "NTLM accepts the hash itself — replay needs no password"
            # Remote UAC token filtering strips the admin token from local
            # accounts that are not the built-in RID 500, so pass-the-hash
            # against them usually fails. Cracking is then the way in, not a
            # slower alternative to replay.
            if e.scope == "LOCAL" and e.rid is not None and e.rid >= 1000:
                e.note("local RID %d, not the built-in 500 — remote PtH is "
                       "normally blocked by UAC token filtering unless "
                       "LocalAccountTokenFilterPolicy=1, so cracking this may "
                       "be the only way in" % e.rid, "!")
            if e.value.lower() == EMPTY_NT:
                e.note("31d6cf... is the NT hash of an EMPTY password — the "
                       "account is likely disabled or blank; confirm it", "!")
        return

    if k.startswith("kerberos key "):
        etype = k[len("kerberos key "):]
        if etype.startswith("aes256"):
            if e.is_machine:
                e.tier, e.nextshape = PARK, SHAPE_MACHINE
                e.why = ("computer identity, replayable — a domain path, "
                         "not a login")
            else:
                e.tier, e.nextshape = ACT, SHAPE_PTK
                e.why = ("long-term Kerberos key — request a TGT directly, "
                         "and it survives NTLM being disabled")
        elif etype.startswith("aes128"):
            e.tier, e.nextshape = NOISE, SHAPE_NONE
            e.why = "this principal's aes256 key already covers every path it opens"
        elif etype.startswith("rc4"):
            if e.is_machine:
                e.tier, e.nextshape = PARK, SHAPE_MACHINE
                e.why = "rc4-hmac equals the NT hash, but for a machine account"
            else:
                e.tier, e.nextshape = ACT, SHAPE_PTH
                e.why = "rc4-hmac IS the NT hash under another name — replay it"
        else:
            e.tier, e.nextshape = NOISE, SHAPE_NONE
            e.why = "dead enctype, off by default since 2008 R2 — no DC accepts it"
        return

    if k == "MSCache v2 (DCC2)":
        e.tier, e.nextshape = PARK, SHAPE_DCC2
        e.why = ("PBKDF2 verifier derived from the NT hash — no replay path, "
                 "crack only, and slowly")
        return

    if k == "machine password (plain_password_hex)":
        e.tier, e.nextshape = PARK, SHAPE_MACHINE
        e.why = ("~120 chars of random UTF-16 — never cracks; only useful as "
                 "input to computing the account's keys")
        return

    if k.startswith("NL$KM"):
        e.tier, e.nextshape = NOISE, SHAPE_NONE
        e.why = ("the key that decrypts the DCC2 cache — secretsdump already "
                 "spent it, the DCC2 entries above ARE its output")
        return

    if k.startswith("DPAPI"):
        e.tier, e.nextshape = PARK, SHAPE_DPAPI
        e.why = ("a key with no lock — worthless until you also pull the "
                 "masterkey files and the blobs")
        return

    if k.startswith("kerberoast"):
        e.tier, e.nextshape = PARK, SHAPE_TGS
        e.why = ("ciphertext under the service account's key — offline crack "
                 "only, pays out only if the password is weak")
        return

    if k.startswith("as-rep"):
        e.tier, e.nextshape = PARK, SHAPE_ASREP
        e.why = ("ciphertext from a preauth-disabled account — offline crack "
                 "only, no replay path exists")
        return

    if k == "cleartext password":
        e.tier, e.nextshape = ACT, SHAPE_PW
        e.why = "cleartext needs no cracking step — it is already the secret"
        return

    e.tier, e.nextshape = PARK, SHAPE_NONE
    e.why = "unrecognised material type — review by hand"


# --------------------------------------------------------------------------
# dedupe
# --------------------------------------------------------------------------

def apply_dedupe(entries):
    """Exact duplicates, then the DCC2-vs-NT demotion."""
    seen = {}
    for e in entries:
        k = e.key()
        if k in seen:
            e.tier, e.nextshape = NOISE, SHAPE_NONE
            e.why = "duplicate — identical material already listed above (line %d)" % seen[k]
        else:
            seen[k] = e.lineno

    # THE RULE: never queue a crack for something already replayable.
    have_nt = set()
    for e in entries:
        if e.kind == "NT hash" and e.value.lower() != EMPTY_LM:
            have_nt.add(e.bare_user.lower())

    nt_scope = {}
    for e in entries:
        if e.kind == "NT hash" and e.value.lower() != EMPTY_LM:
            nt_scope.setdefault(e.bare_user.lower(), e.scope)

    for e in entries:
        if e.kind != "MSCache v2 (DCC2)" or e.bare_user.lower() not in have_nt:
            continue

        # DCC2 only ever caches a DOMAIN logon. When the blob is realm-qualified
        # (secretsdump gives "EXAMPLE.LOCAL/Administrator:$DCC2$...") and the only
        # NT hash for that name came out of a SAM dump, these are two different
        # principals that happen to share a name — the local Administrator is
        # not the domain Administrator. Demoting here would throw away a domain
        # crack on the strength of a local hash, which is the opposite of what
        # the rule is for.
        if e.prefix and nt_scope.get(e.bare_user.lower()) == "LOCAL":
            e.note("kept: this DCC2 is DOMAIN-qualified (%s) but the only NT "
                   "hash for '%s' came from a SAM dump — different principals, "
                   "so the redundancy rule does not apply"
                   % (e.prefix, e.bare_user), "!")
            continue

        e.tier, e.nextshape = NOISE, SHAPE_NONE
        e.why = "redundant — NT hash for this account already held"
        # Same trap, but without a realm to prove it either way.
        if nt_scope.get(e.bare_user.lower()) == "LOCAL":
            e.note("CAUTION: the matching NT hash is LOCAL-scoped, but "
                   "DCC2 only caches DOMAIN logons — same name is not the "
                   "same principal; confirm before dropping this", "!")


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

def banner(out):
    out.write("\n  %s %s\n" % (
        c(" credtriage ", CYAN, BOLD) if _COLOUR else "credtriage",
        c("offline credential triage — nothing leaves this box", DIM)))
    out.write("  %s\n\n" % c("paste your dump, then Ctrl-D on a blank line", DIM))
    out.flush()


THIN = "-" * 74

TIER_STYLE = {
    ACT: (GREEN, "ACT NOW", "zero or one step from an auth attempt"),
    PARK: (YELLOW, "PARK", "real material, gated behind more work"),
    NOISE: (GREY, "NOISE", "costs time, returns nothing"),
}


def hrule(out, width, colour=None):
    out.write(c("─" * width, *(colour and (colour,) or (DIM,))) + "\n")


def tier_header(out, tier, count, width, suppressed=False):
    style, label, blurb = TIER_STYLE[tier]
    tag = " %s " % label
    left = c(tag, style, BOLD) if _COLOUR else "[%s]" % label
    tail = "%d" % count
    if suppressed:
        tail += " (hidden)"
    out.write("\n%s %s  %s\n" % (left, c(blurb, DIM), c(tail, style, BOLD)))
    hrule(out, width, style)


def render(entries, unparsed, out, verbose=False, show_noise=False,
           show_unparsed=False):
    width = term_width()
    by_tier = {t: [e for e in entries if e.tier == t] for t in TIER_ORDER}

    for tier in (ACT, PARK):
        items = by_tier[tier]
        tier_header(out, tier, len(items), width)
        if not items:
            out.write(c("  nothing here\n", DIM))
            continue
        render_entries(items, out, width, verbose)
        # Printed once, not per entry: "replay it, no crack" reads as "cracking
        # is pointless", which is wrong. Replay and cracking answer different
        # questions, and only one of them travels off NTLM.
        if tier is ACT and any(e.kind == "NT hash" for e in items):
            out.write("\n  %s %s\n" % (
                c("replay ≠ crack:", BOLD),
                c("the hash authenticates over NTLM (SMB/WMI/WinRM).", DIM)))
            out.write("  %s\n" % c(
                "the plaintext is a different prize — RDP, SSH, web, VPN, and "
                "spraying reuse", DIM))
            out.write("  %s\n" % c(
                "at other accounts. crack_ntlm_m1000.txt is written for exactly "
                "that second job.", DIM))

    # NOISE: collapsed to a single accounted-for line unless asked for. You
    # already know you do not want to read it; you only want to know it was
    # looked at and dropped on purpose.
    noise = by_tier[NOISE]
    if noise and not show_noise:
        tier_header(out, NOISE, len(noise), width, suppressed=True)
        for line in noise_digest(noise):
            out.write("  " + c(line, DIM) + "\n")
        out.write("  " + c("--noise to see them, -v for everything", DIM) + "\n")
    elif noise:
        tier_header(out, NOISE, len(noise), width)
        render_entries(noise, out, width, verbose)

    # UNPARSED is collapsed like NOISE. It stays visible as a count because a
    # credential that lands here is a credential you never see — the parser has
    # been wrong before, and a silent zero would hide that.
    if unparsed and not show_unparsed:
        out.write("\n%s %s  %s\n" % (
            c(" UNPARSED ", MAGENTA, BOLD) if _COLOUR else "[UNPARSED]",
            c("matched no known format", DIM),
            c("%d (hidden)" % len(unparsed), MAGENTA, BOLD)))
        out.write("  %s\n" % c("--unparsed to see them, -v for everything", DIM))
    elif unparsed:
        out.write("\n%s %s  %s\n" % (
            c(" UNPARSED ", MAGENTA, BOLD) if _COLOUR else "[UNPARSED]",
            c("matched no known format — read these yourself", DIM),
            c(str(len(unparsed)), MAGENTA, BOLD)))
        hrule(out, width, MAGENTA)
        for ln, text in unparsed:
            shown = text if len(text) <= width - 12 else text[:width - 15] + "..."
            out.write("  %s %s\n" % (c("%-5d" % ln, DIM), shown))


def render_entries(items, out, width, verbose):
    """Three tight lines per entry: identity, why, next. Notes only if they matter."""
    acct_w = min(26, max(12, max(len(e.account) for e in items) + 1))
    kind_w = min(14, max(8, max(len(e.short_kind()) for e in items) + 1))
    budget = max(16, width - acct_w - kind_w - 22)

    for e in items:
        tags = ""
        if e.is_machine:
            tags = c(" [machine]", CYAN)
        scope_col = {"DOMAIN": CYAN, "LOCAL": YELLOW}.get(e.scope, GREY)
        val = e.shown_value(budget) if e.value else "-"
        val_style = (BOLD, WHITE) if e.kind == "cleartext password" else (WHITE,)

        out.write("\n  %s %s %s %s%s\n" % (
            c("%-*s" % (acct_w, e.account), BOLD),
            c("%-6s" % e.scope, scope_col),
            c("%-*s" % (kind_w, e.short_kind()), DIM),
            c(val, *val_style),
            tags,
        ))
        for i, seg in enumerate(wrap(e.why, width - 9)):
            out.write("    %s %s\n" % (c("why " if i == 0 else "    ", DIM),
                                       c(seg, DIM)))
        if e.nextshape != SHAPE_NONE:
            out.write("    %s %s\n" % (c("next", DIM),
                                       c("# " + e.nextshape, CYAN)))
        for n in e.notes_at(verbose):
            style = RED if n.startswith("CAUTION") else YELLOW
            for i, seg in enumerate(wrap(n, width - 9)):
                out.write("    %s %s\n" % (c("!" if i == 0 else " ", style, BOLD),
                                           c(seg, style)))
        if verbose:
            out.write("    %s\n" % c("line %d" % e.lineno, DIM))


def noise_digest(noise):
    """One line per reason, so noise is accounted for without being read."""
    buckets = OrderedDict()
    for e in noise:
        if "redundant" in e.why:
            k = "redundant DCC2 (NT hash already held)"
        elif "duplicate" in e.why:
            k = "exact duplicates"
        elif e.kind == "LM hash":
            k = "empty LM constant"
        elif "aes128" in e.kind:
            k = "aes128 (aes256 covers it)"
        elif "des-cbc" in e.kind:
            k = "des-cbc (dead enctype)"
        else:
            k = "other"
        buckets[k] = buckets.get(k, 0) + 1
    return ["%2d  %s" % (n, k) for k, n in buckets.items()]


def render_footer(entries, out, verbose=False):
    width = term_width()
    counts = {t: sum(1 for e in entries if e.tier == t) for t in TIER_ORDER}

    out.write("\n")
    hrule(out, width)
    bits = []
    for t in TIER_ORDER:
        style = TIER_STYLE[t][0]
        bits.append("%s %s" % (c(str(counts[t]), style, BOLD),
                               c(TIER_STYLE[t][1].lower(), DIM)))
    out.write("  " + c(" · ", DIM).join(bits)
              + c("   (%d total)\n" % len(entries), DIM))

    principals = OrderedDict()
    for e in entries:
        if e.tier == ACT:
            principals.setdefault(e.account, []).append(e.short_kind())

    out.write("\n  %s\n" % c("UNANSWERED QUESTIONS", BOLD))
    if not principals:
        out.write("  %s\n" % c("no ACT NOW principals — nothing to ask yet", DIM))
        return
    out.write("  %s\n" % c("for each of these:  1. where does it authenticate?   "
                          "2. where does it execute?", DIM))
    out.write("  %s\n" % c("those are not the same question", DIM))
    for acct, kinds in principals.items():
        out.write("    %s %s\n" % (c("•", GREEN),
                                   c("%s  " % acct, BOLD)
                                   + c(",".join(sorted(set(kinds))), DIM)))


# --------------------------------------------------------------------------
# file output
# --------------------------------------------------------------------------

def write_files(entries, outdir, out):
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as exc:
        out.write("\n[!] could not create %s: %s\n" % (outdir, exc))
        return

    clear_lines, machine_lines = [], []
    users = set()

    # DPAPI lines carry no username, so the account shown there is a label this
    # script invented. Labels do not belong in a username list.
    synthetic = ("(unattributed)", "(principal in blob)")
    for e in entries:
        if (e.bare_user and e.bare_user not in synthetic
                and not e.kind.startswith("DPAPI")):
            users.add(e.bare_user.lower())

        if e.kind == "cleartext password" and e.tier != NOISE:
            clear_lines.append(e.value)
        if e.is_machine and e.tier != NOISE:
            machine_lines.append("%s:%s:%s" % (e.account, e.kind, e.value))

    # Hash files live in the crack stage now: one file per hashcat mode,
    # accumulated across runs. These three are per-run context only.
    files = [
        ("cleartext.txt", dedupe_keep_order(clear_lines), None,
         "one password per line, ready to spray"),
        ("users.txt", sorted(users), None,
         "unique usernames, deduped + lowercased"),
        ("machine.txt", dedupe_keep_order(machine_lines), None,
         "machine account material"),
    ]

    width = term_width()
    out.write("\n%s %s\n" % (
        c(" FILES ", CYAN, BOLD) if _COLOUR else "[FILES]",
        c(os.path.abspath(outdir) + "/", DIM)))
    hrule(out, width, CYAN)

    for name, lines, mode, blurb in files:
        path = os.path.join(outdir, name)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                for ln in lines:
                    fh.write(ln + "\n")
        except OSError as exc:
            out.write("  %-15s %s\n" % (name, c("write failed: %s" % exc, RED)))
            continue
        modestr = ("-m %s" % mode) if mode else ""
        out.write("  %s %s %s  %s\n" % (
            c("%-15s" % name, BOLD if lines else DIM),
            c("%4d" % len(lines), WHITE if lines else DIM),
            c("%-14s" % modestr, GREEN if mode else DIM),
            c(blurb, DIM)))



def dedupe_keep_order(items):
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


# --------------------------------------------------------------------------
# pipeline
# --------------------------------------------------------------------------

def triage(text):
    entries, unparsed, hosts = parse_blob(text)
    for e in entries:
        detect_scope(e, hosts)
        classify(e)
    apply_dedupe(entries)
    return entries, unparsed


# --------------------------------------------------------------------------
# selftest
# --------------------------------------------------------------------------

SAMPLE = r"""
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::
SMB         192.168.1.5     445    HOST01             svc_backup:1104:aad3b435b51404eeaad3b435b51404ee:64f12cddaa88057e06a81b54e73b949b:::
[+] CORP\jsmith 25d55ad283aa400af464c76d713c07ad
CORP\adm_helen:e19ccf75ee54e06b06a5907af13cef42
SMB         192.168.1.5     445    HOST01             $DCC2$10240#svc_backup#f3a1c0d4e5b6978a0b1c2d3e4f506172: (2024-03-02 11:04:55)
MSCACHE  $DCC2$10240#lonelyuser#0123456789abcdef0123456789abcdef
CORP\HOST01$:aes256-cts-hmac-sha1-96:7f2b1c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809
CORP\HOST01$:aes128-cts-hmac-sha1-96:1a2b3c4d5e6f708192a3b4c5d6e7f809
CORP\HOST01$:des-cbc-md5:a1b2c3d4e5f60718
HOST01$:plain_password_hex:4a0055003e00760071004b005a002400390073006f00680040003c00
dpapi_machinekey:0xdeadbeefcafebabe1234567890abcdef11223344
dpapi_userkey:0x00112233445566778899aabbccddeeff00112233
CORP\alice:Summer2024!Rocks
aad3b435b51404eeaad3b435b51404ee
$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db01.corp.local:1433*$aabbccdd$eeff0011223344556677
$krb5asrep$23$noPreauthUser@CORP.LOCAL:aabbccdd$eeff00112233445566778899
weird_secret_blob:{AES256}:zzzz-not-hex-at-all:::
"""


CRACK_SAMPLE = r"""
Administrator:500:aad3b435b51404eeaad3b435b51404ee:e3f1a7c25d9b408e6a1c3f80b27d5591:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
CORP\jsmith 25d55ad283aa400af464c76d713c07ad
CORP\bob:e19ccf75ee54e06b06a5907af13cef42
HOST01$:aad3b435b51404eeaad3b435b51404ee:b4c9e1d70a2f5638ac91de4470bb2f10:::
SMB  192.168.1.5  445  HOST01  $DCC2$10240#dwilson#9988776655443322110099aabbccddee: (2024-01-01 00:00:00)
CORP\HOST01$:aes256-cts-hmac-sha1-96:7f2b1c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809
dpapi_machinekey:0xdeadbeefcafebabe1234567890abcdef11223344
$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/db01:1433*$aabbccdd$eeff0011223344556677
$krb5asrep$23$noPre@CORP.LOCAL:aabbccdd$eeff00112233445566778899
CORP\bob:SuperSecret1
"""


def selftest_crack(check):
    """Persistent stage: mixed input, repeat runs, potfile on and off,
    empty-password skip, known-plaintext exclusion."""
    devnull = open(os.devnull, "w")
    ents, unp = triage(CRACK_SAMPLE)

    with tempfile.TemporaryDirectory() as td:
        crack_stage(ents, unp, td, devnull, potfile_paths=[], quiet=True)

        def body(name):
            return read_lines(os.path.join(td, name))

        ntlm = body("crack_ntlm_m1000.txt")
        check("CRACK NTLM file gets user:hash, no RID, no LM",
              ntlm and all(len(l.rsplit(":", 1)[1]) == 32 and ":::" not in l
                           for l in ntlm), "%s" % ntlm[:2])
        check("CRACK SAM quad normalised",
              "Administrator:e3f1a7c25d9b408e6a1c3f80b27d5591" in ntlm)
        check("CRACK space-separated lsassy form normalised",
              "jsmith:25d55ad283aa400af464c76d713c07ad" in ntlm)
        check("CRACK machine account kept OUT of the NTLM crack file",
              not any(l.split(":")[0].endswith("$") for l in ntlm), "%s" % ntlm)
        check("CRACK machine NT hash routed to machine_material instead",
              any("b4c9e1d70a2f5638ac91de4470bb2f10" in l
                  for l in read_lines(os.path.join(td, MACHINE_MATERIAL))))
        check("CRACK DOMAIN\\ prefix stripped from username",
              not any("\\" in l for l in ntlm), "%s" % ntlm)
        check("CRACK empty-password NT excluded",
              not any(EMPTY_NT in l for l in ntlm))
        check("CRACK empty-LM constant never written",
              not any(EMPTY_LM in l for l in ntlm))
        check("CRACK known-plaintext account excluded",
              not any(l.startswith("bob:") for l in ntlm), "%s" % ntlm)

        dcc2 = body("crack_dcc2_m2100.txt")
        check("CRACK DCC2 file holds bare blobs only",
              dcc2 == ["$DCC2$10240#dwilson#9988776655443322110099aabbccddee"],
              "%s" % dcc2)
        check("CRACK TGS and ASREP in separate files",
              body("crack_krb5tgs_m13100.txt")[0].startswith("$krb5tgs")
              and body("crack_krb5asrep_m18200.txt")[0].startswith("$krb5asrep"))
        check("CRACK no file mixes two hash formats",
              all(len({l.split("$")[1] if l.startswith("$") else "ntlm"
                       for l in body(f)}) <= 1
                  for f in ("crack_ntlm_m1000.txt", "crack_dcc2_m2100.txt",
                            "crack_krb5tgs_m13100.txt",
                            "crack_krb5asrep_m18200.txt")))

        mm = body(MACHINE_MATERIAL)
        check("CRACK aes256/dpapi routed to machine_material, not a hash file",
              any("aes256" in l for l in mm) and any("DPAPI" in l for l in mm)
              and not any("aes256" in l or "dpapi" in l.lower() for l in ntlm))

        man = load_json(os.path.join(td, MANIFEST), {})
        rec = man.get("b4c9e1d70a2f5638ac91de4470bb2f10", {})
        check("CRACK manifest records the stripped scope",
              rec.get("scopes") == ["SAM-local"], "%s" % rec.get("scopes"))
        jrec = man.get("25d55ad283aa400af464c76d713c07ad", {})
        check("CRACK manifest keeps DOMAIN\\user the crack file lost",
              jrec.get("scopes") == ["CORP\\jsmith"], "%s" % jrec.get("scopes"))
        check("CRACK manifest carries first_seen + source line",
              rec.get("first_seen") and rec.get("sources"))
        ansi_ents, _ = triage("\x1b[1;32mCORP\\ann\x1b[0m:"
                              "aa11bb22cc33dd44ee55ff6677889911\n")
        with tempfile.TemporaryDirectory() as t2:
            crack_stage(ansi_ents, [], t2, devnull, potfile_paths=[], quiet=True)
            m2 = load_json(os.path.join(t2, MANIFEST), {})
            check("CRACK manifest source lines are ANSI-stripped",
                  all("\x1b" not in x for r in m2.values()
                      for x in r.get("sources", [])))

        # idempotency: the same dump twice must be byte-identical
        before = {f: open(os.path.join(td, f), "rb").read()
                  for f in os.listdir(td) if f.startswith("crack_")}
        crack_stage(ents, unp, td, devnull, potfile_paths=[], quiet=True)
        after = {f: open(os.path.join(td, f), "rb").read()
                 for f in os.listdir(td) if f.startswith("crack_")}
        check("CRACK second identical run is byte-identical", before == after,
              "%s" % [f for f in before if before[f] != after.get(f)])

        # a third run adds only what is new, and keeps the old entries
        extra, _ = triage("CORP\\newguy:aa11bb22cc33dd44ee55ff6677889900\n")
        crack_stage(extra, [], td, devnull, potfile_paths=[], quiet=True)
        ntlm3 = body("crack_ntlm_m1000.txt")
        check("CRACK later run preserves earlier entries",
              "Administrator:e3f1a7c25d9b408e6a1c3f80b27d5591" in ntlm3
              and "newguy:aa11bb22cc33dd44ee55ff6677889900" in ntlm3)
        check("CRACK merged file stays sorted", ntlm3 == sorted(ntlm3))

        # a machine account written by an earlier version is cleaned out
        with open(os.path.join(td, "crack_ntlm_m1000.txt"), "a") as fh:
            fh.write("LEGACY$:cc33dd44ee55ff6677889900aa11bb22\n")
        crack_stage(ents, unp, td, devnull, potfile_paths=[], quiet=True)
        check("CRACK legacy machine entry evicted from the NTLM file",
              not any(l.startswith("LEGACY$:")
                      for l in body("crack_ntlm_m1000.txt")))

        # potfile present: cracked hash drops out and is reported
        pot = os.path.join(td, "fake.potfile")
        with open(pot, "w") as fh:
            fh.write("e3f1a7c25d9b408e6a1c3f80b27d5591:Autumn2019\n")
        res = crack_stage(ents, unp, td, devnull, potfile_paths=[pot], quiet=True)
        ntlm4 = body("crack_ntlm_m1000.txt")
        check("CRACK potfile hit removed from crack file",
              not any(l.startswith("Administrator:") for l in ntlm4))
        check("CRACK potfile hit reported as already cracked",
              any("already cracked" in m and "Autumn2019" in m
                  for _, m in res["decisions"]))
        check("CRACK missing potfile handled silently",
              Potfile.load(["/nonexistent/nope.potfile"]).path is None)
        check("CRACK unreadable potfile handled silently",
              Potfile.load([td]).path is None)     # a directory, not a file

    # read-only output dir: clear error, no traceback
    with tempfile.TemporaryDirectory() as ro:
        sub = os.path.join(ro, "locked")
        os.makedirs(sub)
        os.chmod(sub, 0o500)
        try:
            import io
            buf = io.StringIO()
            r = crack_stage(ents, [], sub, buf, potfile_paths=[], quiet=True)
            check("CRACK read-only outdir errors cleanly",
                  r is None and "not writable" in buf.getvalue(),
                  buf.getvalue()[:60])
        finally:
            os.chmod(sub, 0o700)
    devnull.close()


def selftest_robustness(check):
    """Hostile input. Nothing here may raise, and nothing may hang: this runs
    during an exam, where a wedged script costs more than a wrong answer."""
    import io
    import time

    def survives(text):
        """Full pipeline including both file stages. Returns True if no raise."""
        try:
            ents, unp = triage(text)
            buf = io.StringIO()
            render(ents, unp, buf, verbose=True, show_noise=True,
                   show_unparsed=True)
            render_footer(ents, buf, verbose=True)
            with tempfile.TemporaryDirectory() as td:
                write_files(ents, td, buf)
                crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)
            return True
        except Exception:
            return False

    hostile = {
        "empty": "",
        "whitespace": "  \n\t\n",
        "lone colon": ":",
        "colon wall": ":" * 500,
        "lone backslash": "\\",
        "null bytes": "user\x00:pass\x00\n",
        "all control chars": "".join(chr(i) for i in range(32)),
        "unicode account": "DOMAIN\\ünïcødé:pässwörd\n",
        "emoji password": "CORP\\bob:\U0001f383pass\n",
        "CRLF endings": "CORP\\a:pw\r\nCORP\\b:pw2\r\n",
        "CR only": "CORP\\a:pw\rCORP\\b:pw2\r",
        "truncated hash": "CORP\\u:aa11bb22cc33dd44ee55ff667788990\n",
        "uppercase hash": "CORP\\u:AA11BB22CC33DD44EE55FF6677889900\n",
        "malformed dcc2": "$DCC2$$$$#####\n",
        "empty dcc2 user": "$DCC2$10240##aa11bb22cc33dd44ee55ff6677889900\n",
        "truncated krb5": "$krb5tgs$23$\n",
        "huge rid": "u:99999999999999999999:%s:%s:::\n" % (EMPTY_LM, EMPTY_NT),
        "password of colons": "CORP\\u::::::\n",
        "no trailing newline": "CORP\\u:aa11bb22cc33dd44ee55ff6677889900",
        "shell metachars": "CORP\\u:$(rm -rf /);`id`\n",
        "format specifiers": "CORP\\u:%s%n%d\n",
        "broken ansi": "\x1b[999;999mCORP\\u:pw\x1b[\n",
        "windows path as pw": "CORP\\u:C:\\Windows\\Temp\\x.exe\n",
        "1k duplicate lines": "CORP\\u:aa11bb22cc33dd44ee55ff6677889900\n" * 1000,
        "decoded binary": bytes(range(256)).decode("utf-8", "replace"),
    }
    # Field bug: nxc's success marker was being eaten as part of the password,
    # so cleartext.txt held a credential that could never authenticate.
    pw = triage("SMB 1.2.3.4 445 HOST01 [+] example.local\\john.s:CorrectHorseBattery9 "
                "(Pwn3d!)\n")[0]
    check("FIELD (Pwn3d!) stripped from the password",
          pw and pw[0].value == "CorrectHorseBattery9",
          repr(pw[0].value) if pw else "no parse")
    pw2 = triage("SMB 1.2.3.4 445 H [+] d\\u:Pass (Pwn3d!) (SIGNING:True)\n")[0]
    check("FIELD stacked nxc markers all stripped",
          pw2 and pw2[0].value == "Pass", repr(pw2[0].value) if pw2 else "")
    pw3 = triage("CORP\\b:normal (not a marker)\n")[0]
    check("FIELD a real password ending in parens is left alone",
          pw3 and pw3[0].value == "normal (not a marker)",
          repr(pw3[0].value) if pw3 else "")

    dp = triage("dpapi_machinekey:0xaabbccdd11223344\n"
                "SMB 1.2.3.4 445 HOST01 dpapi_machinekey:0xaabbccdd11223344\n")[0]
    check("FIELD same DPAPI key from two lines counts once",
          sum(1 for e in dp if e.tier != NOISE) == 1)

    # Field bug: a plain "user:nthash" list is one of the commonest shapes
    # there is, and it is what this script writes itself. It must round-trip.
    bare = triage("Admin:5d81c04ae72fb316049a8e2f7c31d6b8\n")[0]
    check("FIELD bare 'user:nthash' parses as an NT hash",
          bare and bare[0].kind == "NT hash"
          and bare[0].value == "5d81c04ae72fb316049a8e2f7c31d6b8",
          "%s" % [(x.kind, x.value) for x in bare])
    lone = triage("3a95c72e08b1df46925ac30e71b8f052\n")[0]
    check("FIELD lone 32-hex parses as an unattributed NT hash",
          lone and lone[0].kind == "NT hash" and lone[0].bare_user == "unknown")
    check("FIELD lone empty-LM still reads as LM, not NT",
          triage(EMPTY_LM + "\n")[0][0].kind == "LM hash")

    # round-trip: the crack file this script writes must be re-readable
    with tempfile.TemporaryDirectory() as td:
        e0, u0 = triage(CRACK_SAMPLE)
        crack_stage(e0, u0, td, open(os.devnull, "w"),
                    potfile_paths=[], quiet=True)
        written = read_lines(os.path.join(td, "crack_ntlm_m1000.txt"))
        back, unread = triage("\n".join(written) + "\n")
        check("FIELD crack_ntlm_m1000.txt round-trips back in",
              not unread and len(back) == len(written),
              "%d in, %d back, %d unparsed" % (len(written), len(back),
                                               len(unread)))

    broke = [n for n, t in hostile.items() if not survives(t)]
    check("ROBUST hostile inputs all survive the full pipeline", not broke,
          "raised on: %s" % broke)

    # Catastrophic backtracking guard. RE_BARE_NT once took minutes on this.
    long_line = "CORP\\u:" + "A" * 500000 + "\n"
    t0 = time.time()
    triage(long_line)
    elapsed = time.time() - t0
    check("ROBUST 500KB line parses in under a second (no backtracking)",
          elapsed < 1.0, "took %.2fs" % elapsed)

    over = "x" * (MAX_LINE + 10)
    ents, unp = triage(over + "\n")
    check("ROBUST over-length line goes to UNPARSED, not the regex engine",
          len(unp) == 1 and len(unp[0][1]) <= 500)

    # State files: corrupt, wrong-typed and binary must all be survivable
    for label, blob in (("corrupt", "{not json"),
                        ("wrong type", "[1,2,3]"),
                        ("binary", "\x00\x01\xff")):
        with tempfile.TemporaryDirectory() as td:
            for name in (MANIFEST, KNOWN_PLAINTEXT):
                with open(os.path.join(td, name), "w",
                          errors="replace") as fh:
                    fh.write(blob)
            e2, u2 = triage(CRACK_SAMPLE)
            ok = True
            try:
                crack_stage(e2, u2, td, open(os.devnull, "w"),
                            potfile_paths=[], quiet=True)
            except Exception:
                ok = False
            check("ROBUST %s state file recovers cleanly" % label, ok)

    # A pre-existing crack file full of junk must be healed, not propagated
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "crack_ntlm_m1000.txt"), "w") as fh:
            fh.write("GARBAGE\nbob:zzzz\n::::\n"
                     "good:aa11bb22cc33dd44ee55ff6677889900\n")
        e3, u3 = triage("CORP\\new:bb22cc33dd44ee55ff6677889900aa11\n")
        crack_stage(e3, u3, td, open(os.devnull, "w"),
                    potfile_paths=[], quiet=True)
        got = read_lines(os.path.join(td, "crack_ntlm_m1000.txt"))
        check("ROBUST malformed crack-file lines are dropped on merge",
              all(parse_ntlm_line(l) for l in got), "%s" % got)
        check("ROBUST valid lines survive a heal",
              "good:aa11bb22cc33dd44ee55ff6677889900" in got)


def selftest(out):
    out.write("credtriage --selftest\n")
    out.write("%s\n\n" % THIN)
    entries, unparsed = triage(SAMPLE)

    found = {}
    for e in entries:
        found.setdefault(e.kind, []).append(e)

    checks = []

    def check(label, cond, detail=""):
        checks.append((label, bool(cond), detail))

    # 1. SAM quad
    admin = [e for e in entries if e.bare_user == "Administrator" and e.kind == "NT hash"]
    check("fmt 1  SAM quad -> NT hash parsed", admin)
    check("fmt 1  SAM quad -> LOCAL scope", admin and admin[0].scope == "LOCAL",
          admin[0].scope if admin else "")
    check("fmt 1  Administrator NT -> ACT NOW", admin and admin[0].tier == ACT)

    # RID 500 replays; RID >= 1000 usually does not, so the crack note must
    # appear on the latter and not on the former.
    rid500 = [e for e in entries if e.rid == 500 and e.kind == "NT hash"]
    rid1104 = [e for e in entries if e.rid == 1104 and e.kind == "NT hash"]
    check("PTH   local RID>=1000 warns that PtH is UAC-filtered",
          rid1104 and any("UAC token filtering" in n
                          for n in rid1104[0].notes_at(False)))
    check("PTH   built-in RID 500 carries no such warning",
          rid500 and not any("UAC token filtering" in n
                             for n in rid500[0].notes_at(True)))

    # 2. bare 32-hex NT
    js = [e for e in entries if e.bare_user == "jsmith"]
    check("fmt 2  bare 'DOMAIN\\user <32hex>' parsed", js)
    check("fmt 2  space-separated NT -> ACT NOW", js and js[0].tier == ACT)
    helen = [e for e in entries if e.bare_user == "adm_helen"]
    check("fmt 2  colon-separated NT parsed", helen and helen[0].kind == "NT hash")

    # 3. DCC2 + nxc columns + trailing timestamp
    dcc2 = found.get("MSCache v2 (DCC2)", [])
    check("fmt 3  DCC2 parsed (both)", len(dcc2) == 2, "got %d" % len(dcc2))
    check("fmt 3  nxc prefix + timestamp stripped",
          dcc2 and all(d.value.startswith("$DCC2$") and ")" not in d.value for d in dcc2))

    # 4. kerberos keys
    aes256 = [e for e in entries if e.kind.endswith("aes256-cts-hmac-sha1-96")]
    aes128 = [e for e in entries if e.kind.endswith("aes128-cts-hmac-sha1-96")]
    des = [e for e in entries if e.kind.endswith("des-cbc-md5")]
    check("fmt 4  aes256 parsed", aes256)
    check("fmt 4  aes128 -> NOISE", aes128 and aes128[0].tier == NOISE)
    check("fmt 4  des-cbc-md5 -> NOISE", des and des[0].tier == NOISE)
    check("fmt 4  machine aes256 -> PARK (machine precedence)",
          aes256 and aes256[0].tier == PARK, aes256[0].tier if aes256 else "")

    # 5. machine password
    mp = found.get("machine password (plain_password_hex)", [])
    check("fmt 5  plain_password_hex parsed", mp)
    check("fmt 5  plain_password_hex -> PARK", mp and mp[0].tier == PARK)
    check("fmt 5  machine account flagged", mp and mp[0].is_machine)

    # 6. DPAPI
    dp = [e for e in entries if e.kind.startswith("DPAPI")]
    check("fmt 6  both DPAPI keys parsed", len(dp) == 2, "got %d" % len(dp))
    check("fmt 6  DPAPI -> PARK", dp and all(d.tier == PARK for d in dp))

    # 7. cleartext
    ct = found.get("cleartext password", [])
    check("fmt 7  cleartext parsed", ct)
    check("fmt 7  cleartext value intact",
          ct and ct[0].value == "Summer2024!Rocks", ct[0].value if ct else "")
    check("fmt 7  cleartext -> ACT NOW", ct and ct[0].tier == ACT)

    # 8 / 9. roastables
    tgs = [e for e in entries if e.kind.startswith("kerberoast")]
    asrep = [e for e in entries if e.kind.startswith("as-rep")]
    check("fmt 8  $krb5tgs parsed", tgs)
    check("fmt 8  $krb5tgs -> PARK", tgs and tgs[0].tier == PARK)
    check("fmt 8  TGS principal extracted", tgs and tgs[0].account == "svc_sql",
          tgs[0].account if tgs else "")
    check("fmt 9  $krb5asrep parsed", asrep)
    check("fmt 9  $krb5asrep -> PARK", asrep and asrep[0].tier == PARK)


    # 10. empty LM
    lms = found.get("LM hash", [])
    empties = [e for e in lms if e.value == EMPTY_LM]
    check("fmt 10 empty LM constant seen", empties)
    check("fmt 10 every empty LM -> NOISE", empties and all(e.tier == NOISE for e in empties))
    check("fmt 10 standalone empty LM line parsed",
          any(e.account == "(unattributed)" for e in lms))

    # the dedupe rule
    svc = [d for d in dcc2 if d.bare_user == "svc_backup"]
    lone = [d for d in dcc2 if d.bare_user == "lonelyuser"]
    check("DEDUPE svc_backup DCC2 -> NOISE (NT held)",
          svc and svc[0].tier == NOISE, svc[0].tier if svc else "")
    check("DEDUPE reason string exact",
          svc and svc[0].why == "redundant — NT hash for this account already held")
    check("DEDUPE lonelyuser DCC2 stays PARK",
          lone and lone[0].tier == PARK, lone[0].tier if lone else "")
    check("DEDUPE local-NT vs domain-DCC2 caution raised",
          svc and any("CAUTION" in n for n in svc[0].notes_at(True)))

    # ANSI + graceful failure
    coloured = "\x1b[1;32mCORP\\bob\x1b[0m:\x1b[36mHunter2!\x1b[0m"
    ce, cu = triage(coloured)
    check("ANSI   colour codes stripped",
          ce and ce[0].value == "Hunter2!", ce[0].value if ce else "no parse")
    check("ROBUST credential-shaped unknown -> UNPARSED",
          len(unparsed) == 1, "got %d: %s" % (len(unparsed), [t for _, t in unparsed]))
    check("ROBUST prose with no colon/hex/$ dropped silently",
          not triage("this line is total garbage and should not appear")[1])

    # Real nxc scrollback: prompts, module columns, LSA secrets without a
    # domain prefix. Every one of these was a bug that ate a live credential.
    scroll = (
        "\u250c\u2500\u2500(kali\u327fkali)-[~/oscp/B]\n"
        "\u2514\u2500$ nxc smb 192.168.1.5 -u u -p p --lsa\n"
        "SMB    192.168.1.5 445  HOST01   [*] Windows 10 / Server 2019 Build 19041\n"
        "SMB    192.168.1.5 445  HOST01   cloudbase-init:Sv7pQx2LmNb4Rt8w\n"
        "LSASSY 192.168.1.5 445  HOST01   example.local\\jane.doe:Example_Passphrase_1\n"
        "LSASSY 192.168.1.5 445  HOST01   Saved 16 Kerberos ticket(s) to /home/kali\n"
        "NANODUMP 192.168.1.5 445 HOST01  [+] Created file nano.exe on the \\\\C$\\Windows\\Temp\\\n"
        "NANODUMP 192.168.1.5 445 HOST01  [*] Executing command C:\\Windows\\Temp\\nano.exe\n"
        "SMB    192.168.1.5 445  HOST01   [+] Added 8 SAM hashes to the database\n"
    )
    se, su = triage(scroll)
    sc = [e for e in se if e.kind == "cleartext password"]
    check("SCROLL bare 'name:password' LSA secret parsed",
          any(e.bare_user == "cloudbase-init" for e in sc))
    check("SCROLL LSASSY module column stripped",
          any(e.bare_user == "jane.doe" for e in sc),
          "found: %s" % [e.bare_user for e in sc])
    check("SCROLL both cleartexts -> ACT NOW",
          len(sc) == 2 and all(e.tier == ACT for e in sc), "got %d" % len(sc))
    check("SCROLL prompts + chatter fully suppressed", not su,
          "leaked: %s" % [t for _, t in su])
    check("SCROLL 'C:\\Windows\\Temp' not read as a password",
          not any("Windows" in e.value for e in sc))

    # impacket-secretsdump LSA output. The $MACHINE.ACC line has no RID, and
    # reading its LM field as the NT hash silently corrupted the machine hash.
    sd = (
        "[*] $MACHINE.ACC \n"
        "EXAMPLE\\HOST01$:aad3b435b51404eeaad3b435b51404ee:b4c9e1d70a2f5638ac91de4470bb2f10:::\n"
        "[*] Dumping cached domain logon information (domain/username:hash)\n"
        "EXAMPLE.LOCAL/Administrator:$DCC2$10240#Administrator#7c2e91ab40d5f6839ce17b02a4d8e653: "
        "(2022-11-10 10:06:42+00:00)\n"
        "Administrator:500:aad3b435b51404eeaad3b435b51404ee:e3f1a7c25d9b408e6a1c3f80b27d5591:::\n"
        "[*] NL$KM \n"
        " 0000   F1 9F 8D 0A 3D 6B 2D 13  69 96 2E 4C 32 4D C3 66   ....=k-.i..L2M.f\n"
        "NL$KM:f19f8d0a3d6b2d1369962e4c324dc366d53697ab1f0bf238113edf05aedf3170"
        "c0e397a00831a92ae38848dd2c88865683c9799003d59d28c1be33d60e7bb79b\n"
        "[*] Restoring the disabled state for service RemoteRegistry\n"
    )
    de, du = triage(sd)
    mnt = [e for e in de if e.is_machine and e.kind == "NT hash"]
    check("SDUMP RID-less acct:lm:nt::: splits LM from NT", mnt,
          "no machine NT parsed")
    check("SDUMP machine NT is the NT field, not the LM constant",
          mnt and mnt[0].value == "b4c9e1d70a2f5638ac91de4470bb2f10",
          mnt[0].value if mnt else "")
    ddc = [e for e in de if e.kind == "MSCache v2 (DCC2)"]
    check("SDUMP DCC2 realm qualifier captured",
          ddc and ddc[0].account == "EXAMPLE.LOCAL\\Administrator",
          ddc[0].account if ddc else "")
    check("SDUMP domain DCC2 NOT demoted by a local SAM namesake",
          ddc and ddc[0].tier == PARK, ddc[0].tier if ddc else "")
    nlkm = [e for e in de if e.kind.startswith("NL$KM")]
    check("SDUMP NL$KM parsed and tiered NOISE",
          nlkm and nlkm[0].tier == NOISE)
    check("SDUMP headers, hexdump and service chatter suppressed", not du,
          "leaked: %s" % [t for _, t in du])

    scoped = [e for e in entries if e.scope == "LOCAL"]
    check("SCOPE  at least one LOCAL principal detected", scoped)
    check("SCOPE  machine accounts flagged",
          any(e.is_machine for e in entries))

    selftest_crack(check)
    selftest_robustness(check)

    for label, ok, detail in checks:
        mark = "PASS" if ok else "FAIL"
        line = "  [%s] %s" % (mark, label)
        if detail and not ok:
            line += "   (got: %s)" % detail
        out.write(line + "\n")

    failed = sum(1 for _, ok, _ in checks if not ok)
    out.write("\n%s\n" % THIN)
    out.write("  %d checks, %d passed, %d failed\n"
              % (len(checks), len(checks) - failed, failed))
    return 1 if failed else 0


# --------------------------------------------------------------------------
# persistent crack stage
#
# One file per hashcat mode, never a combined one: hashcat reads the FIRST line
# to infer the hash format and applies that guess to the whole file, so a mixed
# file throws "Token length exception" or, worse, silently skips lines.
#
# Every write is read-merge-dedupe-sort-replace, never a naive append. Appending
# duplicates entries across runs, and a half-finished append leaves a file that
# hashcat will choke on. os.replace() is atomic on POSIX, so a crash mid-run
# leaves the previous good file untouched.
# --------------------------------------------------------------------------

# name, filename, mode, needs --username
CRACK_SPECS = [
    ("NTLM", "crack_ntlm_m1000.txt", MODE_NT, True),
    ("DCC2", "crack_dcc2_m2100.txt", MODE_DCC2, False),
    ("TGS", "crack_krb5tgs_m13100.txt", MODE_TGS, False),
    ("ASREP", "crack_krb5asrep_m18200.txt", MODE_ASREP, False),
]

POTFILE_PATHS = (
    "~/.local/share/hashcat/hashcat.potfile",
    "~/.hashcat/hashcat.potfile",          # pre-6.x layout, still common on Kali
)

MANIFEST = "manifest.json"
KNOWN_PLAINTEXT = "known_plaintext.json"
MACHINE_MATERIAL = "machine_material.txt"
CRACKED_FILE = "cracked.txt"
UNPARSED_LOG = "unparsed.txt"

NT_HEX = re.compile(r"^[0-9a-f]{32}$")


def now_stamp():
    return datetime.datetime.now().isoformat(timespec="seconds")


def atomic_write(path, text):
    """Write via a same-directory temp file, then os.replace. Never truncates
    the live file, so an interrupted run cannot corrupt it."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".credtriage-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else default
    except (OSError, ValueError):
        return default          # missing or corrupt: start clean, never crash


def save_json(path, obj):
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=True) + "\n")


class Potfile(object):
    """hashcat's potfile. Lines are '<hash>:<plaintext>', but a $krb5tgs blob
    can itself contain colons, so lookups match on a known hash prefix rather
    than splitting the line."""

    def __init__(self):
        self.index = {}
        self.path = None
        self.count = 0

    @classmethod
    def load(cls, paths=None):
        p = cls()
        for cand in (paths if paths is not None else POTFILE_PATHS):
            cand = os.path.expanduser(cand)
            try:
                if not os.path.isfile(cand):
                    continue
                with open(cand, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.rstrip("\r\n")
                        if not line or ":" not in line:
                            continue
                        p.index.setdefault(line[:16].lower(), []).append(line)
                        p.count += 1
                p.path = cand
                break
            except OSError:
                continue        # unreadable: behave exactly as if absent
        return p

    def lookup(self, hashval):
        want = hashval.lower() + ":"
        for line in self.index.get(hashval[:16].lower(), ()):
            if line.lower().startswith(want):
                return line[len(hashval) + 1:]
        return None


def original_scope(e):
    """The qualifier the crack file has to throw away. Recorded in the manifest
    so 'domain account or local to one box?' stays answerable afterwards."""
    if e.prefix:
        return "%s\\%s" % (e.prefix, e.bare_user)
    if e.from_sam or e.rid is not None:
        return "SAM-local"
    return "unknown"


def parse_ntlm_line(line):
    """'user:nthash' from an existing crack file. None if malformed."""
    if ":" not in line:
        return None
    user, _, h = line.rpartition(":")
    h = h.strip().lower()
    if not user or not NT_HEX.match(h):
        return None
    return user, h


def merge_crack_file(path, new_lines, keyfn, potfile, reject=None):
    """Read existing + new, drop anything already cracked or rejected, dedupe,
    sort. `reject` also evicts entries a previous run wrote under older rules,
    so changing what belongs in a file cleans up the file.
    Returns (lines, new_count, cracked_dropped, evicted)."""
    existing = read_lines(path)
    merged, cracked = OrderedDict(), []

    for line in existing + list(new_lines):
        key = keyfn(line)
        if key is None:
            continue                       # malformed leftover, silently healed
        if key not in merged:
            merged[key] = line

    kept, evicted = OrderedDict(), 0
    for key, line in merged.items():
        if reject is not None and reject(key):
            evicted += 1
            continue                       # no longer belongs in this file
        h = key[1] if isinstance(key, tuple) else key
        plain = potfile.lookup(h)
        if plain is not None:
            cracked.append((key, plain))
            continue                       # cracked: stop spending GPU on it
        kept[key] = line

    old_keys = set()
    for line in existing:
        k = keyfn(line)
        if k is not None:
            old_keys.add(k)
    new_count = sum(1 for k in kept if k not in old_keys)
    return sorted(kept.values()), new_count, cracked, evicted


def crack_stage(entries, unparsed, outdir, out, potfile_paths=None,
                quiet=False):
    """Accumulate per-mode hashcat files across runs. Returns a result dict."""
    stamp = now_stamp()
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as exc:
        out.write("\n  %s\n" % c("cannot create %s: %s" % (outdir, exc), RED))
        return None
    if not os.access(outdir, os.W_OK):
        out.write("\n  %s\n" % c(
            "%s is not writable — crack files left untouched" % outdir, RED))
        return None

    pot = Potfile.load(potfile_paths)
    manifest = load_json(os.path.join(outdir, MANIFEST), {})
    known = load_json(os.path.join(outdir, KNOWN_PLAINTEXT), {})

    # 1. record this run's plaintexts before deciding any exclusions, so a
    #    password and its hash arriving in the same paste still suppresses
    #    the crack entry.
    for e in entries:
        if e.kind == "cleartext password" and e.tier != NOISE:
            u = e.bare_user.lower()
            if u not in known:
                known[u] = {"password": e.value,
                            "scope": original_scope(e),
                            "first_seen": stamp}

    decisions = []
    buckets = {name: [] for name, _, _, _ in CRACK_SPECS}
    machine_lines = []

    for e in entries:
        # material that cannot be cracked at all never reaches a hashcat file
        if (e.kind.startswith("kerberos key ")
                or e.kind.startswith("DPAPI")
                or e.kind.startswith("NL$KM")
                or e.kind == "machine password (plain_password_hex)"):
            machine_lines.append("%s\t%s\t%s"
                                 % (original_scope(e), e.kind, e.value))
            continue

        if e.kind == "NT hash" and e.tier != NOISE:
            h = e.value.lower()
            if h == EMPTY_LM or not NT_HEX.match(h):
                continue                                   # a field, not a hash
            if e.is_machine:
                # ~120 chars of random UTF-16. No wordlist and no mask will
                # ever reach it, so it is provenance, not a crack candidate.
                machine_lines.append("%s\t%s\t%s"
                                     % (original_scope(e), e.kind, h))
                record_manifest(manifest, h, "machine", e, stamp)
                decisions.append(("machine",
                                  "%s: machine account, routed to %s — never "
                                  "cracks" % (e.bare_user, MACHINE_MATERIAL)))
                continue
            if h == EMPTY_NT:
                decisions.append(("empty", "%s: empty password, no cracking needed"
                                  % e.bare_user))
                continue
            kp = known.get(e.bare_user.lower())
            if kp:
                decisions.append(("plain",
                                  "%s: plaintext already held, excluded from "
                                  "crack file (seen as %s)"
                                  % (e.bare_user, kp.get("scope", "?"))))
                continue
            uname = e.bare_user
            if uname == "unknown":
                rec = manifest.get(h) or {}
                if rec.get("usernames"):
                    uname = rec["usernames"][0]     # seen before, name it
            buckets["NTLM"].append("%s:%s" % (uname, h))
            record_manifest(manifest, h, "NTLM", e, stamp)

        elif e.kind == "MSCache v2 (DCC2)" and e.tier == NOISE:
            if "redundant" in e.why:
                # This dump may have arrived stripped of its realm (a bare
                # mscash file), while an earlier run saw the same blob fully
                # qualified. Trust the recorded qualifier over its absence.
                rec = manifest.get(e.value) or {}
                qualified = [sc for sc in rec.get("scopes", []) if "\\" in sc]
                disputed = any("CAUTION" in n for n in e.notes_at(True))
                if qualified and not e.prefix and disputed:
                    buckets["DCC2"].append(e.value)
                    decisions.append(("machine",
                                      "%s: DCC2 KEPT — manifest recorded it as "
                                      "%s, so the local NT namesake is a "
                                      "different principal"
                                      % (e.bare_user, qualified[0])))
                else:
                    decisions.append(("plain",
                                      "%s: DCC2 withheld, NT hash for this "
                                      "account already held" % e.bare_user))

        elif e.kind == "MSCache v2 (DCC2)" and e.tier == PARK:
            buckets["DCC2"].append(e.value)
            record_manifest(manifest, e.value, "DCC2", e, stamp)

        elif e.kind.startswith("kerberoast") and e.tier != NOISE:
            buckets["TGS"].append(e.value)
            record_manifest(manifest, e.value, "TGS", e, stamp)

        elif e.kind.startswith("as-rep") and e.tier != NOISE:
            buckets["ASREP"].append(e.value)
            record_manifest(manifest, e.value, "ASREP", e, stamp)

    results = []
    all_cracked = []
    for name, fname, mode, needs_user in CRACK_SPECS:
        path = os.path.join(outdir, fname)
        keyfn = (lambda ln: (lambda p: p if p else None)(parse_ntlm_line(ln))) \
            if name == "NTLM" else (lambda ln: ln)
        # machine accounts written by an earlier version get evicted here
        reject = ((lambda k: isinstance(k, tuple) and k[0].endswith("$"))
                  if name == "NTLM" else None)
        try:
            lines, new_count, cracked, evicted = merge_crack_file(
                path, buckets[name], keyfn, pot, reject=reject)
            if evicted:
                decisions.append(("machine",
                                  "%s: %d machine account(s) removed from an "
                                  "earlier run" % (fname, evicted)))
            atomic_write(path, "".join(l + "\n" for l in lines))
        except OSError as exc:
            out.write("  %s\n" % c("%s: write failed: %s" % (fname, exc), RED))
            continue
        for key, plain in cracked:
            if isinstance(key, tuple):
                who, hv = key
            else:
                who, hv = short_blob_owner(key, manifest), key
            all_cracked.append((who, hv, plain))
            decisions.append(("cracked", "%s:%s  [already cracked]" % (who, plain)))
        results.append((fname, path, len(lines), new_count, mode, needs_user))

    # Cracked pairs live here permanently. The crack files deliberately drop
    # them so hashcat does not re-attack solved hashes, but that also means
    # `--show` on those files prints nothing — this is where the answers are.
    cracked_path = os.path.join(outdir, CRACKED_FILE)
    if all_cracked:
        try:
            merged = set(read_lines(cracked_path))
            for who, h, plain in all_cracked:
                merged.add("%s:%s:%s" % (who, h, plain))
            atomic_write(cracked_path, "".join(l + "\n" for l in sorted(merged)))
        except OSError:
            pass

    # non-crackable material, accumulated the same way
    mm_path = os.path.join(outdir, MACHINE_MATERIAL)
    try:
        mm = sorted(set(read_lines(mm_path)) | set(machine_lines))
        atomic_write(mm_path, "".join(l + "\n" for l in mm))
    except OSError:
        mm = []

    # unparsed is a log, not a data set: it keeps every run's leftovers with a
    # timestamp so a parser regression is visible after the fact
    if unparsed:
        try:
            with open(os.path.join(outdir, UNPARSED_LOG), "a",
                      encoding="utf-8") as fh:
                fh.write("# run %s\n" % stamp)
                for ln, text in unparsed:
                    fh.write("%-6d %s\n" % (ln, text))
        except OSError:
            pass

    try:
        save_json(os.path.join(outdir, MANIFEST), manifest)
        save_json(os.path.join(outdir, KNOWN_PLAINTEXT), known)
    except OSError as exc:
        out.write("  %s\n" % c("state files not saved: %s" % exc, RED))

    if not quiet:
        report_crack_stage(results, decisions, pot, outdir, len(mm),
                           len(unparsed), out,
                           cracked_count=len(read_lines(cracked_path)))
    return {"results": results, "decisions": decisions,
            "manifest": manifest, "known": known, "potfile": pot}


def record_manifest(manifest, hashval, kind, e, stamp):
    """hash -> who it belongs to, where it came from, when first seen. The
    crack file cannot carry this: it is exactly what gets stripped."""
    rec = manifest.get(hashval)
    if rec is None:
        rec = {"type": kind, "usernames": [], "scopes": [],
               "sources": [], "first_seen": stamp}
        manifest[hashval] = rec
    for field, val in (("usernames", e.bare_user),
                       ("scopes", original_scope(e)),
                       ("sources", strip_ansi(e.raw).strip()[:200])):
        if val and val not in rec[field]:
            rec[field].append(val)


def short_blob_owner(blob, manifest):
    rec = manifest.get(blob)
    if rec and rec.get("usernames"):
        return rec["usernames"][0]
    return blob[:28] + "..."


def report_crack_stage(results, decisions, pot, outdir, mm_count,
                       unparsed_count, out, cracked_count=0):
    width = term_width()
    out.write("\n%s %s\n" % (
        c(" CRACK FILES ", GREEN, BOLD) if _COLOUR else "[CRACK FILES]",
        c("accumulated across runs, one file per mode", DIM)))
    hrule(out, width, GREEN)

    for fname, path, total, new_count, mode, needs_user in results:
        newtag = ("+%d new" % new_count) if new_count else "no change"
        out.write("  %s %s %s\n" % (
            c("%-26s" % fname, BOLD if total else DIM),
            c("%4d" % total, WHITE if total else DIM),
            c(newtag, GREEN if new_count else DIM)))
        if total:
            ap = os.path.abspath(path)
            u = "--username " if needs_user else ""
            out.write("    %s %s\n" % (
                c("crack", DIM),
                c("hashcat -m %d %s%s <WORDLIST>" % (mode, u, ap), CYAN)))
            out.write("    %s %s\n" % (
                c("show ", DIM),
                c("hashcat -m %d %s%s --show" % (mode, u, ap), CYAN)))

    if decisions:
        seen_msgs = set()
        deduped = []
        for kind, msg in decisions:
            if msg not in seen_msgs:
                seen_msgs.add(msg)
                deduped.append((kind, msg))
        decisions = deduped
        out.write("\n  %s\n" % c("decisions", BOLD))
        for kind, msg in decisions:
            style = GREEN if kind == "cracked" else (
                CYAN if kind == "machine" else YELLOW)
            for i, seg in enumerate(wrap(msg, width - 6)):
                out.write("    %s\n" % c(seg if i == 0 else "  " + seg, style))

    out.write("\n  %s\n" % c(
        "potfile: %s (%d entries)" % (pot.path, pot.count) if pot.path
        else "potfile: none found — nothing marked as already cracked", DIM))
    if cracked_count:
        out.write("  %s\n" % c(
            "%s: %d solved pair(s) — user:hash:password. The crack files omit "
            "these on purpose, so this is where --show would have looked."
            % (CRACKED_FILE, cracked_count), GREEN))
    if mm_count:
        out.write("  %s\n" % c(
            "%s: %d line(s) — AES keys, DPAPI, machine passwords. Not "
            "crackable, kept out of every hashcat file."
            % (MACHINE_MATERIAL, mm_count), DIM))
    if unparsed_count:
        out.write("  %s\n" % c("%s: %d line(s) appended with this run's timestamp"
                               % (UNPARSED_LOG, unparsed_count), DIM))
    out.write("  %s\n" % c(
        "--show reads the potfile and prints username:password for what is "
        "already broken.", DIM))
    out.write("  %s\n" % c(
        "--potfile-disable throws those results away. Do not use it.", DIM))


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Offline triage of mixed credential-dump output. "
                    "Sorts material by how many steps sit between you and a login.",
        epilog="It sorts. You decide.",
    )
    ap.add_argument("-f", "--file", help="read from a file instead of stdin")
    ap.add_argument("-o", "--outdir", default="triage_out",
                    help="output directory (default: ./triage_out)")
    ap.add_argument("--no-files", action="store_true",
                    help="report to the terminal only, write nothing to disk")
    ap.add_argument("-n", "--noise", action="store_true",
                    help="expand the NOISE tier (hidden by default)")
    ap.add_argument("-u", "--unparsed", action="store_true",
                    help="expand the UNPARSED list (hidden by default)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="every note, every source line, noise included")
    ap.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                    help="colour output (default: auto; NO_COLOR is honoured)")
    ap.add_argument("--selftest", action="store_true",
                    help="run embedded samples for all 10 formats and exit")
    args = ap.parse_args(argv)

    use_colour(args.color)
    out = sys.stdout

    if args.selftest:
        return selftest(out)

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            sys.stderr.write("[!] cannot read %s: %s\n" % (args.file, exc))
            return 2
    else:
        banner(out)
        try:
            # read bytes, not text: a dump pasted from a terminal can carry
            # stray non-UTF-8 (latin-1 passwords, truncated multibyte), and
            # sys.stdin.read() would die on it before we parsed a single line
            buf = getattr(sys.stdin, "buffer", None)
            if buf is not None:
                text = buf.read().decode("utf-8", errors="replace")
            else:
                text = sys.stdin.read()
        except KeyboardInterrupt:
            sys.stderr.write("\n[!] interrupted\n")
            return 130
        except (OSError, ValueError) as exc:
            sys.stderr.write("[!] could not read stdin: %s\n" % exc)
            return 2

    if not text.strip():
        sys.stderr.write("[!] no input in %s\n"
                         % (args.file if args.file else "stdin"))
        return 2

    entries, unparsed = triage(text)

    if not entries and not unparsed:
        out.write("\nNothing recognisable in that input.\n")
        return 0

    render(entries, unparsed, out,
           verbose=args.verbose,
           show_noise=args.noise or args.verbose,
           show_unparsed=args.unparsed or args.verbose)
    if not args.no_files:
        write_files(entries, args.outdir, out)
        crack_stage(entries, unparsed, args.outdir, out)
    render_footer(entries, out, verbose=args.verbose)
    return 0


if __name__ == "__main__":
    try:
        _code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        # someone piped us into `head` or quit the pager. Point the remaining
        # writes at /dev/null so the interpreter's shutdown flush stays quiet.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        _code = 0
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] interrupted\n")
        _code = 130
    sys.exit(_code)
