#!/usr/bin/env python3
"""Adversarial harness for credtriage. Anything that raises is a bug."""
import importlib.util, io, json, os, random, string, subprocess, sys, tempfile, traceback

TARGET = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "credtriage.py")

spec = importlib.util.spec_from_file_location("ct", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py"))
ct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ct)

FAILS = []
PASSES = [0]

def probe(name, fn):
    try:
        fn()
        PASSES[0] += 1
    except Exception:
        FAILS.append((name, traceback.format_exc()))

def run_pipeline(text, outdir=None):
    """Full path: parse -> classify -> render -> both file stages."""
    ents, unp = ct.triage(text)
    buf = io.StringIO()
    ct.render(ents, unp, buf, verbose=True, show_noise=True, show_unparsed=True)
    ct.render_footer(ents, buf, verbose=True)
    if outdir:
        ct.write_files(ents, outdir, buf)
        ct.crack_stage(ents, unp, outdir, buf, potfile_paths=[], quiet=False)
    return buf.getvalue()

# ---------------------------------------------------------------- input fuzz
NASTY = {
    "empty": "",
    "whitespace only": "   \n\t\n   \n",
    "single char": "x",
    "single colon": ":",
    "only colons": "::::::::::::",
    "colons + newlines": ":\n::\n:::\n::::\n",
    "lone backslash": "\\",
    "backslash colon": "\\:",
    "null bytes": "user\x00:pass\x00word\n",
    "control chars": "".join(chr(i) for i in range(32)) + "\n",
    "high unicode": "DOMAIN\\ünïcødé:pässwörd✓\n",
    "emoji password": "CORP\\bob:🎃🔥pass\n",
    "rtl text": "CORP\\user:\u202ereversed\n",
    "CRLF": "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\r\n",
    "CR only": "CORP\\a:pw\rCORP\\b:pw2\r",
    "tabs not spaces": "SMB\t1.2.3.4\t445\tHOST\tCORP\\u:aa11bb22cc33dd44ee55ff6677889900\n",
    "truncated hash 31": "CORP\\u:aa11bb22cc33dd44ee55ff667788990\n",
    "truncated hash 33": "CORP\\u:aa11bb22cc33dd44ee55ff66778899001\n",
    "uppercase hash": "CORP\\u:AA11BB22CC33DD44EE55FF6677889900\n",
    "mixed case hash": "CORP\\u:Aa11Bb22Cc33Dd44Ee55Ff6677889900\n",
    "dcc2 no hash": "$DCC2$10240#user#\n",
    "dcc2 empty user": "$DCC2$10240##aa11bb22cc33dd44ee55ff6677889900\n",
    "dcc2 malformed": "$DCC2$$$$#####\n",
    "dcc2 huge iter": "$DCC2$999999999999999999#u#aa11bb22cc33dd44ee55ff6677889900\n",
    "krb5 truncated": "$krb5tgs$23$\n",
    "krb5 no dollar end": "$krb5asrep$\n",
    "sam negative rid": "user:-1:aad3b435b51404eeaad3b435b51404ee:aa11bb22cc33dd44ee55ff6677889900:::\n",
    "sam huge rid": "user:99999999999999999999:aad3b435b51404eeaad3b435b51404ee:aa11bb22cc33dd44ee55ff6677889900:::\n",
    "password with colons": "CORP\\u:pa:ss:wo:rd\n",
    "password all colons": "CORP\\u::::::\n",
    "empty password": "CORP\\u:\n",
    "username only": "CORP\\u\n",
    "very long line": "CORP\\u:" + "A" * 1000000 + "\n",
    "very long username": "CORP\\" + "u" * 100000 + ":pw\n",
    "many fields": "a:" * 10000 + "\n",
    "deep ansi": "\x1b[1;32m" * 5000 + "CORP\\u:pw" + "\x1b[0m" * 5000 + "\n",
    "malformed ansi": "\x1b[999;999;999mCORP\\u:pw\x1b[\n",
    "osc sequence": "\x1b]0;title\x07CORP\\u:pw\n",
    "1000 dup lines": "CORP\\u:aa11bb22cc33dd44ee55ff6677889900\n" * 1000,
    "10k distinct": "".join("CORP\\u%d:%032x\n" % (i, i) for i in range(10000)),
    "no trailing newline": "CORP\\u:aa11bb22cc33dd44ee55ff6677889900",
    "form feed": "\x0cCORP\\u:pw\n",
    "nul in middle": "CORP\\u:pw\x00more\n",
    "only ansi": "\x1b[0m\x1b[1m\x1b[31m\n",
    "windows path pw": "CORP\\u:C:\\Windows\\Temp\\x.exe\n",
    "url pw": "CORP\\u:http://evil/a?b=c\n",
    "json in pw": 'CORP\\u:{"a":1,"b":[2,3]}\n',
    "shell metachars": "CORP\\u:$(rm -rf /);`id`|nc\n",
    "format string": "CORP\\u:%s%s%n%d\n",
    "regex bomb": "CORP\\u:" + "a" * 50 + "!" * 50 + "\n",
    "nested prompt": "\u250c\u2500\u2500(a)-[b]\n\u2514\u2500$ \u2514\u2500$ echo\n",
    "hexdump only": " 0000   F1 9F 8D 0A 3D 6B 2D 13  69 96 2E 4C 32 4D C3 66   ....=k-.i\n",
}

for name, payload in NASTY.items():
    probe("input: " + name, lambda p=payload: run_pipeline(p))

# random binary-ish fuzz
random.seed(1337)
for i in range(300):
    n = random.randint(0, 300)
    junk = "".join(random.choice(string.printable + "\x00\x01\xff\u2500\u250c")
                   for _ in range(n))
    probe("random fuzz #%d" % i, lambda j=junk: run_pipeline(j))

# ------------------------------------------------------------ filesystem fuzz
def fs(name, fn):
    with tempfile.TemporaryDirectory() as td:
        probe("fs: " + name, lambda: fn(td))

ents, unp = ct.triage(ct.SAMPLE)
buf = io.StringIO()

fs("outdir is an existing file", lambda td: (
    open(os.path.join(td, "f"), "w").close(),
    ct.crack_stage(ents, unp, os.path.join(td, "f"), buf, potfile_paths=[], quiet=True)))

fs("outdir deep nonexistent path", lambda td:
    ct.crack_stage(ents, unp, os.path.join(td, "a/b/c/d"), buf, potfile_paths=[], quiet=True))

fs("corrupt manifest json", lambda td: (
    os.makedirs(td, exist_ok=True),
    open(os.path.join(td, "manifest.json"), "w").write("{not json at all"),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("manifest is a json list", lambda td: (
    open(os.path.join(td, "manifest.json"), "w").write("[1,2,3]"),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("manifest is binary", lambda td: (
    open(os.path.join(td, "manifest.json"), "wb").write(bytes(range(256))),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("known_plaintext corrupt", lambda td: (
    open(os.path.join(td, "known_plaintext.json"), "w").write("nope"),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("crack file is binary", lambda td: (
    open(os.path.join(td, "crack_ntlm_m1000.txt"), "wb").write(bytes(range(256)) * 100),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("crack file is a directory", lambda td: (
    os.makedirs(os.path.join(td, "crack_ntlm_m1000.txt")),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True)))

fs("crack file unreadable", lambda td: (
    open(os.path.join(td, "crack_ntlm_m1000.txt"), "w").write("a:b\n"),
    os.chmod(os.path.join(td, "crack_ntlm_m1000.txt"), 0o000),
    ct.crack_stage(ents, unp, td, buf, potfile_paths=[], quiet=True),
    os.chmod(os.path.join(td, "crack_ntlm_m1000.txt"), 0o644)))

fs("potfile is binary", lambda td: (
    open(os.path.join(td, "p"), "wb").write(bytes(range(256)) * 50),
    ct.crack_stage(ents, unp, td, buf,
                   potfile_paths=[os.path.join(td, "p")], quiet=True)))

fs("potfile empty", lambda td: (
    open(os.path.join(td, "p"), "w").close(),
    ct.crack_stage(ents, unp, td, buf,
                   potfile_paths=[os.path.join(td, "p")], quiet=True)))

fs("potfile huge lines", lambda td: (
    open(os.path.join(td, "p"), "w").write(("x" * 100000 + ":pw\n") * 20),
    ct.crack_stage(ents, unp, td, buf,
                   potfile_paths=[os.path.join(td, "p")], quiet=True)))

fs("potfile no colons", lambda td: (
    open(os.path.join(td, "p"), "w").write("nocolonhere\nanother\n"),
    ct.crack_stage(ents, unp, td, buf,
                   potfile_paths=[os.path.join(td, "p")], quiet=True)))

fs("unparsed log unwritable", lambda td: (
    os.makedirs(os.path.join(td, "d")),
    ct.crack_stage(ents, [(1, "junk")], os.path.join(td, "d"), buf,
                   potfile_paths=[], quiet=True)))

fs("write_files into read-only dir", lambda td: (
    os.makedirs(os.path.join(td, "ro")),
    os.chmod(os.path.join(td, "ro"), 0o500),
    ct.write_files(ents, os.path.join(td, "ro"), buf),
    os.chmod(os.path.join(td, "ro"), 0o700)))

fs("empty entry list", lambda td: (
    ct.write_files([], td, buf),
    ct.crack_stage([], [], td, buf, potfile_paths=[], quiet=False)))

# ---------------------------------------------------------------- CLI surface
def cli(name, args, stdin=b"", expect_no_traceback=True):
    def go():
        p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py")] + args,
                           input=stdin, capture_output=True, timeout=120)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        if "Traceback" in out:
            raise AssertionError("traceback:\n" + out[-1500:])
    probe("cli: " + name, go)

with tempfile.TemporaryDirectory() as td:
    cli("no args, empty stdin", ["--no-files"], b"")
    cli("binary stdin", ["--no-files"], bytes(range(256)) * 200)
    cli("invalid utf8 stdin", ["--no-files"], b"\xff\xfe\x00bad\xc3\x28\n")
    cli("-f missing file", ["-f", "/nope/nope.txt"])
    cli("-f a directory", ["-f", "/tmp"])
    cli("-f /dev/null", ["-f", "/dev/null"])
    cli("outdir under /proc", ["-f", "/dev/null", "-o", "/proc/x/y"])
    cli("all flags at once", ["-f", "/dev/null", "-n", "-u", "-v",
                              "--color=always", "-o", td])
    cli("selftest", ["--selftest"])

# broken pipe: the classic `| head` crash
def broken_pipe():
    p1 = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py"),
                           "-f", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py"), "--no-files"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p2 = subprocess.Popen(["head", "-2"], stdin=p1.stdout,
                          stdout=subprocess.DEVNULL)
    p1.stdout.close()
    p2.wait()
    err = p1.stderr.read().decode("utf-8", "replace")
    p1.wait()
    if "Traceback" in err or "BrokenPipe" in err:
        raise AssertionError("broken pipe leaked:\n" + err[-800:])
probe("cli: piped into head (SIGPIPE)", broken_pipe)

# narrow / wide terminals
for cols in ("1", "5", "20", "40", "10000"):
    probe("term width %s" % cols, lambda c=cols: subprocess.run(
        [sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py"), "-f", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "credtriage.py"), "--no-files"],
        env=dict(os.environ, COLUMNS=c), capture_output=True, timeout=60, check=True))

# ------------------------------------------------------------------- verdict
print("=" * 70)
print("  %d probes passed, %d failed" % (PASSES[0], len(FAILS)))
print("=" * 70)
for name, tb in FAILS[:12]:
    print("\n### FAIL: %s\n%s" % (name, tb[-1400:]))
sys.exit(1 if FAILS else 0)
