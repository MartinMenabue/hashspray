# hashspray

Spray a known NT hash (or a list of hashes) across a list of users to find
**hash / password reuse** on a Windows target. Built for Windows CTF machines.

The idea: you've dumped or cracked one hash (a service account, a cached
cred, whatever). Who *else* uses that same password? `hashspray` answers that
by trying the hash against every username you give it and reporting which ones
authenticate.

## How it works

Two transports, auto-selected per target:

| method     | how                                   | use when                                   |
|------------|---------------------------------------|--------------------------------------------|
| `kerberos` | AS-REQ pre-auth (TGT request) to a DC | domain-joined box / domain accounts        |
| `smb`      | NTLM pass-the-hash to SMB (445)       | standalone box / local SAM accounts        |

`auto` picks `kerberos` if TCP/88 is open on the target, otherwise `smb`.

Instead of guessing from timeouts, hashspray reads the authentication result
and classifies each attempt precisely:

- **HIT** — the hash authenticated (reuse found). SMB hits are also checked for
  local-admin rights (`Pwn3d!`) via a tree connect to `ADMIN$`.
- **expired** — hash is correct but the password has expired. Still a hit.
- **restricted** — hash is correct but this logon type is not allowed here
  (e.g. `LOGON_TYPE_NOT_GRANTED`). Still tells you the hash is valid.
- **LOCKED/DISABLED** — account exists but is locked or disabled.
- *invalid / no-such-user* — shown only with `-v`.

### Clock skew (Kerberos)

Kerberos rejects authentication when the client clock differs from the DC by
more than ~5 minutes (`KRB_AP_ERR_SKEW`) — a classic HTB gotcha. hashspray
probes the DC's time from the `stime` field of its Kerberos reply, reports the
skew, and **compensates in-process**: it shifts the timestamps impacket puts in
the AS-REQ to match the DC. No `sudo ntpdate`, no touching your system clock.

Disable with `--no-time-sync`; change the warning threshold with
`--skew-threshold`.

## Install

Recommended (isolated, puts a `hashspray` command on your PATH):

```bash
pipx install git+https://github.com/MartinMenabue/hashspray
```

Or run from a clone:

```bash
pip install -r requirements.txt   # just impacket
python3 hashspray.py ...
```

`impacket` is the only dependency; it is not bundled. (If you have a local
impacket clone, `PYTHONPATH=/path/to/impacket python3 hashspray.py ...` works too.)

## Usage

```bash
# domain controller (Kerberos; clock skew handled automatically)
python3 hashspray.py 10.10.10.10 -d corp.local -u users.txt -H <nthash>

# standalone box / local accounts (SMB pass-the-hash)
python3 hashspray.py 10.129.164.185 -u users.txt -H <nthash> -m smb

# -H also accepts a file of hashes (spray many hashes against many users)
python3 hashspray.py 10.10.10.10 -d corp.local -u users.txt -H hashes.txt

# you can specify the number of threads with -t
python3 hashspray.py 10.10.10.10 -d corp.local -u users.txt -H hashes.txt -t 10
```

`-H` is either a single hash or a path to a file of hashes: if the value is an
existing file it's read line by line, otherwise it's treated as one literal
hash. Hashes may be a bare NT hash, `lm:nt`, or full secretsdump
`user:rid:lm:nt:::` lines.

### Options

```
target              target host IP (DC for kerberos, the box for smb)   [positional]
-d, --domain        AD domain / realm (required for kerberos)
-m, --method        auto | kerberos | smb                               (default auto)
-u, --users FILE    one username per line        (or --user NAME)
-H, --hash VALUE    an NT hash, or a path to a file of hashes
-o, --output FILE   write user:hash hits to a file
-t, --threads N     concurrent attempts          (default 1)
    --delay / --jitter   throttle to avoid lockouts
    --stop-on-success    quit on first hit
    --no-time-sync / --skew-threshold   clock-skew behaviour (kerberos)
-v, --verbose       show every attempt, not just hits
```

## Lockout warning

Spraying can lock accounts out. The default is single-threaded with no delay;
against real lockout policies use `--threads 1 --delay`/`--jitter` and mind the
domain's bad-password threshold. On CTF boxes this is rarely an issue.

## Legal

For authorized testing only — CTFs, Hack The Box, and engagements you have
permission to run. Don't point it at anything you don't own or aren't cleared
to test.
