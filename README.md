# rift

[![Telegram](https://img.shields.io/badge/Telegram-Join_Community-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/dencentsociety)

Active Directory recon and pentest automation in a single Rust binary. Point it
at a domain controller, give it whatever you have (nothing, one password, an NT
hash, a handful of accounts) and it enumerates and chains what it finds, from an
unauthenticated foothold to a full attack-path dump.

Recon runs in depth levels. Everything it reports is backed by real
LDAP/Kerberos/SMB code, and results go to the terminal or to JSON/SARIF/HTML and
a DuckDB session history.

## What it does

Five recon levels (`-L 1..5`):

- L1 unauthenticated: port sweep, rootDSE, domain detection, anonymous AS-REP roast
- L2 authenticated: users, groups, computers, password and lockout policy, trusts
- L3 deep: native Kerberoasting (TGS-REQ) and AS-REP roasting, AD CS enumeration with ESC1-8/13/14/15 detection, SMB signing
- L4: BloodHound collection (zip for the GUI), SMB reachability
- L5 full: unconstrained / constrained / RBCD delegation, AdminSDHolder, DCSync rights, LAPS readers, Protected Users

On top of recon:

- exploitation techniques (`--exploit --exploit-type ...`): kerberoast, asrep, timeroast, gpp, laps, dcsync, deleg, rbcd, nopac, spray, acl, cve, adcs
- auto mode (`--auto`): scan, crack what it can, re-scan with the new creds, repeat
- password spray over Kerberos pre-auth, with the delay derived from the domain lockout policy
- Pass-the-Hash, multi-account input (up to six), credentials file
- OPSEC controls: `--stealth`, nmap-style `--noise T1..T5`, fixed LDAP rate limiting
- machine output: JSON, SARIF 2.1 for CI, Markdown/HTML report, CSV, DuckDB history

## Tested against

Developed and verified on a local Windows Server Active Directory lab (a domain
controller with AD CS), across purpose-built configurations for the techniques
above. Checked against a range of pentest and CTF scenarios. It has only ever
been run on AD I own or am authorized to test.

Coverage is wide: the recon levels and exploit types listed above are all wired
to live protocol code, not placeholders.

## Install

Needs a Rust toolchain.

```
git clone https://github.com/dencent444/rift
cd rift
cargo build --release
```

The binary lands at `target/release/rift`.

## External tools

Recon, roasting, gMSA/LAPS reads and the credential hunt run on their own. The
heavier exploitation steps shell out to standard tooling when it is on your
`PATH`, and print the exact command with an install hint when it is not:

- impacket (secretsdump, addcomputer, rbcd, getST, psexec, ...)
- netexec / nxc
- certipy for the AD CS steps
- noPac.py for the noPac chain
- printerbug.py and Rubeus for coercion and delegation

A few exploit types (rbcd, relay, deleg, backup) only detect the condition and
hand you the attack chain to run; the rest execute directly. None of these tools
are needed to build or to run recon.

## Usage

Basic examples. `--dc` and `-d`/`--domain` are the usual anchors; add credentials
as you get them.

Unauthenticated first look:

```
rift --dc 10.0.0.10 -d corp.local -L 1
```

Authenticated recon with one account:

```
rift --dc 10.0.0.10 -d corp.local -u jdoe -p 'Summer2025!' -L 3
```

Pass-the-Hash:

```
rift --dc 10.0.0.10 -d corp.local -u admin --hash <nthash> -L 5
```

Kerberoast and save the hashes:

```
rift --dc 10.0.0.10 -d corp.local -u jdoe -p 'Summer2025!' --exploit --exploit-type kerberoast -o loot
```

Password spray (timing taken from the lockout policy unless you override it):

```
rift --dc 10.0.0.10 -d corp.local --spray-users users.txt --spray-password 'Winter2025!'
```

Auto mode against a lab:

```
rift --dc 10.0.0.10 -d corp.local --auto
```

BloodHound data for the GUI:

```
rift --dc 10.0.0.10 -d corp.local -u jdoe -p 'Summer2025!' -L 4 --bloodhound-zip -o loot
```

Run `rift --help` for the full flag list: LDAPS and port overrides, output
formats, stealth and timing profiles, database options.

## Legal

rift is built for authorized security testing: your own labs, CTFs, and
engagements you have written permission to run. Use it only where you are
allowed to.

What you do with it is on you. If you point it at infrastructure you do not own
and have no agreement to test, that is your decision and your liability, not the
author's. This is provided for red-team and research use, and the author takes
no responsibility for misuse.
