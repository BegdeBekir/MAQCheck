# MAQCheck

[![CI](https://github.com/BegdeBekir/MAQCheck/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/MAQCheck/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Who can add computer accounts to the domain: MachineAccountQuota, the SeMachineAccountPrivilege assignment on DCs, CreateChild ACEs on OUs, and the computers ordinary users already created.**

A machine account is the missing piece in many AD attack chains: RBCD after relaying NTLM to LDAP, noPac,
Kerberos relay, shadow credentials. By default every authenticated user may create ten of them
(`ms-DS-MachineAccountQuota` = 10, `SeMachineAccountPrivilege` granted to Authenticated Users on the DCs).

MAQCheck reports the quota, reads the privilege assignment from the Default Domain Controllers Policy in SYSVOL
(the quota alone does not tell whether it can be used), looks for CreateChild (computer) ACEs granted to broad
groups on OUs and containers, and lists the computers that were created by ordinary users (`mS-DS-CreatorSID`) —
often leftovers of earlier tests or intrusions. LDAP, SMB 2/3 (with signing) and NTLM are built in; no
third-party package.

Step **15** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `maq-users-can-add-computers` | medium | Quota > 0 and SeMachineAccountPrivilege held by Authenticated Users / Everyone / Domain Users |
| `maq-create-child` | medium | CreateChild (computer) or GenericAll for broad groups on OUs / containers |
| `maq-user-created-computers` | low | Computer accounts with mS-DS-CreatorSID (created through the quota) |

## How it works

* **LDAP** — `ms-DS-MachineAccountQuota` on the domain object; the DACLs of every OU and container (SD-flags control,
  DACL only); computers with `mS-DS-CreatorSID`, resolved to the creating account.
* **SMB** — `SYSVOL\<domain>\Policies\{6AC1786C-016F-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf`
  is read (UTF-16 or UTF-8) and `SeMachineAccountPrivilege` parsed. If it cannot be read, the Windows default
  (Authenticated Users) is assumed and the finding says it was not verified. `--no-smb` skips it.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/MAQCheck
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/MAQCheck/releases/latest) and `pip install` it. Without installing: `python -m maqcheck …` from a checkout.

## Usage

```bash
# with a domain user
maqcheck 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# LDAP only, report file
maqcheck 10.0.0.10 -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP --no-smb -o maq.json
```

Example output (from the [test lab](#tested-against)):

```text
DOMAIN     CHECK                                          VALUE                VERDICT  DETAIL
---------  ---------------------------------------------  -------------------  -------  --------------------------------------
lab.local  ms-DS-MachineAccountQuota                      10                   weak     computer accounts each user may create
lab.local  SeMachineAccountPrivilege                      Authenticated Users  weak     Default Domain Controllers Policy
lab.local  CreateChild (computer) for broad groups        0                    ok
lab.local  computers created by users (mS-DS-CreatorSID)  1                    info     EVILPC01$ (by auditor)

SEVERITY  TARGET          FINDING
--------  --------------  ----------------------------------------------------
MEDIUM    10.77.0.10:389  Any domain user can create 10 computer account(s)
LOW       10.77.0.10:389  1 computer account(s) were created by ordinary users
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (required): any user works |
| `--no-smb` | skip reading the DC policy from SYSVOL |
| `--smb-port` | SMB port (default 445) |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
maqcheck 10.0.0.10 -u alice -p 'Summer2026!' -d CORP
ldapaudit 10.0.0.10        # LDAP signing off + quota = relay to RBCD
delegationaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP
```

## Safety

Read-only: LDAP searches and one file read from SYSVOL. No computer account is created.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab Samba AD DC with the default quota, a Windows-style UTF-16 GptTmpl.inf granting SeMachineAccountPrivilege to Authenticated Users, and a computer carrying a user's mS-DS-CreatorSID.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | **MAQCheck** | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
