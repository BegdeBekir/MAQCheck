"""MAQCheck — who can add computer accounts to the domain: ms-DS-MachineAccountQuota, the SeMachineAccountPrivilege
assignment in the Default Domain Controllers Policy, CreateChild rights for computers on containers / OUs, and the
computers that ordinary users have already created (ms-DS-CreatorSID)."""
from __future__ import annotations

import functools
import struct

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _sd as SD
from . import _smb as smb

DDCP = "{6AC1786C-016F-11D2-945F-00C04FB984F9}"
COMPUTER_CLASS = "bf967a86-0de6-11d0-a285-00aa003049e2"
ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)


def parse_gpttmpl(raw: bytes) -> dict:
    """{privilege: [principals]} from a GptTmpl.inf (UTF-16LE with BOM on Windows, sometimes UTF-8)."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig", "replace")
    out, section = {}, ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.strip("[]").lower()
            continue
        if section == "privilege rights" and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = [x.strip().lstrip("*") for x in v.split(",") if x.strip()]
    return out


def read_gpttmpl(host: str, dns: str, args) -> bytes | None:
    c = smb.SMB2(host, args.smb_port, args.timeout)
    try:
        c.negotiate(ALL_DIALECTS)
        nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
        c.login(L.creds_from_args(args).user, args.password or "", L.creds_from_args(args).domain, nthash)
        c.enable_signing()
        t = c.tree_connect("SYSVOL")
        for base in (dns + "\\Policies\\" + DDCP, dns.lower() + "\\Policies\\" + DDCP.lower()):
            try:
                return c.read_file(t.tree_id, base + "\\MACHINE\\Microsoft\\Windows NT\\SecEdit\\GptTmpl.inf", 1 << 20)
            except smb.SMBError:
                continue
        return None
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
        core.debug("%s: SYSVOL: %s" % (host, e))
        return None
    finally:
        c.close()


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.names: dict = {}

    def row(self, check, value, verdict, detail="") -> None:
        self.rows.append({"host": self.host, "domain": self.d.dns, "check": check, "value": value, "verdict": verdict, "detail": detail})

    def find(self, check, title, sev, detail, remediation, evidence, port=389) -> None:
        self.findings.append(core.Finding(self.host, port, check, title, sev, detail, evidence, remediation))

    def resolve(self, sid: str) -> str:
        n = SD.sid_name(sid, self.d.sid, self.names)
        if n != sid or not sid.startswith("S-1-5-21-"):
            return n
        try:
            r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["sAMAccountName"], page_size=0)
            n = r[0].get("sAMAccountName") if r else sid
        except L.LDAPError:
            n = sid
        self.names[sid] = n
        return n

    def run(self) -> None:
        maq = self.d.obj.int("ms-DS-MachineAccountQuota", 10) if self.d.obj and self.d.obj.raw("ms-DS-MachineAccountQuota") else None
        priv = self.privilege()
        broad_priv = [p for p in (priv or []) if SD.is_broad(p) or p in ("S-1-1-0", "S-1-5-11")]
        self.row("ms-DS-MachineAccountQuota", "unknown" if maq is None else maq, "weak" if maq else "ok",
                 "computer accounts each user may create")
        if priv is None:
            self.row("SeMachineAccountPrivilege", "not read", "unknown", "GptTmpl.inf of the Default Domain Controllers Policy not readable (use --no-smb to skip)")
        else:
            self.row("SeMachineAccountPrivilege", ", ".join(self.resolve(s) for s in priv) or "(nobody)", "weak" if broad_priv else "ok",
                     "Default Domain Controllers Policy")
        if maq and (priv is None or broad_priv):
            who = ", ".join(self.resolve(s) for s in broad_priv) if broad_priv else "Authenticated Users (Windows default; not verified)"
            self.find("maq-users-can-add-computers", "Any domain user can create %d computer account(s)" % maq, "medium",
                      "ms-DS-MachineAccountQuota is %d and SeMachineAccountPrivilege is held by %s. A machine account is the missing "
                      "piece for RBCD after NTLM relay to LDAP, for noPac (CVE-2021-42278/42287) on unpatched DCs, for "
                      "Kerberos relay and for shadow-credential paths." % (maq, who),
                      "Set ms-DS-MachineAccountQuota to 0 and delegate 'Create computer objects' on a staging OU to the join "
                      "accounts that need it.", {"machineAccountQuota": maq, "SeMachineAccountPrivilege": priv})
        elif maq and priv is not None and not broad_priv:
            self.row("effective", "quota set but privilege restricted", "ok", "only the holders of SeMachineAccountPrivilege can use the quota")
        self.create_child()
        self.created()

    def privilege(self):
        if self.args.no_smb:
            return None
        raw = read_gpttmpl(self.host, self.d.dns, self.args)
        if raw is None:
            return None
        return parse_gpttmpl(raw).get("SeMachineAccountPrivilege", [])

    def create_child(self) -> None:
        bad = []
        try:
            objs = self.c.search(self.d.base, "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))",
                                 ["nTSecurityDescriptor"], L.SUBTREE, 500, sd_flags=0x4)
        except L.LDAPError as e:
            core.debug("ACLs: %s" % e)
            return
        for o in objs:
            try:
                sd = SD.parse(o.bytes("nTSecurityDescriptor"))
            except (ValueError, IndexError, struct.error):
                continue
            for a in sd.dacl or []:
                if not a.allow or a.inherit_only or not SD.is_broad(a.sid):
                    continue
                full = a.mask & SD.GENERIC_ALL or a.mask & SD.FULL_CONTROL == SD.FULL_CONTROL
                if full or (a.mask & SD.CREATE_CHILD and a.object_type in ("", COMPUTER_CLASS)):
                    bad.append("%s: %s" % (o.dn, self.resolve(a.sid)))
        bad = sorted(set(bad))
        self.row("CreateChild (computer) for broad groups", len(bad), "weak" if bad else "ok", "; ".join(bad[:5]))
        if bad:
            self.find("maq-create-child", "Broad groups may create computer objects in containers / OUs", "medium",
                      "Independently of the quota, these ACEs let broad groups create computers: %s." % "; ".join(bad[:20]),
                      "Remove CreateChild (computer) for Everyone / Authenticated Users / Domain Users.", {"aces": bad})

    def created(self) -> None:
        try:
            comps = self.c.search(self.d.base, "(&(objectCategory=computer)(mS-DS-CreatorSID=*))",
                                  ["sAMAccountName", "mS-DS-CreatorSID", "whenCreated", "userAccountControl"])
        except L.LDAPError:
            return
        items = ["%s (by %s)" % (e.get("sAMAccountName"), self.resolve(L.sid_to_str(e.bytes("mS-DS-CreatorSID")))) for e in comps]
        self.row("computers created by users (mS-DS-CreatorSID)", len(items), "info", "; ".join(items[:5]) + (" …" if len(items) > 5 else ""))
        if items:
            self.find("maq-user-created-computers", "%d computer account(s) were created by ordinary users" % len(items), "low",
                      "These were added through the machine account quota: %s. Review them — attacker-created machine accounts "
                      "persist after an engagement or an incident." % "; ".join(items[:30]),
                      "Delete the accounts that are not needed and move legitimate ones to managed OUs.", {"computers": items})


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except L.LDAPError as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("maqcheck: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap", "kerberos"), ports=(389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("maqcheck", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 2, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("maqcheck: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("domain", "DOMAIN"), ("check", "CHECK"), ("value", "VALUE"), ("verdict", "VERDICT"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("maqcheck", "Who can add computers to the domain: MachineAccountQuota, SeMachineAccountPrivilege, CreateChild "
                         "ACEs and computers already created by users.", __version__,
                         epilog="examples:\n  maqcheck 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  maqcheck 10.0.0.10 -u alice -H <NT hash> -d CORP --no-smb -o maq.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--no-smb", action="store_true", help="do not read the DC policy from SYSVOL (LDAP only)")
    g.add_argument("--smb-port", type=int, default=445)
    p.set_defaults(timeout=10.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
