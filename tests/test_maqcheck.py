import argparse

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from maqcheck import _sd as SD
from maqcheck import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
GPT = ("[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\nSeMachineAccountPrivilege = *S-1-5-11\r\n"
       "SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551\r\n")


def directory(maq=10, ou_aces=()):
    ou_sd = SD.build(DOM + "-512", [SD.Ace(SD.ACCESS_ALLOWED, 0, SD.READ_PROP, "S-1-5-11")] + list(ou_aces))
    return FakeDirectory([
        FakeEntry(BASE, objectClass=["domain", "domainDNS"], objectSid=sid_bytes(DOM), **{"ms-DS-MachineAccountQuota": maq}),
        FakeEntry("OU=Workstations," + BASE, objectClass=["organizationalUnit"], nTSecurityDescriptor=ou_sd),
        FakeEntry("CN=alice,CN=Users," + BASE, objectClass=["user"], sAMAccountName="alice", objectSid=sid_bytes(DOM + "-1105")),
        FakeEntry("CN=PWN01,CN=Computers," + BASE, objectClass=["computer"], sAMAccountName="PWN01$",
                  objectSid=sid_bytes(DOM + "-2001"), **{"mS-DS-CreatorSID": sid_bytes(DOM + "-1105")}),
    ])


def run(monkeypatch, d, gpt=GPT.encode("utf-16"), **kw):
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    monkeypatch.setattr(cli, "read_gpttmpl", lambda *a, **k: gpt)
    a = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                           no_smb=False, smb_port=445)
    a.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", a)
    return rows, {f.check: f for f in findings}


def test_default_domain(monkeypatch):
    rows, by = run(monkeypatch, directory())
    assert by["maq-users-can-add-computers"].evidence["machineAccountQuota"] == 10
    assert "Authenticated Users" in by["maq-users-can-add-computers"].detail
    assert by["maq-user-created-computers"].evidence["computers"] == ["PWN01$ (by alice)"]
    assert "maq-create-child" not in by


def test_quota_zero(monkeypatch):
    rows, by = run(monkeypatch, directory(maq=0))
    assert "maq-users-can-add-computers" not in by


def test_privilege_restricted(monkeypatch):
    gpt = GPT.replace("*S-1-5-11", "*S-1-5-32-544").encode("utf-8")
    rows, by = run(monkeypatch, directory(), gpt=gpt)
    assert "maq-users-can-add-computers" not in by
    assert any(r["check"] == "effective" for r in rows)


def test_smb_unreadable_assumes_default(monkeypatch):
    rows, by = run(monkeypatch, directory(), gpt=None)
    assert "not verified" in by["maq-users-can-add-computers"].detail


def test_create_child_ace(monkeypatch):
    ace = SD.Ace(SD.ACCESS_ALLOWED_OBJECT, 0, SD.CREATE_CHILD, DOM + "-513", cli.COMPUTER_CLASS)
    rows, by = run(monkeypatch, directory(ou_aces=[ace]), no_smb=True)
    assert by["maq-create-child"].evidence["aces"] == ["OU=Workstations,DC=corp,DC=local: Domain Users"]


def test_parse_gpttmpl_encodings():
    for raw in (GPT.encode("utf-16"), GPT.encode("utf-8"), b"\xef\xbb\xbf" + GPT.encode("utf-8")):
        p = cli.parse_gpttmpl(raw)
        assert p["SeMachineAccountPrivilege"] == ["S-1-5-11"]
        assert p["SeBackupPrivilege"] == ["S-1-5-32-544", "S-1-5-32-551"]


def test_requires_account():
    assert cli.main(["10.0.0.10"]) == 2
