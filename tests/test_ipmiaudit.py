import argparse
import struct

from ipmiaudit import cli

# A real Supermicro answer to Get Channel Authentication Capabilities (types 0x97, flags 0x04, ext 0x03, OEM 10876 is not sent
# by every BMC; this one reports OEM 0).
SUPERMICRO = bytes.fromhex("0600ff0700000000000000000010811cb2200038000197040300000000" + "00")


def caps_reply(types=0x97, flags=0x04, ext=0x03, oem=10876, completion=0):
    hdr = bytes([0x81, 0x1C])
    body = bytes([0x20, 0x00, 0x38, completion, 0x01, types, flags, ext]) + struct.pack("<I", oem)[:3] + b"\x00"
    msg = hdr + bytes([cli.checksum(hdr)]) + body + bytes([cli.checksum(body)])
    return cli.RMCP + b"\x00" + b"\x00" * 8 + bytes([len(msg)]) + msg


def open_reply(status=0):
    payload = bytes([0, status, 4, 0]) + b"\x01\x02\x03\x04" + b"\x05\x06\x07\x08" + b"\x00" * 24
    return cli.RMCP + bytes([0x06, 0x11]) + b"\x00" * 8 + struct.pack("<H", len(payload)) + payload


def args(**kw):
    a = argparse.Namespace(port=623, timeout=0.1, retries=0, no_cipher0=False)
    a.__dict__.update(kw)
    return a


class BMC:
    def __init__(self, caps=None, open_status=None):
        self.caps, self.open_status, self.sent = caps, open_status, []

    def ask(self, host, pkt, port, timeout, retries):
        self.sent.append(pkt)
        if pkt[4] == 0x00:
            return self.caps
        if pkt[4] == 0x06 and pkt[5] == 0x10:
            return open_reply(self.open_status) if self.open_status is not None else None
        return None


def install(monkeypatch, bmc):
    monkeypatch.setattr(cli, "ask", bmc.ask)
    return bmc


def test_request_matches_reference_packet():
    assert cli.channel_auth_request().hex() == "0600ff07000000000000000000092018c88100388e04b5"


def test_parse_real_supermicro_answer():
    c = cli.parse_channel_auth(SUPERMICRO)
    assert c["ipmi20"] and c["auth_types"] == ["none", "MD2", "MD5", "password"] and c["non_null_users"] and not c["anonymous"]


def test_parse_flags_and_vendor():
    c = cli.parse_channel_auth(caps_reply(types=0x84, flags=0x01 | 0x02 | 0x10 | 0x08, oem=674))
    assert c["auth_types"] == ["MD5"] and c["anonymous"] and c["null_user"] and c["per_message_auth_disabled"] and c["user_auth_disabled"]
    assert c["vendor"] == "Dell (iDRAC)"
    assert cli.parse_channel_auth(caps_reply(completion=0xC1)) is None and cli.parse_channel_auth(b"junk") is None
    assert cli.parse_channel_auth(caps_reply(oem=12345))["vendor"] == "IANA 12345"


def test_open_session_request_layout():
    pkt = cli.open_session_request(b"\xaa\xbb\xcc\xdd")
    assert pkt[4:6] == b"\x06\x10" and struct.unpack("<H", pkt[14:16])[0] == 32
    p = pkt[16:]
    assert p[4:8] == b"\xaa\xbb\xcc\xdd" and (p[12], p[20], p[28]) == (0, 0, 0)  # cipher suite 0: none / none / none
    assert (p[8], p[16], p[24]) == (0, 1, 2)
    assert cli.parse_open_session(open_reply(0x11))["status_name"] == "no cipher suite match"


def test_cipher_zero_bmc(monkeypatch):
    bmc = install(monkeypatch, BMC(caps_reply(flags=0x01 | 0x04), open_status=0))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["cipher0"] == "accepted" and rows[0]["vendor"] == "Supermicro" and rows[0]["anonymous"] == "yes"
    by = {f.check: f.severity for f in findings}
    assert by == {"ipmi-cipher-zero": "critical", "ipmi-rakp-hash": "high", "ipmi-anonymous": "high", "ipmi15-weak-auth": "medium"}
    assert all(p[4] != 0x06 or p[5] == 0x10 for p in bmc.sent)  # only Open Session, never RAKP 1 (payload type 0x12)


def test_hardened_ipmi20_bmc(monkeypatch):
    install(monkeypatch, BMC(caps_reply(types=0x84, flags=0x04), open_status=0x11))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["cipher0"] == "refused (no cipher suite match)"
    assert [f.check for f in findings] == ["ipmi-rakp-hash"]


def test_ipmi15_only(monkeypatch):
    bmc = install(monkeypatch, BMC(caps_reply(types=0x15, flags=0x04, ext=0x01)))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["version"] == "1.5" and rows[0]["cipher0"] == "n/a" and len(bmc.sent) == 1
    assert {f.check for f in findings} == {"ipmi15-weak-auth"}


def test_md5_only_ipmi15_is_info(monkeypatch):
    install(monkeypatch, BMC(caps_reply(types=0x04, flags=0x04, ext=0x01)))
    _, findings = cli.audit("10.0.0.5", args())
    assert [(f.check, f.severity) for f in findings] == [("ipmi-exposed", "info")]


def test_no_cipher0_switch(monkeypatch):
    bmc = install(monkeypatch, BMC(caps_reply(), open_status=0))
    rows, _ = cli.audit("10.0.0.5", args(no_cipher0=True))
    assert rows[0]["cipher0"] == "no answer" and len(bmc.sent) == 1


def test_silent(monkeypatch):
    install(monkeypatch, BMC(None))
    assert cli.audit("10.0.0.5", args()) is None
