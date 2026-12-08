"""IPMIAudit — baseboard management controllers (BMC: iDRAC, iLO, IMM, Supermicro) on UDP 623: IPMI 2.0 exposure (the RAKP
design flaw hands out a crackable password hash for any valid user name), cipher suite 0 (authentication bypass),
anonymous / null-user login, IPMI 1.5 with weak or no authentication, and the BMC vendor. Read-only: Get Channel
Authentication Capabilities and an RMCP+ Open Session request that is never completed — no RAKP message is sent, so no
hash is ever requested."""
from __future__ import annotations

import functools
import os
import socket
import struct

from . import __version__
from . import _core as core

RMCP = b"\x06\x00\xff\x07"
VENDORS = {10876: "Supermicro", 674: "Dell (iDRAC)", 11: "HP / HPE (iLO)", 2: "IBM", 19046: "Lenovo (XCC / IMM)", 343: "Intel",
           20301: "IBM (IMM)", 4128: "ARM", 47196: "Quanta", 7154: "Quanta", 40981: "Aspeed", 2011: "Huawei (iBMC)", 3704: "AMI",
           20974: "AMI", 5771: "Cisco (CIMC)", 6569: "Inventec", 51158: "Inspur", 34962: "Gigabyte", 15370: "ASRock Rack",
           42385: "Fujitsu (iRMC)", 231: "Fujitsu", 6876: "VMware", 41023: "Huawei"}
AUTH_TYPES = {0: "none", 1: "MD2", 2: "MD5", 4: "password", 5: "OEM"}
OPEN_STATUS = {0: "success", 1: "insufficient resources", 2: "invalid session id", 3: "invalid payload type", 4: "invalid auth algorithm",
               5: "invalid integrity algorithm", 6: "no matching auth payload", 7: "no matching integrity payload", 8: "inactive session id",
               9: "invalid role", 0x0A: "unauthorized role", 0x0B: "insufficient resources for role", 0x0C: "invalid name length",
               0x0D: "unauthorized name", 0x0E: "unauthorized GUID", 0x0F: "invalid integrity check", 0x10: "invalid confidentiality algorithm",
               0x11: "no cipher suite match", 0x12: "illegal parameter"}


def checksum(b: bytes) -> int:
    return (-sum(b)) & 0xFF


def channel_auth_request(seq: int = 0) -> bytes:
    hdr = bytes([0x20, 0x06 << 2])
    body = bytes([0x81, seq << 2, 0x38, 0x8E, 0x04])  # channel: current + request IPMI v2.0 data; privilege: administrator
    msg = hdr + bytes([checksum(hdr)]) + body + bytes([checksum(body)])
    return RMCP + b"\x00" + b"\x00" * 8 + bytes([len(msg)]) + msg


def parse_channel_auth(data: bytes) -> dict | None:
    if len(data) < 4 + 10 + 7 + 8 or data[:4] != RMCP:
        return None
    p = 4
    auth_type = data[p]
    p += 1 + 4 + 4 + (16 if auth_type not in (0, 6) else 0)
    p += 1  # message length
    msg = data[p:]
    if len(msg) < 15 or msg[5] != 0x38 or msg[6] != 0:
        return None
    d = msg[7:]
    types, flags, ext = d[1], d[2], d[3]
    oem = d[4] | (d[5] << 8) | (d[6] << 16)
    return {"ipmi20": bool(types & 0x80) and bool(ext & 0x02), "ipmi15": bool(ext & 0x01) or not types & 0x80,
            "auth_types": [n for b, n in AUTH_TYPES.items() if types & (1 << b)],
            "anonymous": bool(flags & 0x01), "null_user": bool(flags & 0x02), "non_null_users": bool(flags & 0x04),
            "user_auth_disabled": bool(flags & 0x08), "per_message_auth_disabled": bool(flags & 0x10), "kg_set": bool(flags & 0x20),
            "oem_id": oem, "vendor": VENDORS.get(oem, "IANA %d" % oem if oem else "")}


def open_session_request(console_id: bytes | None = None, auth: int = 0, integrity: int = 0, conf: int = 0) -> bytes:
    console_id = console_id or os.urandom(4)
    payload = bytes([0x00, 0x00, 0x00, 0x00]) + console_id
    payload += bytes([0x00, 0, 0, 8, auth, 0, 0, 0]) + bytes([0x01, 0, 0, 8, integrity, 0, 0, 0]) + bytes([0x02, 0, 0, 8, conf, 0, 0, 0])
    return RMCP + bytes([0x06, 0x10]) + b"\x00" * 8 + struct.pack("<H", len(payload)) + payload


def parse_open_session(data: bytes) -> dict | None:
    if len(data) < 4 + 12 + 8 or data[:4] != RMCP or data[4] != 0x06 or data[5] & 0x3F != 0x11:
        return None
    p = data[16:]
    return {"status": p[1], "status_name": OPEN_STATUS.get(p[1], hex(p[1])), "max_priv": p[2]}


def ask(host: str, pkt: bytes, port: int, timeout: float, retries: int) -> bytes | None:
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(retries + 1):
            try:
                s.sendto(pkt, (host, port))
                return s.recvfrom(4096)[0]
            except socket.timeout:
                continue
        return None
    except OSError:
        return None
    finally:
        s.close()


def audit(host: str, args):
    raw = ask(host, channel_auth_request(), args.port, args.timeout, args.retries)
    caps = parse_channel_auth(raw) if raw else None
    if not caps:
        return None
    cipher0 = None
    if caps["ipmi20"] and not args.no_cipher0:
        r = ask(host, open_session_request(), args.port, args.timeout, args.retries)
        cipher0 = parse_open_session(r) if r else None
    row = {"host": host, "port": args.port, "vendor": caps["vendor"], "version": "2.0" if caps["ipmi20"] else "1.5",
           "auth": ", ".join(caps["auth_types"]), "anonymous": "yes" if caps["anonymous"] else ("null user" if caps["null_user"] else "no"),
           "cipher0": ("accepted" if cipher0["status"] == 0 else "refused (%s)" % cipher0["status_name"]) if cipher0 else
           ("n/a" if not caps["ipmi20"] else "no answer")}
    f = []
    h, p = host, args.port
    ev = dict(caps)
    if cipher0 and cipher0["status"] == 0:
        f.append(core.Finding(h, p, "ipmi-cipher-zero", "IPMI cipher suite 0 accepted (authentication bypass)", "critical",
                              "The BMC accepted an RMCP+ session with cipher suite 0 (no authentication, integrity or encryption). With any "
                              "valid user name (ADMIN, root, Administrator) an attacker logs in with any password and controls the "
                              "server: power, console, virtual media, user accounts. The session was not completed.",
                              dict(ev, open_session=cipher0["status_name"]),
                              "Disable cipher suite 0 on the BMC (e.g. 'ipmitool lan set 1 cipher_privs' with 'X' for suite 0) and "
                              "update the BMC firmware."))
    if caps["ipmi20"]:
        f.append(core.Finding(h, p, "ipmi-rakp-hash", "IPMI 2.0 on UDP 623: password hashes retrievable for any valid user", "high",
                              "IPMI 2.0's RAKP handshake returns an HMAC of the user's password to an unauthenticated client before it "
                              "proves anything (a flaw of the protocol itself). For every valid user name — and BMC defaults are well "
                              "known — the hash can be taken and cracked offline. This tool did not request one.", ev,
                              "Put BMCs on an isolated management network; use long unique BMC passwords; disable IPMI over LAN where "
                              "the web / Redfish interface is enough."))
    if caps["anonymous"] or caps["null_user"]:
        f.append(core.Finding(h, p, "ipmi-anonymous", "IPMI anonymous / null-user login enabled", "high",
                              "Channel Authentication Capabilities report %s login enabled: a session can be opened without a known user "
                              "name." % ("anonymous (null user, null password)" if caps["anonymous"] else "null user name"), ev,
                              "Disable the anonymous / null user on the BMC (user ID 1) and remove its privileges."))
    if caps["ipmi15"] and ("none" in caps["auth_types"] or "password" in caps["auth_types"] or "MD2" in caps["auth_types"]):
        weak = [t for t in caps["auth_types"] if t in ("none", "password", "MD2")]
        f.append(core.Finding(h, p, "ipmi15-weak-auth", "IPMI 1.5 with weak authentication (%s)" % ", ".join(weak), "medium",
                              "IPMI 1.5 sessions accept %s: the password travels in clear text or is not checked." % ", ".join(weak), ev,
                              "Disable IPMI 1.5 authentication types none / straight password / MD2."))
    if caps["user_auth_disabled"] or caps["per_message_auth_disabled"]:
        f.append(core.Finding(h, p, "ipmi-auth-disabled", "IPMI per-message or user-level authentication disabled", "medium",
                              "The BMC reports per-message authentication %s and user-level authentication %s: commands after login "
                              "are not authenticated and can be spoofed." % ("disabled" if caps["per_message_auth_disabled"] else "on",
                                                                            "disabled" if caps["user_auth_disabled"] else "on"), ev,
                              "Enable per-message and user-level authentication."))
    if not f:
        f.append(core.Finding(h, p, "ipmi-exposed", "IPMI reachable (%s)" % (caps["vendor"] or "BMC"), "info", "IPMI over LAN answers on UDP %d." % p, ev,
                              "Keep BMCs on an isolated management network."))
    return [row], f


async def run(args) -> int:
    targets = core.build_targets(args, services=("ipmi", "asf-rmcp", "rmcp"), ports=(623,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("ipmiaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("vendor", "VENDOR"), ("version", "IPMI"), ("auth", "1.5 AUTH TYPES"), ("anonymous", "ANONYMOUS"), ("cipher0", "CIPHER 0")]


def parser():
    p = core.base_parser("ipmiaudit", "IPMI / BMC on UDP 623: IPMI 2.0 RAKP hash exposure, cipher suite 0, anonymous login, IPMI 1.5 weak "
                         "auth, vendor. No RAKP message, no hash requested.", __version__,
                         epilog="examples:\n  ipmiaudit 10.0.50.0/24\n  ipmiaudit --from scan.json -o ipmi.json")
    g = p.add_argument_group("options")
    g.add_argument("--port", type=int, default=623)
    g.add_argument("--retries", type=int, default=1)
    g.add_argument("--no-cipher0", action="store_true", help="skip the cipher-suite-0 Open Session test")
    p.set_defaults(timeout=2.0, concurrency=64)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
