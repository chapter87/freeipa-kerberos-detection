#!/usr/bin/env python3
"""
kdc_forward.py -- turn FreeIPA / MIT krb5kdc logs into Wazuh detections.

The MIT KDC logs an S4U request as two consecutive, same-PID lines:

  TGS_REQ (4 etypes {...}) 10.0.0.5: ISSUE: ... , HTTP/web.ipa.lab@IPA.LAB for HTTP/web.ipa.lab@IPA.LAB
  ... PROTOCOL-TRANSITION s4u-client=alice@IPA.LAB          (S4U2Self)
  ... CONSTRAINED-DELEGATION s4u-client=alice@IPA.LAB       (S4U2Proxy)

The second line carries the impersonated principal but neither the requesting service
nor the client address -- those are on the TGS_REQ line just above it. So we keep the
last TGS_REQ seen per PID and join the `s4u-client` line to it.

Every request reaches the KDC from the same host address, so correlation downstream
keys on the *service principal* (`from`), not the source IP. The IPA management
framework (HTTP/ipa1.ipa.lab) performs S4U2Proxy on every console action; that baseline
is suppressed here so only non-infrastructure delegation surfaces.

Emitted as a compact `src/event/path/remote/from` syslog shape:
  <14>{ts} {host} freeipakdc: src=freeipa event={ev} path={who} remote={ip} from={svc}

events: s4u2self, s4u2proxy, etype_downgrade, crossrealm
"""
import os
import re
import socket
import time

KDC_LOG = os.environ.get("KDC_LOG", "/var/log/krb5kdc.log")
WAZUH = os.environ.get("WAZUH_SYSLOG", "10.0.0.20:514")
REALM = os.environ.get("IPA_REALM", "IPA.LAB")
HOSTNAME = os.environ.get("KDC_HOSTNAME", "ipa1")
SYSLOG_TAG = os.environ.get("SYSLOG_TAG", "freeipakdc")  # Wazuh program_name the decoder keys on
# service principals on the IPA server itself: their S4U2Proxy is framework baseline
INFRA_SUFFIX = os.environ.get("INFRA_SUFFIX", "/ipa1.ipa.lab")
PACE = float(os.environ.get("FWD_PACE", "0.12"))  # spacing: unpaced UDP bursts get dropped
STATE = os.environ.get("FWD_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state", "forward.pos"))

WEAK_ETYPE = re.compile(r"arcfour|rc4|\bdes\b|des-cbc|des3", re.I)

RE_PID = re.compile(r"krb5kdc\[(\d+)\]")
RE_REQ = re.compile(
    r"(?P<kind>TGS_REQ|AS_REQ) \((?P<netypes>\d+) etypes \{(?P<reqetypes>[^}]*)\}\)"
    r"(?:.*?\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b)?"
    r".*?(?:etypes \{rep=(?P<rep>[^,}]+))?"
    r".*?(?P<service>[^ ,]+@[^ ,]+) for (?P<target>[^ ,]+@[^ ,]+)")
RE_S4U = re.compile(r"(?P<kind>PROTOCOL-TRANSITION|CONSTRAINED-DELEGATION) s4u-client=(?P<who>[^ @]+)@")


def short(princ):
    """strip @REALM, keep service/host form (e.g. HTTP/web.ipa.lab, admin, krbtgt/FOO)."""
    return princ.split("@", 1)[0] if princ else "-"


class Forwarder:
    def __init__(self):
        host, _, port = WAZUH.partition(":")
        self.addr = (host, int(port or 514))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.last_tgs = {}  # pid -> dict(ip, service, target)

    def send(self, event, who, ip, frm):
        who = (who or "-").replace(" ", "_")
        frm = (frm or "-").replace(" ", "_")
        ip = ip or "0.0.0.0"
        ts = time.strftime("%b %e %H:%M:%S")
        msg = (f"<14>{ts} {HOSTNAME} {SYSLOG_TAG}: src=freeipa event={event} "
               f"path={who} remote={ip} from={frm}")
        self.sock.sendto(msg.encode(), self.addr)
        time.sleep(PACE)

    def handle(self, line):
        m = RE_PID.search(line)
        if not m:
            return
        pid = m.group(1)

        r = RE_REQ.search(line)
        if r:
            ip = r.group("ip") or "0.0.0.0"
            service = r.group("service")
            target = r.group("target")
            self.last_tgs[pid] = {"ip": ip, "service": service, "target": target}
            if len(self.last_tgs) > 256:
                self.last_tgs.pop(next(iter(self.last_tgs)))
            # cross-realm referral: a request for a TGT into a foreign realm
            tgt = short(target)
            if tgt.startswith("krbtgt/"):
                foreign = tgt.split("/", 1)[1]
                if foreign and foreign.upper() != REALM.upper():
                    self.send("crossrealm", tgt, ip, short(service))
            # encryption downgrade: weak enctype requested or issued in an AES realm
            if WEAK_ETYPE.search(r.group("reqetypes") or "") or WEAK_ETYPE.search(r.group("rep") or ""):
                self.send("etype_downgrade", short(target), ip, short(service))
            return

        s = RE_S4U.search(line)
        if s:
            ctx = self.last_tgs.get(pid, {})
            service = ctx.get("service", "")
            # suppress the IPA framework's own S4U2Proxy baseline
            if short(service).endswith(INFRA_SUFFIX):
                return
            event = "s4u2self" if s.group("kind") == "PROTOCOL-TRANSITION" else "s4u2proxy"
            self.send(event, s.group("who"), ctx.get("ip", "0.0.0.0"), short(service) or "-")

    def load_pos(self):
        try:
            with open(STATE) as f:
                ino, off = f.read().split()
                return int(ino), int(off)
        except Exception:
            return None, None

    def save_pos(self, ino, off):
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        with open(STATE, "w") as f:
            f.write(f"{ino} {off}")

    def run(self):
        ino0, off0 = self.load_pos()
        f = open(KDC_LOG, "r", errors="replace")
        st = os.fstat(f.fileno())
        if ino0 == st.st_ino and off0 is not None and off0 <= st.st_size:
            f.seek(off0)          # resume where we left off
        else:
            f.seek(0, os.SEEK_END)  # fresh start: only new events
        while True:
            line = f.readline()
            if line:
                self.handle(line)
                self.save_pos(st.st_ino, f.tell())
                continue
            # no new data: handle truncation / rotation, then wait
            try:
                now = os.stat(KDC_LOG)
            except FileNotFoundError:
                time.sleep(0.5)
                continue
            if now.st_ino != st.st_ino or now.st_size < f.tell():
                f.close()
                f = open(KDC_LOG, "r", errors="replace")
                st = os.fstat(f.fileno())
                f.seek(0)
            else:
                time.sleep(0.4)


if __name__ == "__main__":
    Forwarder().run()
