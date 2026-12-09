#!/usr/bin/env python3
"""Unit tests for kdc_forward.py's KDC-log parsing and event classification.

Feeds real MIT krb5kdc line shapes through Forwarder.handle() with the network send
stubbed, and asserts the right (event, impersonated, ip, service) tuples come out.

    python3 -I test_forward.py
"""
import os
import sys

os.environ.setdefault("IPA_REALM", "IPA.LAB")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kdc_forward  # noqa: E402


def collect(lines):
    fw = kdc_forward.Forwarder()
    out = []
    fw.send = lambda event, who, ip, frm: out.append((event, who, ip, frm))  # stub network
    for ln in lines:
        fw.handle(ln)
    return out


P = "Dec 09 18:59:30 ipa1.ipa.lab krb5kdc[364](info): "
Q = "Dec 09 18:59:31 ipa1.ipa.lab krb5kdc[365](info): "
AES = "aes256-cts-hmac-sha384-192(20), aes128-cts-hmac-sha256-128(19)"


def test_s4u2self():
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, etypes {{rep=aes256-cts-hmac-sha384-192(20)}}, HTTP/web.ipa.lab@IPA.LAB for HTTP/web.ipa.lab@IPA.LAB",
        P + "... PROTOCOL-TRANSITION s4u-client=alice@IPA.LAB",
    ])
    assert out == [("s4u2self", "alice", "10.0.0.5", "HTTP/web.ipa.lab")], out


def test_s4u2proxy():
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, etypes {{rep=aes256-cts-hmac-sha384-192(20)}}, HTTP/web.ipa.lab@IPA.LAB for ldap/ipa1.ipa.lab@IPA.LAB",
        P + "... CONSTRAINED-DELEGATION s4u-client=admin@IPA.LAB",
    ])
    assert out == [("s4u2proxy", "admin", "10.0.0.5", "HTTP/web.ipa.lab")], out


def test_infra_s4u2proxy_suppressed():
    # the IPA framework's own service (HTTP/ipa1.ipa.lab) is baseline, not an attack
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, HTTP/ipa1.ipa.lab@IPA.LAB for ldap/ipa1.ipa.lab@IPA.LAB",
        P + "... CONSTRAINED-DELEGATION s4u-client=admin@IPA.LAB",
    ])
    assert out == [], out


def test_etype_downgrade():
    out = collect([
        P + "TGS_REQ (1 etypes {arcfour-hmac-md5(23)}) 10.0.0.5: ISSUE: authtime 1, HTTP/web.ipa.lab@IPA.LAB for HTTP/web.ipa.lab@IPA.LAB",
    ])
    assert ("etype_downgrade", "HTTP/web.ipa.lab", "10.0.0.5", "HTTP/web.ipa.lab") in out, out


def test_crossrealm():
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, alice@IPA.LAB for krbtgt/HOMELAB.LOCAL@IPA.LAB",
    ])
    assert ("crossrealm", "krbtgt/HOMELAB.LOCAL", "10.0.0.5", "alice") in out, out


def test_same_realm_tgt_is_not_crossrealm():
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, alice@IPA.LAB for krbtgt/IPA.LAB@IPA.LAB",
    ])
    assert out == [], out


def test_pid_correlation_not_crossed():
    # two interleaved requests on different PIDs must not swap service/ip
    out = collect([
        P + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.5: ISSUE: authtime 1, HTTP/web.ipa.lab@IPA.LAB for HTTP/web.ipa.lab@IPA.LAB",
        Q + f"TGS_REQ (4 etypes {{{AES}}}) 10.0.0.9: ISSUE: authtime 1, HTTP/app.ipa.lab@IPA.LAB for HTTP/app.ipa.lab@IPA.LAB",
        P + "... PROTOCOL-TRANSITION s4u-client=alice@IPA.LAB",
        Q + "... PROTOCOL-TRANSITION s4u-client=bob@IPA.LAB",
    ])
    assert ("s4u2self", "alice", "10.0.0.5", "HTTP/web.ipa.lab") in out, out
    assert ("s4u2self", "bob", "10.0.0.9", "HTTP/app.ipa.lab") in out, out


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"ok  {t.__name__}")
    print(f"ALL_TESTS_PASS ({len(tests)} tests)")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print("TEST_FAIL", e)
        sys.exit(1)
