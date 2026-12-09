#!/usr/bin/env bash
# setup.sh -- provision the Kerberos constrained-delegation scenario on a FreeIPA realm.
#
# Run on an IPA-enrolled host (or wrap with IPA_EXEC to reach a remote/containerised IPA):
#   IPA_ADMIN_PASSWORD=... ./setup.sh
#   IPA_EXEC='podman exec freeipa-server bash -lc' IPA_ADMIN_PASSWORD=... ./setup.sh
#
# Creates:
#   - victim users (alice..frank)
#   - a web host + service principal HTTP/web.<domain> the attacker is assumed to control
#   - a constrained-delegation rule letting that service impersonate users to ldap/<ipa-host>
#   - a keytab for the service at $ATTACK_KEYTAB
#
# This is the *target* a compromised delegating service account sits on; attack.py drives
# the S4U abuse against it. No password is ever written to disk by this script.
set -euo pipefail
: "${IPA_ADMIN_PASSWORD:?set IPA_ADMIN_PASSWORD}"

IPA_EXEC="${IPA_EXEC:-}"                      # empty = run locally on an enrolled host
IPA_HOST="${IPA_HOST:-ipa1.ipa.lab}"
SVC_HOST="${ATTACK_SVC_HOST:-web.ipa.lab}"
SVC="HTTP/${SVC_HOST}"
BACKEND="${ATTACK_BACKEND:-ldap/${IPA_HOST}}"
KEYTAB="${ATTACK_KEYTAB:-/tmp/web.keytab}"
RULE="${ATTACK_RULE:-s4u-web-rule}"
TARGET="${ATTACK_TARGET:-s4u-web-target}"

payload=$(cat <<EOF
set -e
echo "\${IPA_ADMIN_PASSWORD}" | kinit admin >/dev/null 2>&1 || { echo SETUP_FAIL_KINIT; exit 1; }
for u in alice bob carol dave eve frank; do
  ipa user-add "\$u" --first "\${u^}" --last Lab >/dev/null 2>&1 || true
done
ipa host-add "${SVC_HOST}" --force            >/dev/null 2>&1 || true
ipa service-add "${SVC}" --force              >/dev/null 2>&1 || true
ipa servicedelegationtarget-add "${TARGET}"   >/dev/null 2>&1 || true
ipa servicedelegationtarget-add-member "${TARGET}" --principals="${BACKEND}" >/dev/null 2>&1 || true
ipa servicedelegationrule-add "${RULE}"       >/dev/null 2>&1 || true
ipa servicedelegationrule-add-member "${RULE}" --principals="${SVC}" >/dev/null 2>&1 || true
ipa servicedelegationrule-add-target "${RULE}" --servicedelegationtargets="${TARGET}" >/dev/null 2>&1 || true
rm -f "${KEYTAB}"
ipa-getkeytab -s "${IPA_HOST}" -p "${SVC}" -k "${KEYTAB}" >/dev/null 2>&1 || { echo SETUP_FAIL_KEYTAB; exit 1; }
ipa service-show "${SVC}" >/dev/null 2>&1 || { echo SETUP_FAIL_SVC; exit 1; }
klist -k "${KEYTAB}" >/dev/null 2>&1 || { echo SETUP_FAIL_KT; exit 1; }
kdestroy -A 2>/dev/null || true
echo "svc=${SVC} backend=${BACKEND}"
echo SETUP_OK
EOF
)

if [ -n "$IPA_EXEC" ]; then
  IPA_ADMIN_PASSWORD="$IPA_ADMIN_PASSWORD" $IPA_EXEC "IPA_ADMIN_PASSWORD='$IPA_ADMIN_PASSWORD' bash -c $(printf '%q' "$payload")"
else
  bash -c "$payload"
fi
