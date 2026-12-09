# freeipa-kerberos-detection

Abuse Kerberos **constrained delegation** on a [FreeIPA](https://www.freeipa.org/) realm —
and detect it with Wazuh.

The attack never touches a victim's password. It starts from a single compromised service
keytab that has *protocol transition* + *constrained delegation* configured (a common,
legitimate setup for web apps that call a backend as the logged-in user). From that one
keytab the attacker uses **S4U2Self** to mint a ticket *as any user*, then **S4U2Proxy** to
present that identity to a backend service — including impersonating `admin`. That is full
account takeover with no credential theft and no victim interaction.

The hard part of detection is that constrained delegation is *supposed* to happen: the IPA
management framework itself does S4U2Proxy on every console action. So the signal isn't "an
S4U request occurred" — it's the **S4U2Self → S4U2Proxy protocol-transition chain against a
privileged principal**, which a normal delegating service never produces.

## Pieces

| File | What it is |
|------|------------|
| `setup.sh` | Provisions the scenario: victim users, an attacker-controlled `HTTP/web.<domain>` service, a constrained-delegation rule to a backend, and the service keytab. Reads the admin password from `IPA_ADMIN_PASSWORD`; nothing is written to the repo. |
| `attack.py` | The attack. `chain admin` is the headline (S4U2Self then S4U2Proxy as admin). Also `s4u2self`, `s4u2proxy`, `mass` (ticket harvesting), `downgrade` (RC4/overpass tell), `crossrealm` (trust-hopping), and `benign` (negative control). |
| `kdc_forward.py` | Tails the MIT `krb5kdc.log`, joins each same-PID `TGS_REQ` to its `s4u-client` line, suppresses the IPA framework's own S4U2Proxy baseline, and ships a compact event feed to Wazuh as paced syslog/UDP. No ticket material leaves the host. |
| `wazuh/freeipa_decoder.xml` | Decodes the `src/event/path/remote/from` feed. |
| `wazuh/freeipa_rules.xml` | The detection rules (below). |
| `test_forward.py` | Unit tests for the log parser: S4U classification, PID correlation, framework suppression, cross-realm, downgrade. |

## The detection

| Rule | Level | Fires on |
|------|-------|----------|
| S4U2Self | 4 | a service minted a ticket as another user (protocol transition) |
| S4U2Proxy | 5 | a service presented a delegated identity to a backend |
| **enctype downgrade** | 10 | an RC4/DES Kerberos request in an AES realm — golden/silver-ticket or overpass-the-hash tell |
| cross-realm TGT | 8 | a referral TGT for a foreign realm — trust-hopping / recon |
| **S4U2Self as admin** | 10 | protocol transition targeting a privileged principal |
| **impersonation chain** | 12 | S4U2Self → S4U2Proxy as `admin` from one service — delegation account takeover |
| **mass S4U2Self** | 10 | 5+ S4U2Self from one service in 120s — ticket harvesting |

Correlation keys on the **service principal** (`krb_from`), not source IP: every request
reaches the KDC from the same host address, so the source address cannot separate attacker
from baseline.

## Why protocol transition is the dangerous bit

With `S4U2Self`, a service that is trusted for protocol transition can obtain a ticket *to
itself as an arbitrary user* without that user ever authenticating. Chained into `S4U2Proxy`,
it then acts as that user against any backend it's allowed to delegate to. Scope the
delegation target carefully, prefer `ok_as_delegate` only where truly needed, and treat the
keytab of any protocol-transition service as a Tier-0 secret — its compromise is equivalent
to compromising every account it can impersonate.

## Run

```sh
# on an IPA-enrolled host (or wrap with IPA_EXEC for a remote/containerised KDC)
IPA_ADMIN_PASSWORD=... ./setup.sh

# ship KDC events to your Wazuh manager
WAZUH_SYSLOG=10.0.0.20:514 python3 kdc_forward.py &

# drive the attack
python3 attack.py chain admin        # the privileged impersonation chain
python3 attack.py mass 9             # ticket harvesting
python3 attack.py downgrade          # RC4 request
python3 attack.py crossrealm         # foreign-realm TGT

python3 -I test_forward.py           # unit tests
```

Deploy `wazuh/freeipa_decoder.xml` to `/var/ossec/etc/decoders/` and
`wazuh/freeipa_rules.xml` to `/var/ossec/etc/rules/`, then
`wazuh-analysisd -t` and restart the manager. Example rule IDs are 100820–100827; renumber
into your own custom range if they clash.

## Caveats

A lab reference, not a turnkey product. Rule thresholds (mass-S4U frequency, which principals
count as "privileged") want tuning to your realm — in particular, list the service principals
that legitimately perform protocol transition so their chains don't page you.

## License

MIT — see `LICENSE`.
