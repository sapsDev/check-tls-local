# check-tls-local

Check Transport Layer Security (TLS) and Secure Shell (SSH) services from a terminal. For each address and port, see what this scanner negotiates automatically and what a client can request explicitly. Find out whether a verified TLS connection can combine post-quantum (PQ) key exchange with a certificate path free of P-256.

[Sample output](examples/example_output.txt) · [Setup and troubleshooting](docs/setup.md) · [Testing](docs/testing.md) · [Changes](CHANGELOG.md) · [MIT license](LICENSE)

## Start offline

Use Python 3.9 or newer. Run the demo from the repository directory, then check the local TLS client. Both commands work without contacting a server.

```sh
python3 check_tls_local.py --demo --tables actions,routes,layers,alerts
python3 check_tls_local.py --check-tools --services https --test-without-p256
```

Look for **READY** on **TLS PQ exchange** and **TLS trust path**. The first needs an OpenSSL executable that lists `X25519MLKEM768`. The second needs the verification API in `cryptography` 42 or newer to inspect the path through the trusted root. [Setup](docs/setup.md) explains the other checks, including how to select a different client. Omit `--services https` to check both TLS and SSH.

For the **single-file release**, replace `check_tls_local.py` with `check-tls-local.pyz`. The source launcher needs the adjacent `checktls` directory. On Windows use `py -3` in place of `python3`.

## Check a server

Replace the example hostname with a system you administer. This command checks HTTPS on every resolved IPv4 and IPv6 address. It saves the measurements for offline review.

```sh
python3 check_tls_local.py --services https --require-ready --test-without-p256 --details all --json run.json server.example.org
```

`--test-without-p256` requests a TLS 1.3 handshake with PQ key exchange and no P-256 groups or signatures. If no attempt has demonstrated a verified connection without P-256, the scanner can try a second TLS 1.3 connection using classical exchange. That fallback can demonstrate **Without P-256** alone.

`--require-ready` stops before network access if the selected client cannot list the required exchange. It does not require the optional path or signature checks to be available. Without this flag, the scanner continues with the checks it can run. Add `--progress` to see local checks on standard error before connections begin.

For HTTPS, encrypted POP3 mail retrieval and SSH on ports 443, 995 and 22, supply a previously verified SSH trust file.

```sh
python3 check_tls_local.py --services https,pop3s,ssh --pqc-known-hosts "$HOME/.ssh/known_hosts" server.example.org
```

Use `--services https:8443,imaps,smtps,ldaps,tls:9443` for custom ports and other services that begin with TLS. The scanner skips account logins and does not implement STARTTLS. A successful handshake alone cannot confirm that the application works.

For multiple hosts, replace the hostname with `-f hosts`. Use one hostname or address per line in a UTF-8 file. `#` starts a comment. Each selected service runs on every listed host. `--one-address` limits algorithm tests to the first address per host. Review [what each mode contacts](docs/setup.md#network-access) before scheduling a run.

## Read the overview

Rows sharing a service number refer to the same hostname and port. Compare their addresses. **Protocol**, **Negotiated key exchange** and **Server identity** describe the automatic connection. The outcome depends on both peers. A browser or your regular SSH client may choose differently.

| Question | Works | Auto |
|---|---|---|
| **PQ exchange** | Did any connection negotiate PQ and verify the server on that connection? | Did this scanner do so with its normal algorithm list? |
| **Without P-256** (TLS) | Did any verified connection avoid P-256 in the exchange, server key and locally verified path through the trust anchor? | Did the automatic connection meet all those conditions? |

**PQ Works = Yes, Auto = No** means a separate test succeeded while the automatic connection used a classical exchange. Check group preferences on both sides. **Unverified** means the exchange worked but the server identity could not be confirmed on that attempt. **Failed** refers to the attempts made. **Unknown** means evidence is missing.

**Can I get both on one connection?** Read `--tables routes`. Two **Yes** answers in the overview can come from different attempts. **Both work = Yes** requires a single verified TLS connection meeting both goals. **Proof** names that attempt. **Both auto** checks the automatic connection alone. **Restricted test** and **Classical without P-256** report the extra attempts separately.

**Why might P-256 still appear?** A TLS server can negotiate `X25519MLKEM768` and sign that same handshake with a P-256 key. The exchange establishes session secrets. The signature authenticates the server. Use `--tables layers` to see each step. A PQ exchange alone cannot establish that signatures resist quantum attacks or detect a previous compromise.

### Which results need attention?

| Marker | Meaning | First step |
|---|---|---|
| X ACTION | An urgent finding or a failed requirement | Open `actions` for the affected host or address, remedy and verification step. |
| ? UNKNOWN | Missing or inconclusive evidence | Check connectivity, local tools and trust files. |
| ! REVIEW | A renewal or configuration choice merits review | Check the reason before changing the service. |
| + OK | No action indicated by the checks run | Confirm that the scope covers your requirements. |

New scans use **REVIEW** in place of **PLAN**. A P-256 exchange available only for compatibility is informational. Automatic use of P-256, a P-256 TLS server key or a P-256 issuer key in the verified path prompts review. If the automatic exchange is classical and the server rejects every tested PQ group, the default policy produces **ACTION** when the tests are conclusive. A failed individual group can coexist with a successful PQ result.

**TLS baseline** covers DNS, TCP, certificate trust and hostname, validity dates, remaining lifetime, revocation and optional grading once per hostname and port. A valid certificate with six days left fails the default 30-day threshold. Baseline results are shared across addresses. SSH has no TLS baseline. `--pqc-only` skips the baseline. `--pqc off` runs only the TLS baseline and skips all PQ and P-256 probes.

## Investigate without reconnecting

```sh
python3 check_tls_local.py --from-json run.json --details all --html report.html
python3 check_tls_local.py --from-json run.json --tables routes,layers,pq,groups,p256
python3 check_tls_local.py --from-json run.json --tables alerts,probes,findings
```

Replay accepts JSON from 2.6.0, 2.6.1, 2.7.0, 2.8.0, 2.8.1 and 2.9.0. It preserves the scan time, priorities and exit code. Older **PLAN** labels appear as **REVIEW**. Missing measurements require a fresh scan.

| Select with `--tables` | What to look for |
|---|---|
| `actions` | Prioritized findings, what to change and how to verify it |
| `routes`, `layers` | Both goals on one TLS connection, automatic connection by layer |
| `baseline`, `names`, `tls` | Network checks, certificate names, Python TLS, web detection and optional grading |
| `pq`, `groups`, `ssh-groups` | Successful and verified exchanges, results per TLS or SSH group |
| `p256` | TLS 1.2 and 1.3 separately, SSH, signing keys and hybrid groups |
| `validity`, `cert` | Dates, renewal, revocation, issuer and certificate path |
| `identity`, `ssh` | Server signature, identity checks and SSH host keys |
| `alerts`, `probes`, `findings` | TLS alerts by test, individual attempts and diagnostics |

In `pq`, **1/6** means one of six extra single-group trials negotiated the requested group. The automatic, signature and restricted tests are separate. In `alerts`, **40** means the handshake failed without identifying the exact cause. **70** means the peer rejected the protocol version. See [RFC 8446, section 6.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2).

Use `--list-tables` for all 17 names. By default the scanner shows selected details for services needing attention. `--details all` shows all applicable tables and services. Explicit `--tables` selections include every service unless you add `--details errors`. `--details none` keeps the overview. Display options never start extra tests.

Terminal width is detected automatically. Set `--width 244` for a wide saved listing. Use `--palette light` for a bright terminal or `--no-color` for plain text.

## Automation

The default `--pqc require --pqc-policy nist` requires an ML-KEM exchange on each tested address. `--pqc-policy hybrid` also accepts Streamlined NTRU Prime (SNTRUP) for SSH. `--pqc report` makes the exchange result informational for the normal exit code. Neither policy certifies compliance.

| Exit | Meaning |
|---|---|
| 0 | Required checks passed. The demo returns 0 and shows a simulated decision. |
| 1 | A baseline or required exchange failed or could not be confirmed. With `--strict`, any service status other than OK also fails. `--check-tools` returns 1 for missing required local capabilities. |
| 2 | Invalid arguments, file or setup error, including a failed `--require-ready` check. |
| 130 | Interrupted at the keyboard. |

For additional requirements, inspect `admin.endpoints` in JSON. `pq_policy_met` records a qualifying exchange. `pq_policy_verified` additionally requires verified identity on that exchange. For TLS, require `combined_works` or `combined_auto` to equal `Yes` if both goals are mandatory. `--test-without-p256` adds evidence without requiring a positive result. See `admin.services` for aggregate results and `pqc.results` for individual attempts. Keep real inventories, reports and keys outside the repository.
