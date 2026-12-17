# check-tls-local

Can a compatible client negotiate a post-quantum (PQ) key exchange with each service? Which exchange do the test client and server negotiate automatically? Can it verify the server on that same connection?

Check web, mail, directory and Secure Shell (SSH) services from a terminal. Each address and port gets a separate result. The scanner checks Transport Layer Security (TLS) and SSH handshakes. It never logs in to an account.

[Sample output](examples/example_output.txt) · [Setup and troubleshooting](docs/setup.md) · [Testing](docs/testing.md) · [Changes](CHANGELOG.md) · [MIT license](LICENSE)

## First run

Use Python 3.9 or newer. The demo needs no network, server list or extra packages. From the repository directory, run these commands.

```sh
python3 check_tls_local.py --demo --details none
python3 check_tls_local.py --check-tools
```

For the **single-file release**, replace `check_tls_local.py` with `check-tls-local.pyz`. On Windows use `py -3` in place of `python3`. The source launcher needs the adjacent `checktls` directory.

## Check a server

Replace the example hostname with a system you administer. The first command checks HTTPS, encrypted POP3 mail retrieval and SSH on the same host. Use a previously verified SSH trust file.

```sh
python3 check_tls_local.py --services https,pop3s,ssh --pqc-known-hosts "$HOME/.ssh/known_hosts" server.example.org
```

The default ports are 443, 995 and 22. Use `--services https:8443,imaps,ldaps,tls:9443` for custom ports, encrypted IMAP, encrypted LDAP and generic TLS. The other named TLS service is `smtps` on 465. Mail and directory connections must begin with TLS. STARTTLS and application functions such as mailbox retrieval are outside the check.

To scan several hosts, put one hostname or address per line in a UTF-8 file called `hosts`. Lines may contain comments beginning with `#`. Every selected service is checked on every listed host.

```sh
python3 check_tls_local.py -f hosts --services https,pop3s,ssh --pqc-only --pqc-known-hosts "$HOME/.ssh/known_hosts" --sort attention --json run.json
```

`--pqc-only` skips the separate expiration, revocation and grading checks. **Since 2.7.0, external grading is opt-in.** To keep the 2.6.1 grading behavior in a Unix job, add `--tls-scan rating` to a baseline run. Review [what each mode contacts](docs/setup.md#network-access) before scheduling it.

## Read the result

The main table shows the configured or detected service, address, IP version and port. Compare all rows with the same service number. A label such as POP3S identifies the requested service. A successful handshake alone cannot confirm that the application works.

| Marker | Meaning | First step |
|---|---|---|
| X ACTION | A specific finding needs attention. | Read the affected row in `--tables actions`. Verify unexpected host keys independently. |
| ? UNKNOWN | A measurement or trust check is missing. | Check connectivity, the local client and its trust files. |
| ! PLAN | A configuration change or follow-up is advisable. | Compare the negotiated group with the groups that worked separately. |
| + OK | No action emerged within the checks performed. | Review the scope before relying on the result. |

### Which connection does each column describe?

| Column | What it means |
|---|---|
| Protocol, Negotiated key exchange, Server identity | One handshake between the scanner and the server without a forced group. The application on a different client may choose differently. |
| PQ result | **Automatic** means this connection used PQ. **Test only** means a separate attempt worked. **Offer only** records an SSH advertisement. |
| PQ tests passed | Successful additional single-group attempts divided by attempts made. A dash means none ran. The ordinary handshake and any signature trial are excluded. |
| P-256 exchange | Standalone P-256. The TLS versions identify successful separate tests. Automatic means the ordinary connection used it. |
| P-256 keys | P-256 in server, issuer or SSH host keys. Use the certificate chain table to locate the key. |
| Expires in | Time left on the server certificate at scan time, checked per hostname and port. |

**Example** — X25519, Verified, Failed (40), 0/6 means the ordinary connection used classical X25519 and verified the server. All six attempts to use a specific PQ group ended in a handshake failure. Alert 40 leaves the exact cause open. Alert 70 means the peer rejected the protocol version. [RFC 8446, section 6.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2) defines both alerts. A timeout, missing client capability or untested group leaves a gap in the evidence.

The **Verified PQ groups** column requires a verified server on the same PQ connection. A PQ exchange can still use a classical signature. A separate PQ signature check needs both a successful PQ exchange and suitable signature algorithms. No result proves immunity to attacks or detects a previous compromise.

## Investigate without reconnecting

Reuse a saved 2.6.0, 2.6.1, 2.7.0 or 2.8.0 JSON report. The scanner keeps the original timestamp, decision and exit code. The first command shows all applicable tables and writes an offline HTML report. The other commands focus on a single question.

```sh
python3 check_tls_local.py --from-json run.json --details all --html report.html
python3 check_tls_local.py --from-json run.json --tables pq,groups,p256
python3 check_tls_local.py --from-json run.json --tables validity,cert,identity
```

| Select with `--tables` | What to look for |
|---|---|
| `pq` | Working groups, identity on the PQ connection, and reasons for failed tests |
| `groups`, `ssh-groups` | One column per TLS or SSH group, including groups the client could not test |
| `p256` | TLS 1.2 and 1.3 separately, SSH, signing keys and the hybrid group |
| `validity` | Server certificate dates, renewal, revocation and issuer |
| `cert`, `identity`, `ssh` | Certificate chain, negotiated signatures and SSH host keys |
| `tls` | Python TLS version, cipher suite, web detection and optional grading |
| `actions`, `findings`, `probes` | Priorities, diagnostics and each handshake attempt |

Use `--list-tables` to see all twelve names. Explicit selections show all services unless you add `--details errors`. Use `--details none` for the overview. Display options never enable additional tests. A TLS-only run has no SSH measurements. A run with `--pqc-only` skips certificate validity checks.

Terminal width is detected automatically. Set `--width 244` for a wide saved listing. Use `--palette light` for a bright terminal or `--no-color` for plain text.

## Automation

| Exit | Meaning |
|---|---|
| 0 | All required checks passed. The demo returns 0 and shows a simulated decision. |
| 1 | A baseline or required exchange failed or could not be confirmed. With `--strict`, any service status other than OK also fails. |
| 2 | Invalid arguments, setup failure or file error. |
| 130 | Interrupted at the keyboard. |

For unattended reviews, use `--strict` if unknown identities and migration findings should fail the job. The default `nist` policy requires ML-KEM, a module-lattice-based key encapsulation mechanism. `--pqc-policy hybrid` also accepts the Streamlined NTRU Prime exchange for SSH. Neither policy certifies regulatory compliance.

In a saved JSON report, read `admin.endpoints` for individual addresses, `admin.services` for aggregate results, and `pqc.results` for evidence. `pq_policy_met` records a qualifying exchange. `pq_policy_verified` also requires a verified identity on that exchange. Use the numeric endpoint fields `pq_tests_passed` and `pq_tests_run` for single-group counts. Existing fields such as `possible` and `standard` retain their earlier meanings. Keep real inventories, reports and keys outside the repository.
