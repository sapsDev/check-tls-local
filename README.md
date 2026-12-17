# check-tls-local

Can a compatible client negotiate a post-quantum (PQ) key exchange with each service? Which exchange does it choose by default? Can it verify the server on that same connection?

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
| ! PLAN | A configuration change or follow-up is advisable. | Compare the default choice with available exchanges. |
| + OK | No action emerged within the checks performed. | Review the scope before relying on the result. |

**Example.** `PQ support = Yes` with `Default = Classical` means a forced test succeeded. The normal test connection still used a classical exchange. Check client and server preferences. `Offered` records an advertisement only. `Unproven` means no tested exchange established support.

**Identity** describes the default connection. To confirm identity on a successful PQ exchange, read **With verified identity** in the `pq` table. Signatures can remain classical. No result proves that a system is immune to attacks or detects a previous compromise.

## Investigate without reconnecting

Reuse a saved report from 2.6.0, 2.6.1 or 2.7.0. The scanner preserves the original timestamp and decision. The third command also writes a local HTML report.

```sh
python3 check_tls_local.py --from-json run.json --tables actions,pq
python3 check_tls_local.py --from-json run.json --tables p256,cert,identity
python3 check_tls_local.py --from-json run.json --tables all --html report.html
```

Use `--list-tables` to see all nine views. Selected tables show every service unless you add `--details errors`. Use `--details none` alone for the overview. All statuses include text and symbols. Use `--palette light` for a bright terminal or `--no-color` for plain text.

## Automation

| Exit | Meaning |
|---|---|
| 0 | All required checks passed. The demo returns 0 and shows a simulated decision. |
| 1 | A baseline or required exchange failed or could not be confirmed. With `--strict`, any service status other than OK also fails. |
| 2 | Invalid arguments, setup failure or file error. |
| 130 | Interrupted at the keyboard. |

For unattended reviews, use `--strict` if unknown identities and migration findings should fail the job. The default `nist` policy requires ML-KEM, a module-lattice-based key encapsulation mechanism. `--pqc-policy hybrid` also accepts the Streamlined NTRU Prime exchange for SSH. Neither policy certifies regulatory compliance.

In a saved JSON report, read `admin.endpoints` for individual addresses, `admin.services` for aggregate results, and `pqc.results` for evidence. `pq_policy_met` records a qualifying exchange. `pq_policy_verified` also requires a verified identity on that exchange. Keep real inventories, reports and keys outside the repository.
