# check_tls_local 2.6.1

Check HTTPS, mail, directory, and SSH services from a Unix terminal. Compare post-quantum key exchange support, the test client’s default choice, and server identity verification per address and port.

[Release history](HISTORY.md) · [Sample terminal report](examples/example_output.txt)

The terminal overview shows the status and next step for each service address. Match the service number and IP address to the detail tables. HTML is optional.

## Try it locally

Try these offline commands in the unpacked directory.

```sh
tool=./check_tls_local.py
python3 "$tool" --demo --tables actions,pq,p256
python3 "$tool" --list-tables
python3 "$tool" --check-tools
```

The committed [sample](examples/example_output.txt) uses fictional hosts. To produce your own offline examples, run the following command.

```sh
python3 "$tool" --demo --tables all --json example.json --html example.html
```

Plain text is the default when redirecting output. HTML is written only when requested.

## Check your servers

Each inventory file (`hosts`, `webhosts`, or `sshhosts`) lists authorized targets, one hostname or IP address per line. Omit the URL scheme and port. Use `#` for comments.

### Several services per host

To check HTTPS, encrypted POP3 mail retrieval (POP3S), and Secure Shell (SSH) in one run, put the hostnames in `hosts` and select the services explicitly.

```sh
python3 "$tool" -f hosts --services https:443,pop3s:995,ssh:22 \
  --pqc-only --pqc-known-hosts "$HOME/.ssh/known_hosts" \
  --sort attention --tables actions,pq,p256,cert,ssh --json run.json
```

The scanner checks every selected service on every listed host. It probes only the named ports. These selections are equivalent.

- `--services https:443,pop3s:995,ssh:22`
- `--services https,pop3s,ssh`
- `--services https,pop3s --services ssh`

You can also select `imaps`, `smtps`, `ldaps`, or `tls:<port>` for another encrypted service. Use a port suffix to override a default, for example `--services https:8443,tls:9443`.

The mail and directory checks require **implicit Transport Layer Security (TLS)**. The server must start TLS as soon as the client connects. The scanner does not negotiate STARTTLS or log in. Non-web selections skip the built-in HTTP probe. The optional testssl.sh engine may still perform its own service detection. A successful POP3S check confirms the tested transport properties. Mailbox access and message retrieval remain untested.

Use `--services` on its own for service selection. It cannot be combined with `--port`, `--ssh`, `--ssh-only`, `--ssh-host`, `--ssh-port`, `--no-http`, or `--http-mode`.

### Web or SSH inventories

**Web servers.** This command checks the TLS handshake, server identity, and certificate keys. The service appears as `TLS` because this quick check skips HTTP detection and has no explicit service label.

```sh
python3 "$tool" -f webhosts --pqc-only --sort attention \
  --tables actions,pq,p256,cert --json web.json
```

Remove `--pqc-only` to include baseline checks for certificate lifetime, revocation, and the testssl.sh grade. Use `--tls-scan off` to keep the local baseline checks and skip testssl.sh.

**SSH.** Use the first command for hosts running both web and SSH services or the second for a separate SSH list.

```sh
python3 "$tool" -f webhosts --ssh --pqc-known-hosts "$HOME/.ssh/known_hosts" \
  --progress --sort attention --json combined.json

python3 "$tool" -f sshhosts --ssh-only --pqc-known-hosts "$HOME/.ssh/known_hosts" \
  --tables actions,ssh,pq,p256 --json ssh.json
```

When you omit `--services`, use `--ssh-host name` for extra SSH targets. Change the default ports with `--port` (443) and `--ssh-port` (22).

Supply a trusted `known_hosts` file to verify SSH identity. Otherwise the tool uses a temporary file and reports the identity as unverified. It runs SSH with `-F /dev/null`, uses the default username `pqc-probe`, and sends no passwords or client keys. The server may log several connection attempts. Your personal SSH files stay unchanged.

## Read the overview

Each service gets one row per tested address. Addresses for the same service share a number. This fictional excerpt shows three services on one host.

| No. | Host | Service | IP address | Family:Port | Status |
|---|---|---|---|---|---|
| 1 | web.example.org | HTTPS | 192.0.2.10 | IPv4:443 | + OK |
| 1 | web.example.org | HTTPS | 2001:db8::10 | IPv6:443 | ! PLAN |
| 2 | web.example.org | POP3S | 192.0.2.10 | IPv4:995 | + OK |
| 2 | web.example.org | POP3S | 2001:db8::10 | IPv6:995 | + OK |
| 3 | web.example.org | SSH | 192.0.2.10 | IPv4:22 | + OK |
| 3 | web.example.org | SSH | 2001:db8::10 | IPv6:22 | ? UNKNOWN |

Look up service **1** and address **2001:db8::10** to investigate the web finding. The status combines the address-specific tests with any baseline findings for the same hostname and port. The grade and certificate lifetime come from that shared baseline. A finding on one port does not apply to the other ports.

**Service** uses your `--services` label even with `--pqc-only`. The label records what you asked to test. Without a label, the scanner shows `HTTPS` when HTTP was detected or explicitly configured, `TLS` for generic or unconfirmed TLS, and `SSH` for Secure Shell. Port 443 alone does not confirm HTTPS.

**Family:Port** identifies the IP version and port. Failed name resolution appears as `Unresolved` and, for example, `?:443`. With `--pqc off`, addresses come from DNS only and each row reflects the assessment for the hostname and port.

| Status | What to do |
|---|---|
| X ACTION | Address a specific finding, such as a mismatched SSH host key or a revoked certificate. Verify unexpected fingerprints through an independent channel. |
| ? UNKNOWN | Resolve a missing measurement. Check the local tools, network path, and trust settings. |
| ! PLAN | Schedule a change or follow-up test. The server may support a stronger exchange than the client selects by default. |
| + OK | No priority finding surfaced within the selected checks. |

**PQ support** means a compatible client completed a post-quantum (PQ) key exchange. An SSH offer alone leaves support unconfirmed. Results apply only to the methods and addresses tested.

**Default** shows what the test client selected. Your browser or personal SSH configuration may choose differently. **Identity** covers the default connection. The `pq` table shows which PQ exchanges also verified the server’s identity in the same handshake. Signatures can still use classical cryptography.

If PQ works but the default is classical, check client and server preferences first. If addresses disagree, compare IPv4 and IPv6 listeners and load balancer backends.

**P-256** is an elliptic curve. Run `--tables p256,cert` to decide what to change.

| Where P-256 appears | Next step |
|---|---|
| Key exchange | Test alternative groups before retiring plain P-256. A hybrid exchange also uses a PQ method. |
| Server or SSH host key | Plan a key rotation. Reissue the TLS certificate or distribute the new SSH fingerprint before retiring the old key. |
| Certificate authority (CA) | Check the actual trust path and ask the issuer for a replacement chain if needed. |

Chrome’s announced change for March 15, 2027 concerns P-256 **CA keys** on paths to the Chrome Root Store. Locally trusted private roots are outside that rule. A browser can build a different path from the scanner. A finding alone does not establish a compromise.

## Review a saved run

```sh
python3 "$tool" --from-json run.json --tables actions
python3 "$tool" --from-json run.json --tables cert,p256 --html certificates.html
python3 "$tool" --from-json run.json --tables probes --details errors
```

Use a trusted, complete JSON report from 2.6.0 or 2.6.1. Replace `run.json` with `web.json` for the web-only example or `example.json` for sample data. Offline review preserves the original assessment, timestamp, and exit code. It never refreshes certificate status. Optional HTML reports work offline without JavaScript.

| `--tables` selection | Question answered |
|---|---|
| `actions` | Which services need the same fix? |
| `pq` | What worked per address, by default and with a specific method requested? |
| `p256` | Where did the scanner observe P-256? |
| `cert` | Which certificate keys were sent or locally verified? |
| `identity` | How did the server prove its identity? |
| `ssh` | Which SSH key and fingerprint did the server present? |
| `tls` | What were the grade, expiration date, and revocation result? Requires the baseline. |
| `findings` | Which diagnostics explain the verdict? |
| `probes` | What happened during each handshake attempt? |

By default, details focus on services needing attention. Explicit table selections include all services in the requested table order. Add `--details errors` to filter out OK services. Use `--tables all` for all nine tables or `--details none` alone for the overview. Display filters preserve the full JSON measurements. `--raw-details` adds terminal diagnostics.

## Environment and scope

- Use Python 3.9 or later, a UTF-8 terminal, and current OpenSSL and OpenSSH clients. No Python packages are required. For independent local certificate path validation, install `cryptography>=42` in a virtual environment. Without it, the scanner still examines the certificates the server sends and checks identity through OpenSSL.
- On macOS the scanner looks for Homebrew OpenSSL under `/opt/homebrew/opt/openssl@3/bin/openssl` and then `/usr/local/opt/openssl@3/bin/openssl`. SSH follows `PATH`. Override either client with `--pqc-openssl` or `--pqc-ssh`. The Python baseline may use a different TLS library and trust store. `--pqc-ca-file` applies to the additional TLS probes.
- Algorithm probes check all resolved addresses unless you specify `--one-address`. The baseline applies to a hostname and port together. A load balancer may route separate attempts to different servers.
- The default baseline can download or update testssl.sh from its official Git repository. Use `--testssl /path/to/testssl.sh` for a local copy. Revocation checks may send certificate identifiers to the issuer. Use `--revocation off` to disable them.
- Use `--palette vivid`, `--palette light`, `--palette ansi`, `--no-color`, or `--width 150`. Each status has a symbol and text. Reports replace existing output files and may include internal names and diagnostics.

## Automation

For daily monitoring, use `--strict` to return exit code 1 for **any service status other than OK**. Otherwise a P-256 finding or unverified SSH identity can coexist with exit code 0.

| Exit code | Meaning |
|---|---|
| 0 | Required checks passed. A successful demo also returns 0 and displays the simulated result. |
| 1 | The baseline failed, a required key exchange was unconfirmed on at least one address, or strict checks failed. |
| 2 | Command, setup, or file error. |

The default `--pqc-policy nist` requires ML-KEM, the module-lattice-based key encapsulation mechanism. This check alone cannot certify compliance. `--pqc-policy hybrid` also accepts OpenSSH’s alternative SNTRUP exchange. `--pqc report` makes PQ support informational for the default exit code. `--pqc off` disables the additional probes, including P-256 checks.

`--check-tools` tests the local clients. It returns 1 if either client lacks a recognized exchange that meets the chosen policy.

The English status values in 2.6.1 are `ACTION`, `UNKNOWN`, `PLAN`, and `OK`. Update any scripts that parse 2.6.0 display labels. In 2.6.1 JSON, `admin.endpoints` contains the per-address overview. Use `admin.services` for the combined service status, actions, and issue codes. Splitting the display into address rows leaves exit codes unchanged. At the service level, `pq_policy_met` covers all tested addresses. `pq_policy_verified` also requires identity verification on a qualifying exchange at each address. See `pqc.results` for individual probes and `results` for the baseline.

## Public repository hygiene

Keep real inventories, reports, trust files, private keys, and logs outside the checkout. These files can disclose hostnames and security settings. The included `.gitignore` covers common names only. Review staged changes with `git diff --cached` before publishing.

The scanner runs locally. Depending on the selected options it can contact the listed servers, name servers, certificate issuers, and the testssl.sh repository. For the smallest set of requests, use `--pqc-only`. For an entirely offline example, use `--demo`.

## Tests and references

Run `python3 -m unittest discover -v` in the unpacked directory. Integration tests use temporary keys, modern OpenSSL, and 127.0.0.1 only. SSH tests also need sshd, ssh-keygen, and a non-root account. Some tests skip if prerequisites are missing. Grading tests use sample data.

- [Chrome security and public P-256 certificate chains](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
- [OpenSSH post-quantum key exchange](https://www.openssh.org/pq.html)
- [OpenSSL s_client and -showcerts](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [Python cryptography certificate path verification](https://cryptography.io/en/latest/x509/verification/)
- [OpenSSH client configuration](https://man.openbsd.org/ssh)
