# Setup and troubleshooting

Use a maintained Python release where available. The core application supports Python 3.9 and newer without extra packages.

## Check the scanning machine

Run from the repository directory. Use the same Python interpreter, account and environment as the scheduled scan. The first command checks both protocols. The next two limit the check to one.

```sh
python3 check_tls_local.py --check-tools
python3 check_tls_local.py --check-tools --services https --test-without-p256
python3 check_tls_local.py --check-tools --services ssh --pqc-known-hosts "$HOME/.ssh/known_hosts"
```

The scanner resolves the executable paths, checks versions and queries supported algorithms before contacting any target. `--check-tools` stops there. Live scans include these results in the report. Add `--progress` to see the checks before the first connection.

| Local result | What it establishes |
|---|---|
| **INFO** | Selected path and version, or which trust file check ran |
| **READY** | The requested local capability was found |
| **LIMITED** | A capability is missing, a list query failed or a trust file was omitted |
| **UNAVAILABLE** | The selected client failed its version check |

**TLS PQ exchange** requires `X25519MLKEM768` in the output of `openssl list -tls1_3 -tls-groups`. Use an up-to-date OpenSSL 3.5 or newer with that group enabled. The scanner reports other recognized groups even if this one is missing. **SSH PQ exchange** needs a qualifying exchange in `ssh -Q kex`, such as `mlkem768x25519-sha256`. A supported algorithm can still be disabled by local configuration. Local checks cannot confirm server behavior or patch status.

`--check-tools` returns 0 when the required local capabilities are available and 1 when any are missing. Add `--require-ready` to stop with exit 2 on such a gap, before DNS, target connections or managed testssl.sh downloads. A normal scan without this guard continues where possible. With `--pqc off` the scanner checks baseline tools only and the guard is unavailable.

Optional checks cover standalone P-256, PQ signatures (ML-DSA), SSH host key algorithms, SSH trust file selection and the independent TLS path verification API. With `--test-without-p256` the scanner also checks for usable PQ groups and signatures excluding P-256. A **LIMITED** result on these rows alone allows the scan to continue. An explicitly named unreadable trust file is a setup error.

## Choose the clients

| System | Selection |
|---|---|
| macOS | The scanner prefers Homebrew `openssl@3` under `/opt/homebrew` or `/usr/local`. SSH follows your search path. |
| Linux | Check your distribution's OpenSSL and OpenSSH executables. |
| Windows PowerShell | Use `py -3`, native OpenSSL and the OpenSSH client. Quote paths and comma-separated service lists. |
| Solaris 11.4 | Use a Python build with the SSL module. Select compatible executables explicitly if needed. |

`--pqc-openssl` and `--pqc-ssh` select executables for one invocation. Your normal shell commands and SSH configuration remain unchanged.

```sh
python3 check_tls_local.py --check-tools --pqc-openssl /opt/homebrew/opt/openssl@3/bin/openssl --pqc-ssh /opt/homebrew/opt/openssh/bin/ssh
```

On Windows, adapt the executable path to the installed location.

```powershell
py -3 check_tls_local.py --check-tools --services "https,ssh" --pqc-openssl "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
```

**Python TLS** identifies the library linked into Python for the baseline handshake. **OpenSSL CLI** identifies the program used for certificate inspection and per-address TLS handshakes. Their versions and trust stores can differ. Selecting a different executable leaves Python's TLS library unchanged.

## Check HTTP/2 support

Run `python3 check_tls_local.py --check-tools --services https` and look for **Python ALPN · READY** and **HTTP/2 check · READY**. If ALPN is unavailable, use a Python build with [ALPN support](https://docs.python.org/3/library/ssl.html#ssl.HAS_ALPN). Changing `--pqc-openssl` has no effect on this check.

The built-in check validates the server's initial HTTP/2 SETTINGS frame. To also send `HEAD /` over the same HTTP/2 connection, install the optional [h2 package](https://pypi.org/project/h2/) in the scanner's virtual environment.

```sh
python3 -m pip install "h2>=4.3,<5"
python3 check_tls_local.py --services https:8443 --pqc off --require-http2 --tables alpn server.example.org
```

Read **HTTP/2** and the response status separately. A 4xx or 5xx response still confirms the protocol. A successful SETTINGS exchange alone cannot establish application availability. The check covers HTTPS over TCP and excludes cleartext HTTP/2 (`h2c`) and HTTP/3 over QUIC.

With `--services`, only `https` entries enable web checks, including custom ports. Without `--services`, use `--http-mode auto` (default) or `--http-mode yes` to probe for HTTP, and `--no-http` or `--http-mode no` to skip it. `--pqc-only` always skips web checks.

## Verify identity and check for P-256

For TLS algorithm probes, OpenSSL verifies the name and certificate on each connection. An additional local check builds a path from the server certificate to a trusted root. To enable it, install `cryptography` 42 or newer in the same Python environment. For example, use an active virtual environment and run `python3 -m pip install "cryptography>=42"`. Repeat the local check and look for **TLS trust path · READY**. This confirms the API is present. Verification still needs suitable roots.

Use `--pqc-ca-file roots.pem` to supply trusted roots for TLS algorithm probes and path checks. Without it the independent path check uses Python's loaded roots. The baseline, including web checks, always uses Python's default trust store. A browser may build a different path. The `cert` table distinguishes certificates sent by the server from those in the locally verified path.

`--test-without-p256` adds up to two TLS 1.3 handshakes per address where supported.

1. Request PQ groups and signature schemes excluding P-256. This also excludes hybrids containing P-256, such as `SecP256r1MLKEM768`.
2. If no attempt has established a verified connection without P-256, try a classical exchange excluding P-256. The extra attempt may be skipped after network errors or TLS 1.3 rejection.

The scanner checks the negotiated group, signature, server key and independently verified path, including its trust anchor. Restricting the requested algorithms alone cannot exclude P-256 issuer keys. See `--tables routes,layers,p256,cert` for the evidence. A classical fallback can never prove PQ support. A failure on a restricted request leaves other client configurations untested.

For SSH, pass a previously verified `--pqc-known-hosts FILE`. The scanner uses an isolated SSH configuration and sends no passwords or private keys. Without the file, identity remains unverified. Verify a changed fingerprint independently before editing the file. SSH key exchange and host key evidence appear in `--tables ssh-groups,p256,ssh`. The TLS path test does not apply to SSH.

## Troubleshoot certificate revocation

Use `--tables revocation,validity,actions` to compare the evidence for one hostname and port. The scanner requests a stapled response in the OpenSSL handshake. It checks the server's own certificate (the leaf) against the certificate Python verified for this hostname. If the two differ, inspect the TLS terminators and certificate selection before retrying. The result only covers that leaf.

| Observation | What to do |
|---|---|
| No staple, direct OCSP good, no CRL URL | The responder confirmed the status. Check the TLS server's stapling settings if your deployment requires stapling. |
| No staple, no OCSP URL, CRL good | The list covers the certificate. No OCSP responder is advertised. |
| OCSP returned unknown | Confirm that the responder covers this issuer and serial number. |
| A published method is unavailable | Check the URL, scanner connectivity, issuer chain, clock and update times. A failed download or invalid signature leaves that method inconclusive. |

**This update** and **Next update** describe the signed status information in UTC. Check certificate expiry separately in `validity`. The scanner verifies the signature and certificate match for both stapled and direct OCSP responses. It allows five minutes of clock skew. When an OCSP response omits `nextUpdate`, it accepts up to 24 hours since `thisUpdate`. A CRL must have a current validity window with `nextUpdate`.

To inspect a saved leaf certificate, use the OpenSSL executable shown by `--check-tools`. On OpenSSL 3.5.10, combining `-ocsp_uri -ext crlDistributionPoints` can suppress the OCSP URL. Run the queries separately.

```sh
openssl x509 -in leaf.pem -noout -ocsp_uri
openssl x509 -in leaf.pem -noout -ext authorityInfoAccess
openssl x509 -in leaf.pem -noout -ext crlDistributionPoints
```

In Authority Information Access, `CA Issuers` points to the issuer certificate. Only `OCSP` identifies a status responder. For a separate look at stapling on a Unix host, replace the example hostname and run the following command.

```sh
host=server.example.org
openssl s_client -connect "$host:443" -servername "$host" -status </dev/null
```

The line `OCSP response: no response sent` describes only that handshake. The scanner reports absence separately and does not enforce TLS Feature (Must-Staple) requirements. A printed response still needs verification. The scanner reads the staple from the TLS 1.2 certificate status message or the TLS 1.3 leaf certificate entry.

## Network access

| Mode | External activity |
|---|---|
| `--demo`, `--list-tables`, `--from-json` | No network. Saved paths and commands are never executed during review. |
| `--check-tools` | Starts local clients to inspect capabilities. No connection to a server. |
| `--pqc-only` | Resolves targets and starts several TLS or SSH handshakes per address. |
| Default | Also checks reachability, service identity, validity dates and revocation for TLS. Web checks add up to two TLS connections per address and may send `HEAD /` on each. |
| `--tls-scan rating` or `full` | Adds testssl.sh. The managed mode uses Git to download or update executable code. A full scan can make many connections. |

With `--revocation soft` (default) or `hard`, the scanner checks published HTTP(S) sources even when the server supplies a staple. A direct OCSP query can disclose the issuer and certificate serial number to the responder. The scanner may also download the issuer certificate or a CRL. These requests require a match with the leaf verified by Python. Use `--revocation off` to skip the scanner's stapling check and issuer requests. External tools such as testssl.sh have their own network behavior.

For controlled grading, select a trusted local copy with `--testssl /path/to/testssl.sh`. This enables rating and avoids managed downloads. Grading requires a suitable Unix shell and external utilities. For Windows grading run the whole tool inside Windows Subsystem for Linux (WSL). On Solaris, verify the external script and shell dependencies separately. The core scanner does not require Bash or Git.

## When results differ

- **Several addresses.** Web and algorithm probes reuse the same resolved addresses. Each web connection goes directly to the chosen IP, retaining the hostname for SNI, certificate verification and HTTP. Python uses its default trust store. A grade or certificate lifetime applies to the hostname and port and can appear on several rows.
- **Missing network details.** A failed DNS lookup skips TCP and subsequent checks. Ping is advisory and may be unavailable. The CNAME lookup needs `dig`.
- **An alert despite a successful exchange.** Open `--tables alerts,probes` to find the affected attempt. For alert 40, compare the requested group and signature with the working connection. For alert 70, check the TLS versions enabled for this hostname and port at the proxy or service that terminates TLS.
- **Missing or inconclusive evidence.** Check `--tables findings` and local capabilities before changing the server. A timeout or an untested algorithm leaves support unknown.

Reports can contain sensitive hostnames and diagnostics. Save them in a private directory. On Unix the scanner writes new report files with owner-only access. On Windows use a directory with restrictive access permissions.

## Technical references

- [OCSP status times, RFC 6960 §2.4](https://www.rfc-editor.org/rfc/rfc6960.html#section-2.4) and [CRL distribution points, RFC 5280 §4.2.1.13](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.13)
- [TLS 1.2 stapling, RFC 6066 §8](https://www.rfc-editor.org/rfc/rfc6066.html#section-8) and [TLS 1.3 certificate extensions, RFC 8446 §4.4.2.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.1)
- [ALPN protocol selection, RFC 7301 §3.2](https://www.rfc-editor.org/rfc/rfc7301.html#section-3.2)
- [Starting HTTP/2 over TLS, RFC 9113 §3.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.2) and [the connection preface, §3.4](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.4)
- [OpenSSL group selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [OpenSSH post-quantum key exchange](https://www.openssh.org/pq.html)
- [Certificate path verification in cryptography](https://cryptography.io/en/latest/x509/verification/)
