# Setup and troubleshooting

The core application uses the Python standard library. Use a maintained Python release where available. Python 3.9 remains supported for older installations.

## Choose the clients

| System | First local check | What to check if an algorithm is missing |
|---|---|---|
| macOS | `python3 check_tls_local.py --check-tools` | The scanner prefers Homebrew OpenSSL under `/opt/homebrew` or `/usr/local`. SSH follows your search path. |
| Linux | `python3 check_tls_local.py --check-tools` | Check the OpenSSL and OpenSSH versions supplied by your distribution. |
| Windows PowerShell | `py -3 check_tls_local.py --check-tools` | Use a native OpenSSL executable and the OpenSSH client. Quote paths and comma-separated service lists. |
| Solaris 11.4 | `python3 check_tls_local.py --check-tools` | Use a Python build with the SSL module. Point the scanner at compatible OpenSSL and OpenSSH binaries when the system clients lack algorithms. |

For the TLS hybrid group `X25519MLKEM768`, use OpenSSL 3.5 or newer with the relevant groups enabled. For SSH, check the actual list from `ssh -Q kex`. A suitable exchange is `mlkem768x25519-sha256`. Local client support alone says nothing about a server. The tools check returns 1 if either client has no recognized exchange for the selected policy.

Override paths for a single invocation. This leaves your shell, SSH configuration and system defaults unchanged.

```sh
python3 check_tls_local.py --check-tools --pqc-openssl /opt/homebrew/opt/openssl@3/bin/openssl --pqc-ssh /opt/homebrew/opt/openssh/bin/ssh
```

On Windows, adapt the executable path to the installed location.

```powershell
py -3 check_tls_local.py --services "https,pop3s,ssh" --pqc-only --pqc-openssl "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" --pqc-known-hosts "$HOME\.ssh\known_hosts" server.example.org
```

Use `--services` for explicit service lists. Older commands using `--port`, `--ssh`, `--ssh-host`, `--ssh-port`, `--ssh-only` or HTTP detection options should keep using those flags separately.

## Network access

| Mode | External activity |
|---|---|
| `--demo`, `--list-tables`, `--from-json` | No network. Saved paths and commands are never executed during review. |
| `--check-tools` | Starts local clients to inspect capabilities. No connection to a server. |
| `--pqc-only` | Resolves targets and starts several TLS or SSH handshakes per address. |
| Default | Also checks reachability, service identity, validity dates and revocation for TLS. The web probe may send an HTTP HEAD request. |
| `--tls-scan rating` or `full` | Adds testssl.sh. The managed mode uses Git to download or update executable code. A full scan can make many connections. |

If an issuer provides an Online Certificate Status Protocol (OCSP) responder, a revocation query can disclose the issuer and certificate serial number. The scanner may also download the issuer certificate or a certificate revocation list. Disable issuer requests with `--revocation off`. Use `--revocation hard` when an unknown result should fail the baseline.

For controlled grading, select a trusted local copy with `--testssl /path/to/testssl.sh`. This enables rating and avoids managed downloads. Grading requires a suitable Unix shell and external utilities. For Windows grading run the whole tool inside Windows Subsystem for Linux (WSL). On Solaris, verify the external script and shell dependencies separately. The core scanner does not require Bash or Git.

## When results differ

- **Several addresses.** Algorithm probes run per address. The baseline covers a hostname and port, so its grade and certificate lifetime may appear on several rows. With `--pqc off`, listed addresses come only from name resolution. With `--one-address`, the algorithm probe uses the first address returned by the local resolver.
- **SSH identity unknown.** The test uses an isolated configuration and sends no passwords or private keys. Pass a trusted `known_hosts` file. Without it the tool cannot authenticate the host. Verify a changed fingerprint out of band before editing your trust file.
- **TLS identity differs between tests.** Python and the OpenSSL command can have different trust stores. `--pqc-ca-file` affects the extra TLS checks. The Python baseline uses its own default trust store. To enable a second local path check, install `cryptography>=42` in the Python environment that launches the scanner. Without it, the extra path check can remain unknown.
- **P-256 finding.** This elliptic curve can appear in key exchange, a server signing key, or a certificate authority (CA) key. Use `--tables p256,cert` to locate it before changing keys. A hybrid group combining P-256 with ML-KEM is recorded separately. A P-384 replacement is still classical. Chrome’s announced March 15, 2027 policy concerns P-256 CA keys in paths to the Chrome Root Store. Locally trusted private roots are outside that change. A locally built chain may differ from the browser’s.
- **Weak or missing evidence.** View `--tables probes,findings` and the local clients before changing a server. A timeout, a missing client or a failed check cannot establish lack of server support.

Reports can contain sensitive hostnames and diagnostics. Save them in a private directory. On Unix the scanner writes new report files with owner-only access. On Windows use a directory with restrictive access permissions.

## Technical references

- [OpenSSL group selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [OpenSSH post-quantum key exchange](https://www.openssh.org/pq.html)
- [Certificate path verification in cryptography](https://cryptography.io/en/latest/x509/verification/)
- [Chrome certificate-chain policy](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
