# Testing and release checks

## Test scope for 2.11.0

All 176 tests passed on Linux x86-64 with CPython 3.9.25, 3.10.22, 3.11.18, 3.12.16, 3.13.5, 3.14.11 and 3.15.3. This run included the optional `h2` and `cryptography` packages. The Python 3.12 run without site packages passed 168 tests and skipped eight.

The suite uses short-lived TLS and SSH listeners on 127.0.0.1 with temporary keys. It tests automatic and restricted TLS handshakes, trust paths, separate services on one host and SSH host key verification. No production endpoints or mail accounts are involved.

The revocation tests use a temporary certificate authority, TLS servers, a local OCSP responder and a local CRL server. They cover OCSP-only and CRL-only certificates, both methods, no method, and the separate CA Issuers URL. TLS 1.2 and TLS 1.3 fixtures test extraction of the original OCSP staple. Other cases include delegated signers, wrong certificate IDs, stale responses, a revoked staple overriding two good results and an expired CRL that lists the serial. Failed identity checks and mismatched leaf certificates prevent requests to issuers.

On OpenSSL 3.5.10 we reproduced two diagnostic pitfalls using temporary certificates. Combining `-ocsp_uri -ext crlDistributionPoints` suppressed the OCSP URL. An OCSP response issued two days earlier with a future `nextUpdate` also triggered a warning when queried with `-status_age 86400`. The warning split the status across lines despite exit code 0. The regression suite checks the independent queries and verifies multi-day responses within their signed validity window.

The HTTPS fixtures exercise both ALPN offers, a peer that omits ALPN, HTTP/1.1 fallback, a server that selects `h2` and sends HTTP/1.1, and a valid HTTP/2 response with status 403. Run with and without `h2` to cover both the optional request and the built-in SETTINGS check. Offline tests simulate different policies and outcomes across IPv4 and IPv6 addresses.

Report checks cover IPv6 display, TLS alerts, skipped measurements, identity, expiry and grading. When reviewing a release, compare the automatic result with individual attempts. Confirm that **Both work** requires one verified connection meeting both goals. Reopen older reports to check that their recorded decisions and exit codes survive.

| Target | Evidence and remaining work |
|---|---|
| Linux | Full suite run natively on seven Python versions. Checked the single-file release, HTML and JSON output, and replay of 2.9.0, 2.10.0 and 2.11.0 reports. |
| macOS | Homebrew discovery and platform options covered in code. Run the native GitHub Actions job and verify the installed clients. |
| Windows | Path quoting, client discovery and console behavior tested with simulated settings. Native PowerShell and client runs are pending. |
| Solaris 11.4 | Ping arguments and the file-lock fallback tested in isolation. Native execution on the target system is pending. |

The hosted workflow tests Linux, macOS and Windows after a push to `main`, on pull requests targeting it, or by manual dispatch. The workflow does not install the optional certificate library. Tests that need unavailable libraries, OpenSSL groups, or a working non-root SSH daemon report a skip. Review those lines before declaring a platform verified.

The suite uses fixtures for testssl.sh output, Git updates and external failures. It does not perform a live testssl.sh update, contact public certificate issuers or test browser trust. A successful transport handshake is independent of the application behind it.

## Verify a checkout

Run from the repository root. On Windows replace `python3` with `py -3`.

```sh
python3 --version
python3 check_tls_local.py --check-tools --services https --test-without-p256
python3 check_tls_local.py --check-tools --services ssh
python3 -m unittest discover -v
python3 tools/build.py
python3 dist/check-tls-local.pyz --demo --tables all --no-color
```

A local tools check can return 1 if an exchange is unavailable. Inspect the reason and run the test suite to see which tests apply. The builder includes the launcher, Python modules and license. It uses fixed timestamps and line endings so identical source trees generate the same archive. It does not package Python, credentials, reports, tests, third-party clients or dependencies.

## Native Solaris 11.4 check

Use a non-root account. Record the machine architecture, Python and client versions, and skipped tests with the result. Run the checkout checks above, then verify a complete offline round trip in a private temporary directory.

```sh
uname -a
python3 -c 'import ssl, sys; print(sys.version, ssl.OPENSSL_VERSION)'
work=$(mktemp -d) || exit 1
python3 check_tls_local.py --demo --json "$work/demo.json" --details none
python3 check_tls_local.py --from-json "$work/demo.json" --tables routes,layers,alpn,revocation,alerts,pq,cert,ssh --html "$work/demo.html"
```

Check that all three service types are present in the overview, that the detail tables use the same numbers and that the terminal contains plain text. If an algorithm is missing, compare the selected programs in `--check-tools` with the local installation. A missing client capability cannot establish server behavior.
