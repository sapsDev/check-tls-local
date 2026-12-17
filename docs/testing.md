# Testing and release checks

## What was tested for 2.8.1

On Linux x86-64, 99 tests passed without skips on each of CPython 3.9.25, 3.10.22, 3.11.18, 3.12.16, 3.13.5, 3.14.11 and 3.15.3. Each run included the optional cryptography library. The single-file demo and report replay also ran with Python site packages disabled.

The tests start short-lived TLS and SSH listeners on 127.0.0.1 with temporary keys. One test runs two TLS listeners with different algorithm choices and one SSH server simultaneously. Another checks the certificate dates and identity of a direct TLS service on a custom mail port. No production endpoints or mail accounts are involved.

The tests cover report escaping, IPv6 display, missing tools, incorrect SSH host keys, timeouts, invalid arguments and output file handling. The release checks additionally reopened synthetic 2.6.0, 2.6.1, 2.7.0 and 2.8.0 reports with all fourteen detail table selections on each interpreter. The baseline tests cover skipped checks, trust failures, ping settings in older reports, expiry thresholds, grading failures and mixed TLS and SSH services. The same hostname and port share a baseline even when several IP addresses respond.

| Target | Evidence and remaining work |
|---|---|
| Linux | Native tests and seven Python versions completed. |
| macOS | Homebrew discovery and platform options covered in code. Run the native GitHub Actions job and verify the installed clients. |
| Windows | Path quoting, client discovery and console behavior tested with simulated settings. Native PowerShell and client runs are pending. |
| Solaris 11.4 | Ping arguments and the file-lock fallback tested in isolation. Native execution on the target system is pending. |

The hosted workflow tests Linux, macOS and Windows after a push to `main`, on pull requests targeting it, or by manual dispatch. The workflow does not install the optional certificate library. Tests that need unavailable libraries, OpenSSL groups, or a working non-root SSH daemon report a skip. Review those lines before declaring a platform verified.

The suite uses fixtures for testssl.sh output, Git updates and external failures. It does not perform a live testssl.sh update, certificate issuer query or browser trust check. A successful transport handshake is independent of the application behind it.

## Verify a checkout

Run from the repository root. On Windows replace `python3` with `py -3`.

```sh
python3 --version
python3 check_tls_local.py --check-tools
python3 -m unittest discover -v
python3 tools/build.py
python3 dist/check-tls-local.pyz --demo --tables all --no-color
```

The builder includes the launcher, Python modules and license. It uses fixed timestamps and line endings so identical source trees generate the same archive. It does not package Python, credentials, reports, tests, third-party clients or dependencies.

## Native Solaris 11.4 check

Use a non-root account. Record the machine architecture, Python and client versions, and skipped tests with the result. Run the checkout checks above, then verify a complete offline round trip in a private temporary directory.

```sh
uname -a
python3 -c 'import ssl, sys; print(sys.version, ssl.OPENSSL_VERSION)'
work=$(mktemp -d) || exit 1
python3 check_tls_local.py --demo --json "$work/demo.json" --details none
python3 check_tls_local.py --from-json "$work/demo.json" --tables pq,cert,ssh --html "$work/demo.html"
```

Check that all three service types are present in the overview, that the detail tables use the same numbers and that the terminal contains plain text. If an algorithm is missing, compare the selected programs in `--check-tools` with the local installation. A missing client capability cannot establish server behavior.
