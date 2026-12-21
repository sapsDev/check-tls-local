# Changelog

## 2.11.0 · December 21, 2026

- Compare OCSP stapling, direct OCSP and certificate revocation lists in `--tables revocation`. Terminal and HTML reports distinguish source availability from verified results. Offline JSON review preserves earlier verdicts.
- Check the server certificate against the verified leaf before issuer requests. Validate signed status information and its update times. A verified revocation overrides a good result from another source.
- Keep OCSP and CRL discovery separate and check Authority Information Access if OpenSSL omits the OCSP URL. Add regression tests for certificates that publish either, both or neither method.

## 2.10.0 · December 21, 2026

- Show the first ALPN selection and confirmed HTTP/2 support separately for each HTTPS address and port. The new `alpn` detail table (alias `http2`) shows each offer, selection, initial SETTINGS check and HTTP response in terminal, HTML and offline JSON review.
- Check Python's ALPN support with `--check-tools --services https`. The built-in HTTP/2 check needs no extra packages. Install `h2` for an additional `HEAD /` request on the same connection.
- Keep HTTP/2 support informational by default. Use `--require-http2` to enforce support or `--forbid-http2` to check that HTTP/2 is disabled. Both policies fail on inconclusive evidence.

## 2.9.0 · December 17, 2026

- Show **Works** and **Auto** for PQ exchange and TLS without P-256. A positive answer requires verified identity on the same connection. Compare both goals together in `routes`, follow the automatic connection in `layers` and look up TLS failures in `alerts`. The 17 detail tables include next steps and verification advice by service in `actions`.
- Check local client paths, versions and algorithm lists before contacting targets. Select protocols with `--check-tools --services https` or `--services ssh`. Use `--require-ready` to stop with exit 2 if the required local exchange capability is missing.
- Add `--test-without-p256` for a restricted PQ handshake and, when needed, a classical fallback. Check the server key and locally verified TLS path through the trust anchor. Only a verified PQ connection can demonstrate both goals.
- Replace **PLAN** with **REVIEW**. Treat optional P-256 key exchange as information and its automatic use, TLS server keys and verified issuer keys as review items. Rejection of all tested PQ groups with no successful exchange is **ACTION** under `--pqc require`. Use `--strict` to fail on any service status other than OK.
- Reopen JSON reports from 2.6.0 through 2.8.1 with the new layout while retaining their original priorities and exit codes.

## 2.8.1 · December 17, 2026

- Restore the general TLS result in the terminal and HTML overview. Show one baseline per hostname and port alongside the per-address handshake results.
- Add `baseline` and `names` tables. Show DNS, TCP, optional ping, CNAME, certificate trust and dates, revocation, grading, addresses and certificate names.
- Distinguish skipped checks from failures. Include recorded failure reasons, warnings, grades and the testssl.sh exit code. Record whether ping was enabled for future offline review.
- Reopen 2.8.0 and earlier supported JSON reports without contacting servers or changing the original verdict. The network checks, thresholds and grading defaults are unchanged.

## 2.8.0 · December 17, 2026

- Show the negotiated key exchange, protocol and server identity together. Separate automatic PQ negotiation from single-group trials and report the number that passed. Show a shared TLS alert only when every directed test returned that alert.
- Add TLS and SSH group comparison tables and a certificate validity table. Split standalone P-256 exchange, signing keys and hybrid tests. Include host and service in detail rows and list the tables with row counts.
- Allow terminal widths up to 320 characters. Retain text labels and high-contrast status markers. Use the same data and field names in HTML.
- Reopen saved reports from 2.6.0 through 2.7.0 with the new layout. Keep the original scan date, results, policy and exit status. The scanner makes the same connection attempts as 2.7.0.

## 2.7.0 · December 16, 2026

- Fix startup on Python 3.9–3.11. Separate platform handling, checks, policy and output into importable modules. Keep the source launcher and provide a standalone Python application archive.
- Make testssl.sh grading optional by default. Add `--tls-scan rating` to existing Unix jobs that depend on a grade. Native Windows uses the core checks. Grading there requires a Unix environment such as WSL.
- Handle Windows executable paths, Unicode output, platform-specific ping arguments, Solaris file locking and empty SSH configuration files. Use the local resolver’s address order for `--one-address`.
- Keep the legend short and link HTML detail rows to the corresponding IP address. Preserve offline review for 2.6.0 and 2.6.1.
- Skip issuer requests when baseline TLS verification fails. Report the resulting uncertainty.
- Add portability tests, a reproducible build, a GitHub Actions workflow and the MIT license.

## 2.6.1 · December 16, 2026

- Select multiple services per host with `--services https,pop3s,ssh`, including custom ports and generic direct TLS.
- See the hostname, service type, IP address, address family and port in each overview row. Separate address-specific evidence from shared certificate and grade results.
- Use English terminal, help, report, and JSON display labels. Read existing 2.6.0 reports offline without rerunning the checks. Original hostnames and raw diagnostics are preserved.
- Use `admin.endpoints` for individual address rows or `admin.services` for aggregate results. Status labels are now `ACTION`, `UNKNOWN`, `PLAN`, and `OK`.

## Reconstructed snapshots

The first ten commits on `main` reconstruct the available Python snapshots through version 2.6.0. Each commit preserves the exact contents of one archived script under the executable filename `check_tls_local.py`. The original development commits and authorship are unknown. The initial file had no `SCRIPT_VERSION`, so its tag is `snapshot-initial`. Later tags follow the embedded version.

The author date records the earliest saved copy of each distinct script in the archive, in UTC to the nearest lower second. It may differ from the original release date. The committer date records the import. Both identity fields use the neutral name `Release import`. The summaries below describe differences between the available snapshots.

| Tag | First archived (UTC) | Original filename | Main change |
|---|---|---|---|
| `snapshot-initial` | 2026-07-20 10:41:34 | `check_tls_local.py` | Check reachability, certificate trust and validity. Report local testssl.sh grades and export JSON. |
| `v2.1.0` | 2026-07-20 12:20:11 | `check_tls_local_v2_1.py` | Add a versioned cache, checkout validation and update controls for testssl.sh. |
| `v2.2.0` | 2026-07-20 16:37:21 | `check_tls_local_v2_2.py` | Detect HTTP over TLS and separate scanner diagnostics from security findings. |
| `v2.3.0` | 2026-07-26 08:05:08 | `check_tls_local_v2_3.py` | Check revocation lists and online certificate status responses, with caching and configurable policies. |
| `v2.4.0` | 2026-12-03 08:50:50 | `check_tls_local_v2_4.py` | Test default and requested key exchanges for TLS and optional SSH. Report server authentication separately. |
| `v2.4.1` | 2026-12-03 08:52:51 | `check_tls_local_v2_4_1.py` | Recognize more hybrid ML-KEM exchanges and flag SSH host certificates for a separate trust review. |
| `v2.5.0` | 2026-12-11 22:13:25 | `check_tls_local_v2_5.py` | Combine TLS grades and post-quantum results, with color, attention sorting and raw diagnostics. |
| `v2.5.1` | 2026-12-12 03:03:12 | `check_tls_local_v2_5_1.py` | Add text markers, a legend before the overview, and vivid, light and ANSI terminal palettes. |
| `v2.5.2` | 2026-12-12 03:20:30 | `check_tls_local_v2_5_2.py` | Use bright yellow for warnings and blue for information or inconclusive results. |
| `v2.6.0` | 2026-12-16 21:10:08 | `check_tls_local_v2_6_0.py` | Separate P-256 usage by role. Add optional certificate path validation, selectable tables, strict checks, HTML and offline JSON review. |

## Duplicate copies

Four later saves had identical bytes and SHA-256 hashes. Each shares its earlier copy’s commit and tag.

- `check_tls_local_v2_2(1).py` matches `check_tls_local_v2_2.py` (`v2.2.0`).
- `check_tls_local_v2_4(1).py` matches `check_tls_local_v2_4.py` (`v2.4.0`).
- `check_tls_local_v2_4_1(1).py` matches `check_tls_local_v2_4_1.py` (`v2.4.1`).
- `check_tls_local_v2_5(1).py` matches `check_tls_local_v2_5.py` (`v2.5.0`).

## Verify a snapshot

Each imported commit message includes its original filename, archive timestamp and SHA-256 hash. Compare the hash in the message with the digest of the tagged file. These commands leave the working tree unchanged.

```sh
git show -s --format=%B v2.5.2
git show v2.5.2:check_tls_local.py | openssl dgst -sha256
git diff v2.5.2 v2.6.0 -- check_tls_local.py
```
