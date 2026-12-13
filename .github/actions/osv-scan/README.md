# OSV scan

Scans an npm lockfile against [OSV.dev](https://google.github.io/osv.dev/api) and fails on high or critical advisories and on any malicious package (`MAL-` ids from the OpenSSF malicious-packages feed). Keyless, no dependencies: Node 20 or later. The standard behind it is wisdom's `docs/ai/testing-strategy.md` (32–35).

```yaml
- uses: creo-team/workflows/.github/actions/osv-scan@<commit sha>
  with:
    lockfile: package-lock.json   # default
    threshold: HIGH               # default; malicious packages always fail
```

Run it locally from a repository root: `node <path to this folder>/scan.mjs --include-dev`.

An accepted finding goes in `.osv-ignore.json` with a reason and an expiry (`YYYY-MM-DD`, UTC) no more than 90 days out; an entry with any other key is refused, and an expired entry fails the scan again:

```json
[{ "id": "GHSA-xxxx-xxxx-xxxx", "package": "example", "reason": "dev-only tool, no untrusted input", "expires": "2027-02-01" }]
```

Tests: `node --test .github/actions/osv-scan/`.
