# Post-quantum readiness

[![ci](https://github.com/FarukValjevac/pq-readiness/actions/workflows/ci.yml/badge.svg)](https://github.com/FarukValjevac/pq-readiness/actions/workflows/ci.yml)

**Is your website, API or codebase ready for post-quantum cryptography, and will it still be next year?** pq-readiness
exposes what is fine today but has to change soon: it checks domains and code, shows published deadlines with the days
left, and tells you what to change first.

[pq-readiness](https://github.com/FarukValjevac/pq-readiness) checks what is affected by the move to post-quantum
cryptography; [stackexpiry](https://github.com/FarukValjevac/stackexpiry) shows by when each part of your stack has
to change.

## The problem

Every public-key algorithm on today's internet (RSA, ECDSA, ECDH, X25519) can be broken by a large enough quantum
computer. NIST standardised the replacements in 2024 (ML-KEM, ML-DSA), and in December 2026 the largest technology
companies jointly urged organisations to migrate as soon as possible.

The urgent part is the **key exchange**: traffic recorded today can be stored and decrypted later
("harvest now, decrypt later"). Every migration guide starts with the same step, **an inventory of where
cryptography is used**, and most teams don't have one. pq-readiness builds it in minutes:

1. **Domains**: does TLS negotiate a post-quantum key exchange? What does the certificate chain depend on?
2. **Code**: where are RSA, ECDSA, ECDH, classical JWT algorithms and long-lived tokens, TLS settings, SSH settings and keys, and code-signing keys used?
3. **Dependencies**: which crypto libraries are classical-only, and which versions add ML-KEM / ML-DSA?

The method, the classification and its limits are described in [docs/approach.md](docs/approach.md).

## How to use

### 1. Install (once)

Requires [uv](https://docs.astral.sh/uv/). Python 3.15 is installed automatically: it is the first Python whose
`ssl` module can request and report TLS key-exchange groups.

```sh
uv tool install git+https://github.com/FarukValjevac/pq-readiness@v1.3.0
pq-readiness --version
```

The `pq-readiness` command now works in every folder. Update later with `uv tool upgrade pq-readiness`.

### 2. Check a website or API

```sh
pq-readiness domain www.example.com api.example.com
```

The result is printed and saved as `reports/domains-report.md`.

For many domains, list them in a file, one per line (`host` or `host:port`; blank lines and `#` comments are
ignored), and check them all in one run with one combined report. Several handshakes run at the same time:

```sh
pq-readiness domain --hosts-file domains.txt --json
```

```
www.faruk-valjevac.at:443  READY
  TLS     TLSv1.3  X25519MLKEM768  (hybrid post-quantum)  via python
  cert   leaf   www.faruk-valjevac.at  ECDSA P-256  ecdsa-with-SHA256  expires 2027-02-27 (84 days)  quantum-vulnerable
  - Key exchange X25519MLKEM768 is hybrid post-quantum.

github.com:443  NOT READY
  TLS     TLSv1.3  x25519  (classical)  via python
  - Key exchange x25519 is classical: traffic recorded today could be decrypted later. Enable a hybrid group such as X25519MLKEM768.
```

| Verdict | Meaning |
| --- | --- |
| **ready** | TLS 1.3 with a post-quantum key exchange (e.g. `X25519MLKEM768`) and a verified certificate chain |
| **ready, action needed by DATE** | ready today, but a published deadline within the horizon (default 365 days) affects the chain |
| **partly ready** | post-quantum key exchange, but a pre-standard Kyber draft, TLS 1.2 or an unverified chain |
| **not ready** | classical key exchange (`x25519`, `secp256r1`, …) |

Certificates are listed but only change the verdict through a deadline: browsers don't accept post-quantum
certificates yet, so every public certificate is still classical.

### Today vs. soon: deadlines

pq-readiness looks at two time horizons. The verdict measures **today's exposure** (the key exchange, which recorded
traffic depends on). **Upcoming deadlines** show what is acceptable today but stops being acceptable on a published
date, with the days left and the fix:

```
www.faruk-valjevac.at:443  READY, ACTION NEEDED BY 2027-03-15
  upcoming 2027-03-15 (100 days, announced)  Chrome stops trusting certificate authority keys on ECDSA P-256: WE1 (ECDSA P-256)
           fix: Get a certificate whose chain has no CA key on P-256 before the date; ask your certificate authority, hosting or CDN provider.
```

Deadlines live in [`src/pq_readiness/deadlines.yaml`](src/pq_readiness/deadlines.yaml): Chrome's distrust of P-256 CA
keys (15 March 2027) and NIST IR 8547 (final, October 2026: quantum-vulnerable algorithms of every key size deprecated
from 2031 and disallowed from 2036). Adding a new one needs no code change. `--horizon DAYS` sets how close a deadline must be to
count as "action needed" (default 365). Code findings show the deadlines that apply to their algorithm.

### 3. Scan a codebase

Run it from anywhere and point it at the project folder:

```sh
pq-readiness repo ~/code/my-app
```

Use repeatable `--exclude` globs to leave out fixtures or vendored files from every scan. Patterns use
Python `Path.match` semantics against paths relative to the scanned folder; quote them so the shell does not expand them:

```sh
pq-readiness repo ~/code/my-app --exclude "tests/fixtures/*" --exclude "vendor/*"
```

The result is printed and saved as `reports/my-app-report.md`: findings grouped by urgency (key exchange, long-lived
keys, certificates, signatures, protocol settings), each with its fix, plus the crypto libraries from the lockfiles
(`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `requirements*.txt`, `pom.xml`,
`gradle.lockfile`, `packages.lock.json`, `go.mod`, `Cargo.lock`) and an
inventory of the keys and certificates stored in the repository (PEM, DER, OpenSSH, JWK): kind, algorithm, size or
curve, expiry and the deadlines that apply. Only the type of a key is reported, never its content; a private key is
reported as a leak to remove and rotate.

A **crypto agility** section shows how hard a swap would be, from the findings only and without a combined score:
the share of hard-coded uses (algorithm named in the code) versus configurable ones (read from configuration or set
in a configuration file), how many files and algorithms a swap touches, and whether TLS and SSH settings offer a
hybrid post-quantum exchange first with a classical fallback.

Libraries and runtimes come with what to do: the version that adds ML-KEM / ML-DSA or the replacement, and the source
it was checked against. Runtimes are read from `go.mod`, `.nvmrc`, `engines.node`, Maven and Gradle settings,
`.csproj`, `global.json`, `.tool-versions` and Dockerfile `FROM` lines, and compared with the first version that has
ML-KEM / ML-DSA (Go 1.24, Node.js 24.7.0, Java 24, .NET 10, OpenSSL 3.5).

```
1. Key exchange: recorded traffic can be decrypted later
  nginx.conf:3  [high] TLS key-exchange groups without ML-KEM (ECDH, configurable)
    ssl_ecdh_curve X25519:prime256v1;
    fix: Offer the hybrid group X25519MLKEM768 first (OpenSSL 3.5+, Go 1.24+, current browsers) …

2. Long-lived keys
  auth.py:4  [high] RSA key generation or use (RSA, hard-coded)
    …
Report written to reports/my-app-report.md
5 finding(s) in code, 0 of 0 crypto librar(ies) need action
```

No findings is a good result: most application code doesn't use cryptography directly; TLS is usually handled by
the hosting and the libraries.

### 4. Find your results

Everything a run creates goes into a `reports/` folder in the directory you ran the command from. The folder ignores
itself in Git (it contains a `.gitignore` with `*`), so reports are never committed by accident. Use `--out DIR` for
another folder, or give a file name to an option to write somewhere else.

To collect every run in one place, wherever you start it, set the folder once in your shell profile:

```sh
export PQ_READINESS_OUT=~/pq-readiness-reports
```

Each run then writes into a subfolder named after its date, e.g. `~/pq-readiness-reports/2026-12-05/`, including
relative file names such as `--markdown report.md`. Runs on the same day share the folder, so a file with the same
name is replaced. `--out DIR` and absolute file names still go exactly where you say.

| File | Created by | What it is for |
| --- | --- | --- |
| `domains-report.md`, `<folder>-report.md` | every run | the readable report |
| `*.cbom.json` | `--cbom` | [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/), the standard cryptography inventory for tools and audits |
| `<folder>.sarif` | `repo --sarif` | SARIF 2.1.0, shown as alerts by GitHub code scanning |
| `<folder>-plan.md` | `repo --plan` | a migration plan written by an LLM (see below) |
| `domains.json`, `<folder>.json` | `--json` | one item per key exchange and certificate chain (`domain`) or per finding, library, runtime and key file (`repo`), with the verdict, the fix and the ids of the deadlines that apply; read by [stackexpiry](https://github.com/FarukValjevac/stackexpiry)'s `report` to put pq-readiness results on its timeline |

Add your own code rules with `--rules my-rules.yaml` (format in `src/pq_readiness/rules.py`).

### Add a library or runtime

The catalogue is data, so adding to it needs no code change:

- **Library:** an entry in [`src/pq_readiness/libraries.yaml`](src/pq_readiness/libraries.yaml) under its ecosystem
  with `status` (`classical-only`, `pq-since` with the `version`, or `pq-library`), a `note`, a `source` (release notes
  or changelog) and, for classical-only libraries, `advice`. Update `reviewed` when you check entries.
- **Runtime:** the first version with ML-KEM / ML-DSA in
  [`src/pq_readiness/runtimes.yaml`](src/pq_readiness/runtimes.yaml), with a note and a source.

Check every status against the project's own release notes; the loader rejects entries without a source.

### 5. Only fail on new findings (baseline)

```sh
pq-readiness repo . --write-baseline .pq-readiness-baseline.json   # accept today's state once, commit the file
pq-readiness repo . --baseline .pq-readiness-baseline.json         # from now on, only new findings fail
```

Fingerprints ignore line numbers, so moving code around doesn't create "new" findings.

### 6. Migration plan (optional)

`repo --plan` sends the inventory (rule, algorithm, file and line, never the code itself) to an
OpenAI-compatible model and writes a step-by-step plan. Every id the plan cites is checked against the inventory,
and every high-severity item must be covered; otherwise a coverage note is appended.

| Variable | Default |
| --- | --- |
| `PQ_LLM_BASE_URL` | `http://localhost:11434/v1` (local Ollama) |
| `PQ_LLM_MODEL` | `qwen2.5-coder:3b` |
| `PQ_LLM_API_KEY` | empty (set it for hosted APIs) |

### 7. In CI: GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: FarukValjevac/pq-readiness@v1.3.0
  with:
    path: .
    baseline: .pq-readiness-baseline.json   # optional: only new findings fail
    upload-sarif: "true"                    # needs code scanning (public repos or GitHub Advanced Security)
```

### Exit codes

| Code | `domain` | `repo` |
| --- | --- | --- |
| 0 | all domains ready | nothing needs action (or nothing new compared with the baseline) |
| 1 | a domain needs action, is partly ready or not ready | findings, libraries, runtimes or a private key in the repository need action |
| 2 | wrong usage | wrong usage |
| 3 | a domain could not be checked | |

## Limits

- The domain check is one handshake from one place; a server behind several load balancers can answer differently.
- The code scan is pattern-based: fast and transparent, but it can miss indirect uses and flag comments.
- Hard-coded or configurable is decided from the single line of a finding; a value read from configuration a few
  lines earlier shows as "source unknown".
- The library catalogue and the runtime table are curated by hand (reviewed 6 December 2026, each entry with its
  source); check release notes before relying on them.
- A runtime version is what the project pins or allows (a range counts by its lower bound), not what runs in
  production.
- No network access except to the domains you check and, with `--plan`, the model endpoint you configure.

## Development

```sh
uv sync
uv run ruff check && uv run ruff format --check && uv run mypy && uv run pytest
PQ_NETWORK_TESTS=1 uv run pytest   # also run the live TLS tests
```

How to add a rule, a library or a deadline, and how pull requests and releases work: [CONTRIBUTING.md](CONTRIBUTING.md).
Security problems: [SECURITY.md](SECURITY.md).

MIT licensed.
