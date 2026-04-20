# Security Findings

This document records security findings identified during a systematic review of the
`agent-plugins` repository. Findings are grouped by severity and include file paths,
line numbers, descriptions, and remediation guidance.

---

## Summary

| ID  | Severity | File                                                                                 | Status   | Description                                        |
| --- | -------- | ------------------------------------------------------------------------------------ | -------- | -------------------------------------------------- |
| S-1 | Medium   | `plugins/databases-on-aws/scripts/psql-connect.sh`                                   | Fixed    | Dollar-quoted string bypass in SQL injection guard |
| S-2 | Low      | `plugins/databases-on-aws/scripts/create-cluster.sh`                                 | Fixed    | Missing `chmod 600` on temp file                   |
| S-3 | Medium   | `.github/workflows/build-codebuild.yml`                                              | Fixed    | Unpinned `curl \| sh` installer for mise           |
| S-4 | Low      | `.github/workflows/security-scanners.yml`                                            | Known    | Hardcoded local SonarQube credentials in CI        |
| S-5 | Info     | `plugins/sagemaker-ai/skills/hyperpod-issue-report/scripts/hyperpod_issue_report.py` | Accepted | Broad `# nosec` suppressions covering `/tmp` paths |

---

## Fixed Findings

### S-1 — Dollar-Quoted String Bypass in SQL Injection Guard (Medium)

**File:** `plugins/databases-on-aws/scripts/psql-connect.sh`
**Lines:** 136–153 (before fix)

**Description:**
The `--command` flag accepted SQL commands and applied a defense-in-depth input
sanitization check. The check stripped single-quoted string literals with
`sed "s/'[^']*'//g"` and then looked for semicolons and comment sequences in the
remainder. However, the check did not handle PostgreSQL dollar-quoted strings such as
`$$; DROP TABLE users; --$$`. Because dollar-quoted text was not stripped, an attacker
could hide a second SQL statement inside a dollar-quoted block and bypass both the
semicolon check and the comment check:

```
--command "SELECT 1; $$DROP TABLE users;$$"
# After sed: "SELECT 1; $$DROP TABLE users;$$"  ← semicolon still visible, blocked
# But a single-statement form:
--command "SELECT $$; DROP TABLE users --$$"    ← no bare semicolon, passes checks
```

The script already documented this limitation ("dollar-quoted strings ($$...$$

)") but
did not reject such input.

**Fix applied:** Added an early check that rejects any command containing `$$`:

```bash
if echo "$COMMAND" | grep -q '\$\$'; then
  echo "Error: Dollar-quoted strings (\$\$) are not allowed in commands." >&2
  exit 1
fi
```

**Residual risk:** Single-quote escaping with `\'` or `''` (standard SQL) is still not
covered. The script comment and a recommendation to use MCP tools for complex queries
reflect this known limitation.

---

### S-2 — Missing `chmod 600` on Temp File in create-cluster.sh (Low)

**File:** `plugins/databases-on-aws/scripts/create-cluster.sh`
**Line:** 100–101 (before fix)

**Description:**
`mktemp` creates the temporary file with mode 0600 on most Linux distributions, but
this is governed by the process `umask`, not by `mktemp` itself. On systems with a
permissive umask (e.g., `0000` or `0022`) the file can be world-readable for the brief
window between `mktemp` and the AWS CLI writing to it. The file contains the raw JSON
response from `aws dsql create-cluster`, which includes the cluster ARN — not a secret,
but still worth protecting.

The companion script `psql-connect.sh` already sets `chmod 600` on its temp file (line
41 in `ssm-exec.sh`).

**Fix applied:** Added `chmod 600 "$TEMP_FILE"` immediately after `mktemp`:

```bash
TEMP_FILE=$(mktemp)
chmod 600 "$TEMP_FILE"
trap 'rm -f "$TEMP_FILE"' EXIT
```

---

### S-3 — Unpinned `curl | sh` Installer for mise in CodeBuild (Medium)

**File:** `.github/workflows/build-codebuild.yml`
**Line:** 70 (before fix)

**Description:**
The CodeBuild buildspec used:

```bash
curl https://mise.run | sh
```

This pattern is a well-known supply-chain risk: the remote script is downloaded and
executed in one atomic operation with no integrity check. If `mise.run` (or the CDN
serving it) is compromised, or if a MITM intercepts the connection, arbitrary code
executes with the CodeBuild job's privileges, which include AWS credentials.

By contrast, the GitHub-hosted `build.yml` workflow uses the official
`jdx/mise-action` pinned to a full commit hash
(`1648a7812b9aeae629881980618f079932869151`), which is the correct pattern for
GitHub Actions.

**Fix applied:**

1. Added `MISE_VERSION: "2026.2.4"` to the buildspec `env.variables` block, pinning
   the installer to the same version enforced by `mise.toml#min_version`. The
   `mise.run` installer honours this environment variable.
2. Changed the install command to download the script to a file before executing it,
   making the intermediate artefact auditable:

```bash
curl -sSfL https://mise.run -o /tmp/mise-install.sh && sh /tmp/mise-install.sh
```

**Residual risk / recommended next step:** The best long-term fix is to download a
pre-built mise binary directly from the GitHub release artefacts and verify its SHA-256
checksum:

```bash
MISE_VERSION="2026.2.4"
curl -sSfL \
  "https://github.com/jdx/mise/releases/download/v${MISE_VERSION}/mise-v${MISE_VERSION}-linux-x64.tar.gz" \
  -o /tmp/mise.tar.gz
echo "<expected-sha256>  /tmp/mise.tar.gz" | sha256sum -c
tar -xz -C ~/.local/bin mise < /tmp/mise.tar.gz
chmod +x ~/.local/bin/mise
```

The expected SHA-256 for each release is published at
`https://github.com/jdx/mise/releases`.

---

## Known / Accepted Findings

### S-4 — Hardcoded Local SonarQube Credentials in CI (Low)

**File:** `.github/workflows/security-scanners.yml`
**Lines:** 350, 374, 381

**Description:**
The SonarQube job in the security-scanners workflow runs a local, ephemeral SonarQube
Community Edition container and accesses it using default credentials:

```yaml
SONAR_WEB_SYSTEMPASSCODE: passcode
```

```bash
curl -s -u admin:admin -X POST "http://localhost:9000/api/user_tokens/generate..."
```

These are the factory-default SonarQube credentials (`admin:admin`, passcode
`passcode`). They apply only to the container instance started within the CI job and are
not reachable from outside the runner network. The instance is discarded when the job
ends.

The credentials are also in the [gitleaks baseline](./../.gitleaks-baseline.json) as
known, acceptable detections.

**Status:** Accepted. The risk is negligible because the credentials grant access only
to a throwaway local container. The `# is it possible to make this dynamic?` comment
in the workflow acknowledges the pattern and is tracked here for visibility.

**Recommendation:** If SonarQube upgrades remove the ability to log in with default
credentials, replace the static passcode with a randomly generated value via
`openssl rand -hex 16` at job startup.

---

### S-5 — Broad `nosec` Suppressions in hyperpod_issue_report.py (Info)

**File:**
`plugins/sagemaker-ai/skills/hyperpod-issue-report/scripts/hyperpod_issue_report.py`
**Lines:** 384–434 (B108), 670 (B110), 1239–1338 (B603, B607)

**Description:**
Bandit warnings for:

- **B108** (`/tmp` path usage) — Suppressed across ~50 lines with `# nosec B108`.
- **B110** (broad `except: pass`) — Suppressed.
- **B603/B607** (`subprocess` without full path) — Suppressed across 10 `kubectl`
  calls.

The script is a diagnostics collector that runs inside a customer's HyperPod cluster
environment; the use of `/tmp` and `kubectl` calls are appropriate in that context.
However, the broad application of `nosec` prevents Bandit from detecting any future
regressions in those lines.

**Recommendation:** Scope suppressions to the specific lines that require them and add
a brief justification comment on each suppressed line to make future reviews easier
(e.g., `# nosec B108 — /tmp used for ephemeral diagnostic artefacts, cleaned by trap`).

---

## Security Tooling Coverage

The repository runs the following security scanners automatically on every PR and on a
daily schedule:

| Tool      | What it checks                                         |
| --------- | ------------------------------------------------------ |
| Bandit    | Python insecure patterns                               |
| Semgrep   | Multi-language SAST (OSS ruleset)                      |
| Gitleaks  | Secrets / credential leakage in git history            |
| Checkov   | IaC misconfigurations (GitHub Actions, CloudFormation) |
| Grype     | Known CVEs in dependency trees                         |
| ClamAV    | Malware signatures                                     |
| SonarQube | Code quality and additional security rules             |
| CodeQL    | Semantic code analysis (Python, JS, TS, Actions)       |

All scans passed at the time of this review. Findings S-1 through S-3 were not detected
by these automated tools and were found through manual code review.
