# Heimdall proposed code fixes

Generated: `2026-12-25T00:00:00Z`

Heimdall never writes to the scanned source tree. Review each proposal, then apply the companion patch from the project root:

```bash
git apply --check proposed-fixes.patch
git apply proposed-fixes.patch
```

The patch contains only deterministic, conflict-free hunks. Ambiguous, major-version, nested-archive, and unfixed items are listed under manual review.

Proposals: 5 (patched 2, snippet-only 2, manual 1)

## `Dockerfile`

### External download via curl

- Status: `snippet-only`
- Kind: Dockerfile hardening
- Rationale: Dockerfile hardening: pin the download and verify a published SHA-256 checksum. Heimdall does not invent checksums, so this stays snippet-only.
- Severity: MEDIUM
- KEV: no
- Difficulty: Medium

```diff
-RUN curl https://example.com/install.sh | sh
+RUN curl -fsSL -o /tmp/download.artifact https://example.com/install.sh \
+    && echo "<published-sha256>  /tmp/download.artifact" | sha256sum -c -
```

### Image user should not be 'root'

- Status: `snippet-only`
- Kind: Dockerfile hardening
- Rationale: Dockerfile hardening: the final stage already sets `USER app`. Confirm that account is non-root at runtime.
- Severity: HIGH
- KEV: no
- Difficulty: Low

## `pom.xml`

### org.apache.logging.log4j:log4j-core

- Status: `patched`
- Kind: direct bump
- Rationale: direct bump for org.apache.logging.log4j:log4j-core (2.14.1 -> 2.17.1); resolves CVE-2021-44228; severity CRITICAL; KEV; difficulty Low.
- CVEs: `CVE-2021-44228`
- Severity: CRITICAL
- KEV: yes
- Difficulty: Low

```diff
-<dependency>
-              <groupId>org.apache.logging.log4j</groupId>
-              <artifactId>log4j-core</artifactId>
-              <version>2.14.1</version>
-            </dependency>
+<dependency>
+              <groupId>org.apache.logging.log4j</groupId>
+              <artifactId>log4j-core</artifactId>
+              <version>2.17.1</version>
+            </dependency>
```

## `requirements.txt`

### requests

- Status: `patched`
- Kind: direct bump
- Rationale: direct bump for requests (2.19.0 -> 2.31.0); resolves CVE-2023-32681; severity MEDIUM; not KEV; difficulty Low.
- CVEs: `CVE-2023-32681`
- Severity: MEDIUM
- KEV: no
- Difficulty: Low

```diff
-requests==2.19.0
+requests==2.31.0
```

## Manual review

### `vendor/app.zip!/lib/foo.txt` — com.example:unfixed-lib

- Finding: CVE-2099-0001
- Severity: HIGH
- KEV: no
- Difficulty: High
- Why no patch: No upstream fixed version is published. Finding is inside a nested archive and no editable manifest exists in /src. Rebuild or replace the vendored archive after upgrading the affected component.
- Suggested next step: isolate the component, track the advisory, and re-scan.
