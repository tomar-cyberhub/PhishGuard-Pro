# PhishGuard Pro

**A local-first email triage demonstrator built with Java 21 and vanilla JavaScript.** It parses raw email, surfaces explainable phishing indicators, and produces a heuristic score to help prioritize manual review.

> **Training and portfolio project.** A score is not a verdict or calibrated probability. Authentication results copied into an email are untrusted claims; this project does not independently validate SPF, DKIM, or DMARC. Do not use it to automatically allow, block, quarantine, or delete messages.

## Demo

The browser-only analyzer runs without Java and works offline. On Windows, double-click `run-standalone.bat` or open `public/index.html`. It includes five synthetic phishing scenarios and one benign control. The Java server adds the API and CLI; it binds to `127.0.0.1` only.

To publish the browser demo after pushing to the `main` branch, enable **Settings > Pages > Build and deployment > GitHub Actions**. The `Publish browser demo` workflow deploys only the standalone `public/` site; the Java API and CLI are not hosted by GitHub Pages.

Before publishing, review the exact files, commit history and author metadata that will be public. Keep private email and generated reports outside the repository, especially outside `public/`.

## Features

- Best-effort parsing of common RFC 5322 headers, MIME bodies, and attachment metadata.
- Explainable checks for sender and reply-to clues, URLs, visible-link mismatches, lure language, and risky attachment names.
- Category scores, a 0–100 heuristic triage score, review guidance, and informational ATT&CK mappings.
- Java HTTP API and CLI, plus a standalone browser analyzer.
- HTML incident report, CSV indicator, and JSON draft exports. The JSON export is not a validated STIX bundle.
- No URL fetching, reputation lookups, attachment execution, or email upload to a third-party service.

## Architecture

```mermaid
flowchart LR
    A[Raw email or sample] --> B[EmailParser]
    B --> C[Header, URL, content, attachment checks]
    C --> D[Scoring and review guidance]
    D --> E[Browser UI]
    D --> F[CLI and local JSON API]
    E --> G[HTML, CSV, JSON draft exports]
```

The Java and browser-only analyzers are separate implementations. Their rule coverage may differ; neither is a production mail security service.

## Quick start

### Browser-only mode

Open `public/index.html` or run `run-standalone.bat`. This mode analyzes in the browser and does not require Java.

### Java server and CLI

Install a JDK 21 or newer, then run these commands from the project directory:

```powershell
javac -d bin src\model\*.java src\analyzer\*.java src\server\*.java src\test\*.java src\Main.java
java -cp bin Main --test
java -cp bin Main --evaluate
java -cp bin Main --analyze samples\01_microsoft_365_credential_harvest.eml
java -cp bin Main 8080
```

Then open <http://127.0.0.1:8080>. On Windows, `start.bat` or `start.ps1` compiles and starts the same local service. The analyze endpoint accepts at most 1 MiB per request. The server has no authentication and is intended for local use only.

## Evaluation

`evaluation/labels.csv` labels the six synthetic examples. Run `java -cp bin Main --evaluate` to print a confusion matrix plus precision, recall, and F1 at a fixed score threshold of 65/100. You can pass another CSV path as the first argument after `--evaluate`.

These figures describe only this tiny hand-labeled demonstration set. They are not a representative benchmark and must not be presented as real-world detection accuracy. Add a larger, independently labeled corpus before making any comparative or operational claims.

## Tests and continuous integration

The built-in Java checks cover parser behavior, reported-authentication wording, header clues, URLs, content heuristics, attachment metadata, scoring, and exports. GitHub Actions compiles the project, runs the checks and synthetic evaluation, and checks JavaScript syntax on pushes and pull requests.

## Browser attachment integrity

Browser analysis is asynchronous. Use `await ClientAnalyzer.analyze(rawEmail)`. The browser decodes each supported MIME attachment into a `Uint8Array` and awaits `crypto.subtle.digest("SHA-256", bytes)`. It reports the decoded byte count and a lowercase 64-character hexadecimal digest. The digest covers only the decoded payload, excluding MIME headers, boundary framing and filenames. No attachment is opened or executed.

The browser accepts canonical Base64 with padding where required (including wrapped lines), quoted-printable and ASCII 7bit bodies. Use an original email file with Base64 attachments for reproducibility. Pasting or editing text may normalize line endings. Raw 8bit and binary transfers are unsupported in this text-based parser. MIME parsing is limited, and incomplete multipart messages or nesting beyond 12 levels can stop analysis with an error.

Web Crypto typically requires a secure context. If decoding fails, the API is unavailable or the digest operation rejects, the dashboard shows **SHA-256 unavailable**. The browser result carries a null digest and an error reason. The JSON draft records availability in `x_attachments`. CSV and IOC lists omit missing hashes. A matching digest establishes byte consistency only, without authenticating the sender or establishing file safety.

The Java server uses its existing `MessageDigest` implementation and a separate MIME parser. The two engines can decode malformed or non-Base64 messages differently. To check identical byte vectors against Java and exercise the browser analyzer and exports offline, compile the Java tests first, then run `node --test src/test/browserHash.test.cjs` from the repository root using Node 22 or later.

## Interpreting findings

Scores from 0 through 19 mean **LOW RISK**. A low score does not establish safety. URL severity is separate.

### Reported authentication and routing

All message headers can be forged. **REPORTED_PASS** means the supplied message claims a pass. It does not authenticate the sender. The analyzer reads SPF, DKIM and DMARC clauses in `Authentication-Results` and the leading SPF result in `Received-SPF`. It performs no DNS lookups, signature checks, trusted relay selection or DMARC policy evaluation. A DKIM signature alone provides no verification. Missing results reveal nothing about DNS policy.

Both engines unfold continuation lines, ignore comments and quoted values when locating results, and compare repeated claims for each method. Matching reports count once. Conflicts produce a warning and retain the reported failure's score impact. Separate signatures, forwarding or different observing servers can produce conflicting reports. Check trusted mail-system logs before drawing conclusions. The parser supports a conservative subset of service identifiers, methods and properties. Unsupported syntax may be ignored or marked malformed.

Sender comparison requires one supported ASCII From mailbox and one bracketed Return-Path. Equal domains and parent/subdomain pairs match heuristically. This comparison does not implement DMARC alignment. Null paths, duplicate fields, address lists and unsupported mailbox syntax provide no comparison points. Reply-To uses exact domain comparison. Different domains can reflect forwarding, mailing lists or service providers. Received fields are displayed in reverse header order. Reported IPv4 addresses do not establish origin. IPv6 and complex trace syntax are outside this parser's scope.

After compiling, run `node --test src/test/browserHash.test.cjs src/test/headers.test.cjs` to compare the two engines offline. These Node tests exercise browser JavaScript without launching a browser.

Static checks look for scripts, inline handlers, script URI schemes, frames and forms in HTML start tags. Repeated indicators count once per category. Subject and plain-text examples carry zero points. The scanner does not execute content or model browser parsing. Long tags, encoded syntax and malformed markup can be missed.

## Privacy and safety boundaries

- The Java service listens on loopback (`127.0.0.1`), not on a public network interface. Do not proxy or expose it publicly.
- Raw email and exports can contain personal or confidential information. Use only synthetic examples on the hosted demo. The UI enables API submission only on HTTP loopback after checking the service identity. This check does not authenticate the local process.
- The dashboard, CLI and analyze API limit input to 1 MiB. Complex messages can still be slow or consume significant memory. CSV exports prefix formula-like indicators with an apostrophe. Import untrusted CSV as text and keep reports private.
- Authentication and relay fields are untrusted claims from the supplied file. Confirm findings with trusted mail-system evidence.
- The project does not fetch extracted links, detonate files, or execute message content. False positives and misses are expected.
- Generated response guidance is a draft for a human to review.

## Repository map

```text
src/analyzer/       Parsing, detection rules, scoring, and response guidance
src/model/          Email and finding data models
src/server/         Loopback HTTP API and static-file server
src/test/           Regression checks and synthetic-corpus evaluator
public/             Browser UI and standalone analyzer
samples/            Synthetic email examples
evaluation/         Labels for the small demonstration corpus
SRS.md              Scope, requirements, and limitations
```

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Keep claims, sample labels, and the requirements document aligned with implemented behavior. Do not include real personal email in samples or test fixtures.

## License

Released under the MIT License. See [LICENSE](LICENSE).
