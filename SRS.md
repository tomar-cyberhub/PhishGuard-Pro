# PhishGuard Pro - Software Requirements Specification

**Document ID:** PGP-SRS-1.0  
**Status:** Portfolio project specification  
**Last updated:** 2026-11-11
**Purpose:** Define the implemented scope and responsible use of a local-first email triage demonstrator. This document records intended behavior; where the implementation is heuristic or incomplete, that limit is stated explicitly.

## 1. Purpose and scope

PhishGuard Pro accepts raw email text and presents explainable indicators that may help a person prioritize manual review. It supports common RFC 5322 message headers, MIME bodies and attachment metadata, URL and text heuristics, a category-based risk score, a local browser interface, a Java API, and command-line analysis.

The system is a training and portfolio project. It is not a mail gateway, antivirus scanner, secure email authentication verifier, threat-intelligence service, or autonomous response system. It must not be used as the sole basis for blocking, allowing, deleting, or declaring a message malicious.

## 2. Users and operating environment

- **Primary user:** student, security learner, or analyst reviewing a suspicious message manually.
- **Java server:** JDK 21 or later; uses the JDK HTTP server and virtual threads.
- **Browser client:** modern browser with JavaScript enabled; standalone mode can operate offline.
- **Input:** pasted RFC-style text or `.eml` / `.txt` files through the UI; sample files; CLI paths.
- **Network boundary:** server is intended for local use and must not be exposed directly to untrusted networks.

## 3. Functional requirements

| ID | Requirement | Current behavior / boundary |
|---|---|---|
| FR-01 | Ingest an email as raw text from UI, API, or CLI. | Supported; Java API rejects request bodies over 1 MiB. |
| FR-02 | Parse common headers, body parts, URLs, and attachment metadata. | Best-effort parser; malformed or unusual MIME may not be fully interpreted. |
| FR-03 | Surface sender, reply-to, return-path, relay, and authentication clues. | Heuristic inspection of supplied headers. The tool does not prove header authenticity. |
| FR-04 | Detect selected URL and content indicators. | Local rules cover examples such as link-text mismatch, IP hosts, lookalike strings, urgency, and credential lures. Coverage is finite and can produce false positives or misses. |
| FR-05 | Identify suspicious attachment names and hash parsed attachment bytes. | Static inspection only. Files are never executed or detonated; content-based malware detection is out of scope. |
| FR-06 | Produce findings, category scores, a 0-100 triage score, and suggested review actions. | Deterministic heuristic score, not a calibrated probability or verdict. Each result must be interpreted with its findings and limitations. |
| FR-07 | Map selected findings to ATT&CK technique references. | Informational mapping; a mapping does not establish that a technique occurred. |
| FR-08 | Provide browser UI, standalone client, Java API, CLI, and report/indicator exports. | Available in the project; Java server needs JDK 21+, standalone analysis runs in the browser. |
| FR-09 | Provide built-in demonstration messages. | Six synthetic `.eml` samples include attack-pattern examples and a benign control. Samples are not a representative benchmark corpus. |
| FR-10 | Keep the local API bound to the loopback interface. | The Java server binds to `127.0.0.1`; cross-origin API access is not enabled. |
| FR-11 | Report exploratory metrics for the labeled demonstration corpus. | `--evaluate` reports precision, recall, and F1 at a 65/100 threshold. These metrics describe only the six synthetic samples. |

## 4. Analysis and scoring model

Analysis is local and rule-based. Header, URL, content, and attachment rules emit findings with a status, explanation, and score contribution. Category scores are capped at 100. The current overall score uses these category weights: headers 25%, URLs 35%, content 20%, attachments 20%, with high-risk overrides for selected severe URL or attachment findings. The code maps the resulting score into descriptive risk bands.

The score has not been calibrated against a labeled production dataset. It is a prioritization aid only. A low score does not mean safe; a high score is not confirmation of maliciousness. Missing authentication headers can be legitimate, and present authentication results may be forged in an untrusted sample. Suggested actions are analyst review steps and must not trigger automated containment.

### Authentication evidence boundary

The analyzer reads reported claims in `Authentication-Results` and `Received-SPF`. A `DKIM-Signature` field alone is inconclusive. A sender can inject or alter these fields. The tool does not perform DNS SPF/DMARC evaluation, cryptographic DKIM verification, trusted `authserv-id` validation, or gateway-chain validation.

## 5. External interfaces

### HTTP API

- `POST /api/analyze`: accepts raw UTF-8 email text or the project's JSON `raw` wrapper; returns a JSON analysis. Request size limit: 1 MiB; oversized requests return HTTP 413.
- `GET /api/samples`: returns built-in sample metadata and contents.
- `GET /api/health`: returns local service status.
- Static UI is served from the Java server root. The server is intended for local use and has no user authentication.

### Command line

- `java -cp bin Main --analyze path` analyzes a file.
- Add `--json` for JSON output.
- `java -cp bin Main --test` runs built-in checks.
- `java -cp bin Main port` starts the local server; default port is 8080.

## 6. Non-functional requirements and safeguards

- **Privacy:** the analyzer makes no reputation-service lookups. Browser-only mode analyzes in the browser. Local-server mode receives submitted content over loopback. Users should avoid shared devices and untrusted network exposure.
- **Input bounds:** the dashboard, CLI and Java analyze API enforce a 1 MiB limit. These checks do not bound total processing time or concurrent requests.
- **Safe analysis:** never execute attachment data, follow email links, or automatically run generated remediation text.
- **Output safety:** render untrusted message content as text and escape it in HTML exports. All user-controlled fields and filenames require contextual escaping.
- **Reliability:** malformed inputs should fail gracefully where practical; parser coverage is not comprehensive.
- **Portability:** Java source requires JDK 21+; included launch scripts are Windows-specific. GitHub Actions compiles the Java source, runs the built-in checks and corpus evaluator, and checks browser JavaScript syntax.

## 7. Out of scope

Production email ingestion and mailbox integrations; verified SPF, DKIM, or DMARC evaluation; live URL/domain reputation; sandbox detonation; malware signature scanning; machine-learning classification; calibrated accuracy claims; authenticated multi-user deployment; automated quarantine, purge, blocking, or account actions; production throughput guarantees.

## 8. Acceptance checklist for a portfolio demo

1. A reviewer can launch the UI or CLI using the README instructions.
2. A synthetic phishing sample shows understandable findings and the source evidence for each indicator.
3. A benign control sample is available to demonstrate that the tool can surface a lower-risk case.
4. The report identifies the score as heuristic and header authentication as unverified message claims.
5. No sample, feature, or document claims real-world detection accuracy or production readiness without reproducible evidence.
6. Regression checks and the synthetic-corpus evaluator can be run with the documented JDK version and commands.

## 9. Maintenance

Keep this SRS and the README aligned with source behavior. When rules, score weights, input limits, or interfaces change, update both Markdown documents. Version claims should describe tested behavior, not planned features.
