# Veracode × AccuKnox — IaC & Container Security Integration

- **Status:** Technical Feasibility Demonstrated | Engineering Review Pending
- **Environment:** AccuKnox Dev
- **Last Updated:** 7 December 2026
- **Scope:** Container Image Security, IaC Security, Repository Dependencies and Secret Findings

---

## Table of Contents

- [1. Key Engineering Questions & Answers](#1-key-engineering-questions--answers)
- [2. Investigation Scope & Test Environment](#2-investigation-scope--test-environment)
- [3. Veracode JSON Schema & Field Mapping](#3-veracode-json-schema--field-mapping)
- [4. Existing Parser Compatibility & Dev Results](#4-existing-parser-compatibility--dev-results)
- [5. Vulnerability Database & Security Intelligence](#5-vulnerability-database--security-intelligence)
- [6. Proposed Integration Architecture](#6-proposed-integration-architecture)
- [7. Required Engineering Effort](#7-required-engineering-effort)
- [8. Technical Inputs Required from Veracode](#8-technical-inputs-required-from-veracode)
- [9. Reference Implementation & Validation](#9-reference-implementation--validation)
- [10. Production Acceptance & Next Steps](#10-production-acceptance--next-steps)
- [11. Repository Structure & Engineering Handover](#11-repository-structure--engineering-handover)
- [12. Publication Validation & Reproduction](#12-publication-validation--reproduction)

---

## 1. Key Engineering Questions & Answers

### Q1. Can AccuKnox ingest Veracode scan results?

**Answer:** Yes, through JSON transformation using the existing AccuKnox Artifact API and persistence infrastructure.

**Reason:** Actual Dev ingestion successfully persisted 3,498 out of 3,511 source records. Raw Veracode JSON is not directly compatible with the tested existing parser contracts.

### Q2. Do we need to develop a new parser?

**Answer:** Yes — a dedicated Veracode CLI parser is recommended for production.

**Reason:** Existing Trivy, Checkov and Snyk parsers expect scanner-specific JSON structures. Reusing them permanently introduces limitations in severity, source attribution, finding identity, configuration handling and secret handling.

The existing legacy VERA parser should remain unaffected.

### Q3. Does Veracode need to modify its scanner?

**Answer:** No scanner code changes were required for the PoC.

**Reason:** The proposed integration consumes existing Veracode CLI JSON output.

However, the production artifact delivery mechanism, authentication, schema compatibility and policy contracts require confirmation.

### Q4. Do we need a new Artifact API or database?

**Answer:** Not currently proposed.

**Reason:** Existing AccuKnox components can be reused:

* Artifact API and authentication.
* S3 artifact storage.
* Asynchronous processing and parser dispatcher.
* Asset management.
* VulnerabilityV2 and FindingV2 persistence.
* Findings UI and dashboards.
* Existing CI/CD policy infrastructure, with integration changes.

Database migrations, if any, depend on the approved source registration, classification and persistence design.

### Q5. What are Veracode JSON v1 and v2?

**Answer:** Two JSON output formats evaluated from the Veracode CLI.

These are Veracode output schema versions, not AccuKnox API versions or Veracode CLI release versions.

The tested Veracode CLI release is v2.58.0.

Both formats were generated and analyzed. Differences include field naming, nesting and additional metadata.

A version-aware adapter has been implemented and tested locally. Official schema definitions and compatibility guarantees are pending from Veracode.

### Q6. What percentage of findings can we ingest?

**Answer:** 99.63% finding-count reconciliation was achieved in Dev using transformed Veracode JSON v1 artifacts.

| Category | Source | Persisted |
| --- | --- | --- |
| Container vulnerabilities | 3,147 | 3,144 |
| Container configurations | 2 | 0 |
| IaC configurations | 130 | 130 |
| Repository dependencies | 224 | 224 |
| IaC secrets | 8 | 0 |
| Total | 3,511 | 3,498 |

This measures record-count reconciliation, not detection accuracy or complete metadata preservation.

### Q7. Why are 13 records not persisted?

**Answer:** Three separate technical gaps were identified.

| Difference | Reason |
| --- | --- |
| 3 container vulnerability occurrences | Potential consolidation under existing finding identity |
| 2 container configurations | No corresponding persistence path identified in the inspected Trivy parser |
| 8 IaC secrets | Upload intentionally withheld due to sensitive-data handling and a locally reproduced parser defect |

The exact backend row-level identity of the three potentially consolidated occurrences remains unverified.

### Q8. Why are findings from the Veracode IaC scan displayed under SCA?

**Answer:** The Veracode IaC artifact contains multiple security finding categories.

* Infrastructure configuration findings → IaC.
* Dependency vulnerabilities → SCA.
* Exposed credentials → Secret Security.

The 224 dependency vulnerabilities were correctly classified as SCA in the PoC.

Production integration should correlate these categories with the appropriate logical repository asset rather than relying on the separate synthetic assets used during testing.

### Q9. Which vulnerability database should be used?

**Answer:** Preserve Veracode source intelligence and maintain AccuKnox enrichment separately.

**Reason:** Advisory identifiers, severity, CVSS, fix information and database snapshots can differ between scanners.

The authoritative source for customer-facing severity, risk, remediation and policy evaluation requires joint product and engineering agreement.

### Q10. Does Veracode have better scanning coverage?

**Answer:** Veracode reported more container vulnerability candidates, while AccuKnox reported more IaC configuration findings on the tested targets.

This does not establish overall scanner superiority.

Advisory aliases, package applicability, database freshness and semantic rule equivalence must be considered.

### Q11. Can we reuse existing Rego and CI/CD policies?

**Answer:** Partially.

The provided Veracode Rego samples were evaluated successfully against normalized inputs in a local OPA environment.

Production integration requires official policy contracts, VL1–VL5 mapping and category-aware CI/CD routing.

### Q12. How much engineering effort remains?

**Answer:** A focused backend integration is recommended rather than a new ingestion platform.

The local PoC already provides schema analysis, transformation logic, candidate persistence mapping, identity handling, policy evaluation and regression tests.

Remaining development primarily involves native parser registration, integration with existing backend services, metadata preservation, policy routing and production validation.

Detailed work packages are listed in Section 7.

### Q13. Is this production-ready?

**Answer:** No.

Technical feasibility has been demonstrated. Native parser deployment, complete metadata validation, lifecycle behavior, security review and production acceptance testing remain pending.

---

## 2. Investigation Scope & Test Environment

Both scanners were evaluated against identical targets using local and remote scan workflows.

| Component | Version / Target |
| --- | --- |
| Veracode CLI | v2.58.0 |
| AccuKnox ASPM CLI | v0.14.2 |
| AccuKnox container engine | Trivy v0.69.3 |
| AccuKnox IaC engine | Checkov v3.2.458 |
| Veracode output formats | JSON v1 and JSON v2 |
| IaC target | AWSGoat — master branch |
| Container target | node:12 — Linux/AMD64 |
| Container distribution | Debian 9.13 |
| Node.js version | 12.22.12 |
| Policy evaluation | OPA v1.23.0 |
| Runtime validation | macOS ARM64 and Linux AMD64 |
| Backend validation | AccuKnox Dev |

### Repository commit

0ca9678211403d94bf42b53c6d575f2c59c89270

### Container image digest

sha256:3a69ea1270dbf4ef20477361be4b7a43400e559c6abdfaf69d73f7c755f434f5

### Scanner comparison

| Finding category | Veracode | AccuKnox |
| --- | --- | --- |
| Container vulnerability records | 3,147 | 600 |
| Terraform configurations | 126 | 214 |
| Dockerfile configurations | 4 | 3 |
| GitHub Actions configurations | Not separately reported | 4 |
| Repository secrets | 8 | 1 |
| Repository dependency vulnerabilities | 224 | Not established from tested Checkov artifact |

### Preliminary container identity comparison

| Metric | Count |
| --- | --- |
| Veracode unique candidate identities | 3,144 |
| AccuKnox unique candidate identities | 597 |
| Common candidate identities | 535 |
| Veracode-only candidates | 2,609 |
| AccuKnox-only candidates | 62 |
| AccuKnox candidates matched by Veracode | 89.61% |
| Veracode candidates matched by AccuKnox | 17.02% |

These are preliminary normalized comparisons, not verified true-positive or false-positive measurements.

For IaC, the investigation identified 34 candidate rule mappings, 33 strong one-to-one finding matches and 24 severity differences among those matches.

Detailed references: engineering-poc/reports/, engineering-poc/mapping/, comparison/

---

## 3. Veracode JSON Schema & Field Mapping

### Observed Veracode artifact formats

| Artifact | Configurations | Secrets | Vulnerabilities | Total |
| --- | --- | --- | --- | --- |
| IaC JSON v1 | 130 | 8 | 224 | 362 |
| IaC JSON v2 | 130 | 8 | 229 | 367 |
| Container JSON v1 | 2 | 0 | 3,147 | 3,149 |
| Container JSON v2 | 2 | 0 | 3,150 | 3,152 |
| Total | 264 | 16 | 6,750 | 7,030 |

All 7,030 records were normalized locally across four artifacts.

The v1 and v2 scans were executed separately and used different vulnerability database snapshots. Finding-count differences cannot be attributed solely to schema changes.

### Example schema differences

| Veracode JSON v1 | Veracode JSON v2 |
| --- | --- |
| policy-passed | policyPassed |
| linux_distro | linuxDistro |
| Configuration Severity | severity |
| Configuration Target | target |
| Configuration ID | id |
| Secret RuleID | ruleID |

Additional differences were observed in package metadata, locations, layer information and vulnerability matching details.

### Important field mapping requirements

| Veracode source information | AccuKnox integration requirement |
| --- | --- |
| Advisory ID and related vulnerabilities | Preserve original ID and validated aliases |
| Package name, version, type and PURL | Package identification |
| Package locations and layers | Finding occurrence identity |
| Severity and CVSS | Source-aware severity and scoring |
| CWE objects | Normalize identifiers while preserving source metadata |
| EPSS, risk and known exploitation | Preserve original values and unknown states |
| Fix state and fixed versions | Remediation and fix availability |
| Configuration rule ID and title | Preserve Veracode rule identity |
| Resource, target and line ranges | Asset and finding location |
| Secret rule and occurrence | Safe, occurrence-aware persistence |
| Secret match and code evidence | Exclude or redact sensitive values |
| Customer policy result | Preserve separately from ingestion status |

The mapping is based on observed artifacts and inspected AccuKnox parser contracts. It is not an official Veracode schema specification.

Detailed references: engineering-poc/schema/, engineering-poc/contracts/veracode-observed-field-contract.json

---

## 4. Existing Parser Compatibility & Dev Results

### Existing parser routes

| Data type | Existing parser | Compatibility |
| --- | --- | --- |
| TR | TrivyParser | Transformation required |
| IAC | CheckovParser | Transformation required |
| SNYK | SnykParser | Raw JSON incompatible |
| TruffleHog | TruffleHogParser | Different secret and verification contract |
| VERA | VeracodeParser | Existing legacy integration; different CLI artifact contract |

### Raw Veracode JSON ingestion

| Route | Artifact API | Parser result |
| --- | --- | --- |
| TR | Accepted | UnboundLocalError |
| IAC | Accepted | KeyError: -1 |
| SNYK | Accepted | MultipleObjectsReturned |

HTTP acceptance confirms artifact receipt, not successful parsing or persistence.

### Transformation-based ingestion

| Finding category | Transformation | Reconciliation |
| --- | --- | --- |
| Container vulnerabilities | Trivy-compatible JSON | 99.90% |
| IaC configurations | Checkov-compatible JSON | 100% |
| Repository dependencies | Trivy filesystem-compatible JSON | 100% |
| Container configurations | Not uploaded | Pending |
| IaC secrets | Not uploaded | Pending |
| Overall | 3,498 / 3,511 | 99.63% |

### Key technical findings

| Finding | Root cause / observation | Required action |
| --- | --- | --- |
| CWE ingestion failure | Veracode CWE objects vs Trivy string identifiers | Normalization implemented |
| IaC severity and remediation | Existing Checkov parser relies on its offline rule-enrichment dataset; none of the 38 Veracode rule IDs matched | Preserve Veracode source metadata |
| Container occurrence consolidation | Existing location representation uses package name and version | Review path/layer-aware identity |
| Container configurations | DS002 — root user; DS026 — missing HEALTHCHECK | Implement image configuration handling |
| Secret streaming defect | Eight synthetic inputs produced 64 yields, including 56 incorrect target associations | Target-scoped secret processing |
| CVE enrichment | Internal enrichment errors observed during container ingestion | Review enrichment dependency and fallback |
| Asset isolation | Existing asset lookup can reuse assets across labels | Tenant-aware logical asset resolution |
| Metadata fidelity | Some source fields are not persisted by existing parser routes | Native source-aware mapping |

The secret streaming defect was reproduced locally using the copied parser function and ijson 3.3.0. Production impact has not been established.

No raw secret values were uploaded.

Synthetic asset identities and derived file ranges were used where necessary for isolated feasibility testing. These are not proposed production defaults.

Detailed references: engineering-poc/validation/, engineering-poc/transformed/, engineering-poc/scripts/

---

## 5. Vulnerability Database & Security Intelligence

| Component | Veracode | AccuKnox |
| --- | --- | --- |
| Container vulnerability intelligence | Observed Grype database descriptor | Trivy vulnerability intelligence |
| Additional enrichment | Complete source inventory pending | Internal vulnerability enrichment |
| IaC configuration rules | Veracode rule identifiers | Checkov and offline enrichment |
| Advisory identifiers | CVE, GHSA and related advisory information | CVE and vendor advisory information |
| CVSS | Multiple versions and sources observed | Selected source fields and internal fallback |
| Database refresh and precedence | Confirmation required | Complete refresh and precedence details not established |

The tested Veracode container artifact reported a Grype database descriptor with schema version 6.1.10 and a build timestamp of 3 December 2026.

This does not establish Veracode’s complete proprietary vulnerability intelligence architecture.

### Recommended handling

Maintain separate values for:

* Original Veracode severity, advisory and remediation information.
* AccuKnox enrichment.
* Effective customer-facing severity and risk.
* Policy evaluation values.

Preserve CVE/GHSA distinctions, package applicability, CVSS source and version, EPSS, fix state and fixed versions.

Unknown exploitability must not be presented as confirmed non-exploitability. A related advisory must not automatically be treated as an equivalent alias.

Pending decision: Which intelligence source takes precedence when values conflict, and whether imported findings are refreshed through AccuKnox enrichment, Veracode rescans or both.

---

## 6. Proposed Integration Architecture

### End-to-End Architecture Diagram

> Proposed production architecture. Native backend integration remains pending.

```mermaid
flowchart TD

    VC["Veracode CLI<br/>IaC and Container Scanning"]
    JSON["Veracode JSON v1 / v2"]
    DELIVERY["Artifact Delivery Connector<br/>Authentication, Retry, Scan Context"]

    API["AccuKnox Artifact API"]
    S3["S3 Artifact Storage"]
    ASYNC["Async Processing and Parser Dispatcher"]

    PARSER["Dedicated Veracode CLI Parser"]

    DETECT["Schema Detection and Validation"]
    NORMALIZE["Version-Aware Normalization"]
    ASSET["Asset and Revision Identity"]
    FINDING["Advisory and Occurrence Identity"]
    INTEL["Security Intelligence Mapping"]
    SECRET["Secret Redaction and Safe Processing"]

    CLASSIFY["Category-Aware Classification"]

    CV["Container Vulnerabilities"]
    CC["Container Configurations"]
    SCA["Repository Dependencies"]
    IAC["IaC Configurations"]
    SEC["Secret Findings"]

    DB["Asset / VulnerabilityV2 / FindingV2"]

    UI["Findings UI and Dashboards"]
    GATE["CI/CD Policy Evaluation"]
    REGO["Veracode Rego and VL1-VL5 Contracts"]
    RESULT["Policy Outcome"]

    WL["White-Label Experience<br/>SSO, Branding, Navigation"]

    VC --> JSON --> DELIVERY --> API
    API --> S3 --> ASYNC --> PARSER

    PARSER --> DETECT --> NORMALIZE
    NORMALIZE --> ASSET
    NORMALIZE --> FINDING
    NORMALIZE --> INTEL
    NORMALIZE --> SECRET

    ASSET --> CLASSIFY
    FINDING --> CLASSIFY
    INTEL --> CLASSIFY
    SECRET --> CLASSIFY

    CLASSIFY --> CV
    CLASSIFY --> CC
    CLASSIFY --> SCA
    CLASSIFY --> IAC
    CLASSIFY --> SEC

    CV --> DB
    CC --> DB
    SCA --> DB
    IAC --> DB
    SEC --> DB

    DB --> UI
    DB --> GATE
    REGO --> GATE
    GATE --> RESULT

    UI --> WL
    RESULT --> WL

    classDef existing fill:#DBEAFE,stroke:#2563EB,color:#172554
    classDef veracode fill:#F3E8FF,stroke:#9333EA,color:#3B0764
    classDef poc fill:#DCFCE7,stroke:#16A34A,color:#14532D
    classDef required fill:#FFEDD5,stroke:#EA580C,color:#7C2D12
    classDef separate fill:#F3F4F6,stroke:#6B7280,color:#111827

    class VC,JSON,REGO veracode
    class API,S3,ASYNC,DB,UI existing
    class DETECT,NORMALIZE,FINDING,INTEL poc
    class DELIVERY,PARSER,ASSET,SECRET,CLASSIFY,CV,CC,SCA,IAC,SEC,GATE,RESULT required
    class WL separate

```

### Architecture Legend

| Color | Classification |
|---|---|
| Blue | Existing AccuKnox infrastructure |
| Purple | Veracode components and inputs |
| Green | Local PoC implementation available |
| Orange | New engineering or integration required |
| Grey | Separate project workstream |

[View detailed architecture](documentation/architecture/README.md)

### Architecture Component Flow

<details>
<summary>Detailed component flow</summary>

```text
Recommended approach: Veracode scans, AccuKnox ingests

Veracode CLI
[EXISTING — No scanner changes demonstrated as necessary]
        |
        | IaC / Container JSON v1 or v2
        | [VERACODE INPUT — Official schema contract]
        v
Artifact Delivery / Integration Connector
[TO BE AGREED — Upload, authentication, retry, scan context]
        |
        v
AccuKnox Artifact API
[EXISTING — Validated in Dev]
        |
        v
S3 Storage + Async Processing + Parser Dispatcher
[EXISTING — Reuse]
        |
        v
Dedicated Veracode CLI Parser
[NEW — Registration and backend integration]
        |
        +-- Schema detection and validation
        |   [LOCAL PoC AVAILABLE — Integrate]
        |
        +-- Veracode v1/v2 normalization
        |   [LOCAL PoC AVAILABLE — Integrate]
        |
        +-- Asset and revision resolution
        |   [EXTEND EXISTING — Identity approval required]
        |
        +-- Advisory and occurrence identity
        |   [LOCAL PoC AVAILABLE — Backend review]
        |
        +-- Security intelligence mapping
        |   [LOCAL PoC AVAILABLE — Precedence to agree]
        |
        +-- Secret redaction and safe processing
        |   [PARTIAL PoC — Production hardening required]
        |
        v
Category-aware Finding Classification
[NEW MAPPING — Reuse existing classifications where approved]
        |
        +-- Container vulnerabilities
        +-- Container configurations
        +-- Repository dependency vulnerabilities
        +-- IaC configurations
        +-- Secret findings
        |
        v
AccuKnox Asset / VulnerabilityV2 / FindingV2
[EXISTING — Persistence integration required]
        |
        +--------------------------+
        |                          |
        v                          v
Findings / Dashboard         CI/CD Policy Evaluation
[EXISTING — Validate UI]      [EXTEND EXISTING]
                                   |
                                   | [VERACODE INPUT —
                                   |  Rego contract,
                                   |  VL1–VL5 semantics]
                                   v
                              Policy Outcome
        |
        v
Veracode White-Label Experience
[SEPARATE WORKSTREAM — SSO, branding, navigation]

Architecture principle: Reuse existing platform services and introduce only the integration components required for Veracode CLI artifacts.
```

</details>

### Integration approach comparison

|  | Approach A | Approach B — Recommended |
| --- | --- | --- |
| Scanner execution | Veracode CLI invokes AccuKnox scanners | Veracode performs scans |
| Finding generation | AccuKnox engines | Veracode engines |
| Artifact processing | Native AccuKnox workflow | Dedicated Veracode CLI parser |
| Veracode changes | Invocation integration required | Scanner changes not demonstrated as necessary |
| Current validation | Further assessment required | Actual transformation-based Dev ingestion |
| Source intelligence | AccuKnox | Veracode, with agreed AccuKnox enrichment |

Approach B is recommended based on the current PoC. Final selection requires joint engineering and product approval.

---

## 7. Required Engineering Effort

### AccuKnox development scope

| Work package | PoC contribution | Remaining engineering | Relative effort |
| --- | --- | --- | --- |
| Parser registration | Existing routing investigated | Register CLI-specific parser and source | Small |
| Schema handling | Veracode v1/v2 adapter implemented | Integrate and validate official schemas | Medium |
| Finding classification | Five finding categories mapped locally | Approve classifications and persist | Medium |
| Asset and occurrence identity | Candidate implementation tested | Integrate identity and rescan behavior | Medium |
| Vulnerability intelligence | Source-aware normalization implemented | Approve precedence and enrichment | Medium–Large |
| Container configurations | Gap identified | Implement correct image association | Medium |
| Secret handling | Defect reproduced; safe local mapping | Implement and validate secure persistence | Medium |
| Rego and CI/CD | Local policy evaluation completed | Category-aware production policy routing | Medium–Large |
| UI and lifecycle | Dev count validation completed | Validate source, metadata, navigation and status | Medium |
| Production hardening | Local security and runtime tests completed | Backend integration, load and security tests | Medium–Large |

Relative effort indicates implementation complexity, not committed delivery estimates.

### Minimum expected implementation

1. Register a dedicated Veracode CLI parser without disrupting the legacy integration.
2. Integrate the version-aware normalization and approved persistence mapping.
3. Resolve asset identity, occurrence identity and scanner attribution.
4. Preserve Veracode vulnerability and configuration intelligence.
5. Support all five finding categories, including secure secret handling.
6. Extend existing CI/CD routing for mixed-category artifacts.
7. Complete backend integration, lifecycle, UI and security validation.

A separate database, ingestion platform or scanner engine is not currently proposed.

### Engineering decisions required internally

* New parser identifier and scan-source registration.
* Existing data types versus Veracode-specific classifications.
* Logical repository and image asset identity.
* Separate package occurrences versus aggregated locations.
* Mutable vulnerability intelligence and enrichment precedence.
* Unknown severity, CVSS and exploitability representation.
* Rescan, deduplication, finding closure and reopening semantics.
* Database migration requirements, if applicable.

---

## 8. Technical Inputs Required from Veracode

The following questions are intended to establish a supported production integration contract rather than rely only on observed sample artifacts.

| ID | Technical question | Expected information |
| --- | --- | --- |
| VC-01 | Can you provide the official JSON schemas for IaC and Container CLI outputs in v1 and v2? | JSON Schema or data dictionary, required/optional fields, types, enums, nullability and nesting |
| VC-02 | Which output schema versions are currently supported and recommended for third-party integrations? | CLI format flags, default format, schema-version detection, backward compatibility and deprecation policy |
| VC-03 | Can you provide representative artifacts for successful, empty, partial and failed scans? | Sanitized local/remote repository and image artifacts, optional fields, error responses and policy failures |
| VC-04 | How should advisory identities and related vulnerabilities be interpreted? | Primary ID, alias relationships, advisory namespace, relatedVulnerabilities semantics and stable identifiers |
| VC-05 | Which vulnerability intelligence sources and database snapshots determine scan results? | Supported source inventory, database version metadata, refresh frequency and package applicability rules |
| VC-06 | How are severity, CVSS, EPSS, risk and exploitation indicators calculated? | Source precedence, CVSS versions/vectors, EPSS timestamps, risk semantics and missing-value handling |
| VC-07 | What are the supported fix-state values and remediation semantics? | fixed, not-fixed, wont-fix, unknown states, multiple fixed versions and distribution-specific fixes |
| VC-08 | Which fields uniquely identify a scanned asset and finding occurrence? | Repository URL, branch, commit, image digest, platform, package artifact ID, PURL, paths and layer identifiers |
| VC-09 | Can you provide the configuration rule catalog and custom-rule contract? | Stable rule IDs, namespaces, severity, framework, remediation, rule versioning and custom detection rules |
| VC-10 | What are the secret finding verification and redaction semantics? | Rule identity, verification status, occurrence fields, custom secret rules and supported redacted output |
| VC-11 | Can you provide the supported Rego policy input/output contract? | Input schema, entry points, policy output structure, OPA compatibility and policy versioning |
| VC-12 | How are VL1–VL5 and customer-specific policies enforced? | Severity/CVSS thresholds, fix conditions, exceptions, grace periods, overrides and pass/fail behavior |
| VC-13 | What is the recommended mechanism for delivering CLI scan artifacts to AccuKnox? | CLI wrapper, supported API or integration hook, authentication, tenant/application context, retries and artifact limits |
| VC-14 | How should scan completion, policy failure and execution failure be distinguished? | Scan identifiers, exit codes, completion status, partial-result semantics and retry behavior |
| VC-15 | How are finding updates and rescans represented? | Full snapshot versus incremental results, stable identities, resolved findings, advisory updates and policy exceptions |

### Priority for native parser implementation

Parser contract: VC-01, VC-02, VC-03, VC-08, VC-09, VC-10.

Vulnerability intelligence: VC-04, VC-05, VC-06, VC-07.

End-to-end integration and policy: VC-11 through VC-15.

These are clarification requests. They do not imply that Veracode must modify its scanning engines.

---

## 9. Reference Implementation & Validation

### Available engineering components

| Component | Responsibility |
| --- | --- |
| veracode_adapter_v2.py | Veracode JSON v1/v2 normalization |
| artifact_detector_v2.py | Artifact format detection |
| strict_json.py | Defensive JSON parsing |
| asset_identity.py | Candidate asset and revision identity |
| finding_identity_v2.py | Candidate occurrence identity |
| security_intelligence_v3.py | Source-aware vulnerability normalization |
| persistence_mapper_v2.py | Candidate persistence mapping |
| veracode_persistence_bridge.py | Persistence contract simulation |
| ingestion_pipeline_v2.py | Integrated local processing |
| policy_engine_v5.py | Local Rego policy evaluation |
| veracode_to_trivy.py | Transformation-based ingestion PoC |
| veracode_to_checkov.py | Transformation-based IaC ingestion PoC |
| compare_iac_findings.py | Semantic candidate comparison |

These are engineering reference components, not deployed backend services.

### Validation summary

| Validation | Result |
| --- | --- |
| Veracode JSON formats evaluated | v1 and v2 |
| Local records normalized | 7,030 / 7,030 |
| Candidate identity collisions | 0 within tested artifacts |
| Actual Dev finding reconciliation | 3,498 / 3,511 |
| Full local regression suite | 436 / 436 passed |
| Actual-artifact policy regression | 8 / 8 passed |
| Linux AMD64 runtime validation | Completed locally |
| AccuKnox backend code modifications | None |
| Veracode scanner code modifications | None |

The regression suite covers schema detection, field validation, identity, malformed JSON, persistence simulation, policy evaluation, failure handling and security boundaries.

A successful policy regression means the expected policy behavior was observed; it does not mean the scanned artifact passed its security policy.

### Evidence references

The following paths identify evidence in the investigation workspace. Only reviewed and approved files should be included in the published repository.

| Investigation | Reference |
| --- | --- |
| CLI comparison | documentation/cli/ |
| Schema and field contracts | engineering-poc/schema/, engineering-poc/contracts/ |
| Scanner coverage comparison | comparison/, engineering-poc/reports/ |
| IaC rule mapping | engineering-poc/mapping/ |
| Reference implementation | engineering-poc/framework/ |
| Container reconciliation | container-isolated-reconciliation.json |
| Occurrence reconciliation | container-occurrence-reconciliation.json |
| Secret parser reproduction | trivy-secret-parser-reproduction.json |
| Container configuration validation | container-config-metadata-validation.json |
| Dependency ingestion evidence | iac-dependencies-v2-final-trace.log |
| Schema differences | iac-v1-v2-schema-diff.json, container-v1-v2-schema-diff.json |
| Performance and runtime | engineering-poc/validation/ |

The full 436-test result applies to the original investigation workspace, including historical implementations. The reduced publication package independently passed 156 standalone regression tests.

---

## 10. Production Acceptance & Next Steps

### Production acceptance criteria

* Native ingestion supports agreed Veracode JSON versions and safely rejects unsupported formats.
* Every source record is accounted for through persistence, approved consolidation or explicit rejection.
* All five finding categories retain correct asset association and source attribution.
* Original advisory, severity, CVSS, fix and configuration metadata are preserved according to the approved contract.
* Secret evidence is safely handled without exposing raw credentials.
* Tenant isolation, idempotency, rescans and finding lifecycle are validated.
* CI/CD policies correctly evaluate mixed finding categories.
* Scan execution, ingestion and policy outcomes remain distinguishable.
* Existing legacy Veracode integration remains unaffected.
* Backend counts, UI presentation, performance and security are validated.

### Immediate next steps

1. Review the PoC and approve the preferred integration approach.
2. Obtain the official Veracode schema, intelligence and policy contracts.
3. Approve parser registration, classification and persistence design.
4. Integrate reviewed reference logic into the existing backend.
5. Execute native ingestion and production acceptance tests.

### Scope boundaries

JWT/SSO, white-label branding, Veracode-hosted AWS infrastructure, HA/DR, customer migration, commercial models and customer-facing API continuity are separate project workstreams.

### Final assessment

| Area | Status |
| --- | --- |
| Technical feasibility | Demonstrated |
| Existing infrastructure reuse | Validated through transformation PoC |
| Veracode JSON v1/v2 local support | Implemented and tested |
| Actual Dev ingestion | 99.63% record-count reconciliation |
| Native parser | Proposed |
| Veracode technical contracts | Pending confirmation |
| Production readiness | Pending |

Recommendation: Implement native Veracode CLI artifact ingestion through a dedicated parser while reusing the existing AccuKnox Artifact API, processing infrastructure and persistence layer.

---

Internal Engineering — Confidential

Do not publish authentication credentials, raw secret artifacts, proprietary backend source, internal infrastructure logs or partner-provided policies without authorization.

---

## 11. Repository Structure & Engineering Handover

### Directory Structure

```text
vercode_ak_iac_containerimage/
├── README.md
├── .gitignore
├── requirements-dev.txt
├── documentation/
│   └── architecture/
│       └── README.md
└── engineering-poc/
    ├── framework/
    │   ├── adapters/
    │   ├── identity/
    │   ├── integration/
    │   ├── normalization/
    │   ├── persistence/
    │   ├── pipeline/
    │   ├── policies/
    │   ├── security/
    │   ├── validation/
    │   └── tests/
    └── scripts/
```

### Core Framework

| Folder | File | Responsibility |
|---|---|---|
| adapters | `veracode_adapter_v2.py` | Veracode JSON v1/v2 normalization |
| identity | `asset_identity.py` | Asset and revision identification |
| identity | `finding_identity.py` | Shared finding identity functions |
| identity | `finding_identity_v2.py` | Occurrence-aware finding identity |
| integration | `veracode_persistence_bridge.py` | Candidate persistence contract simulation |
| normalization | `security_intelligence_v3.py` | Advisory, severity, CVSS and remediation normalization |
| persistence | `persistence_mapper_v2.py` | Candidate AccuKnox persistence mapping |
| pipeline | `ingestion_pipeline_v2.py` | Local ingestion orchestration |
| policies | `policy_engine_v5.py` | Local Rego policy evaluation using OPA |
| security | `strict_json.py` | Defensive JSON parsing |
| validation | `artifact_detector_v2.py` | Artifact format detection |

### Transformation Scripts

| File | Responsibility |
|---|---|
| `compare_iac_findings.py` | IaC rule and finding comparison |
| `veracode_to_checkov.py` | Veracode-to-Checkov JSON transformation |
| `veracode_to_trivy.py` | Veracode-to-Trivy JSON transformation |

### Test Files

| File | Validation purpose |
|---|---|
| `conftest.py` | Test module discovery |
| `test_active_adapter_contract.py` | Adapter contract validation |
| `test_active_detector_formats.py` | Artifact format detection |
| `test_hardened_pipeline.py` | Integrated artifact processing |
| `test_policy_v5_actual_artifacts.py` | Actual-artifact policy evaluation |
| `test_asset_isolation.py` | Candidate asset isolation |
| `test_identity_properties.py` | Finding identity stability |
| `test_active_canonical_artifacts.py` | Canonical artifact regression |
| `test_active_pipeline_fault_injection.py` | Pipeline failure handling |
| `test_active_artifact_security.py` | Malformed and unsafe JSON handling |
| `test_active_numeric_contract.py` | Numeric contract validation |

### Root Files

| File | Purpose |
|---|---|
| `README.md` | Technical assessment and engineering handover |
| `.gitignore` | Local and sensitive file exclusions |
| `requirements-dev.txt` | Pinned Python testing dependencies |
| `documentation/architecture/README.md` | Detailed integration architecture |

---

## 12. Publication Validation & Reproduction

| Validation | Result |
|---|---|
| Original investigation regression | 436/436 passed |
| Standalone publication regression | 156/156 passed |
| Module import validation | 11/11 passed |
| Standalone regression duration | 0.40 seconds |
| Dev record-count reconciliation | 99.63% |
| Native backend integration | Pending |
| Production readiness | Pending |

### Run Standalone Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt

ROOT="$PWD/engineering-poc/framework"

export PYTHONPATH="$ROOT:$ROOT/adapters:$ROOT/identity:$ROOT/integration:$ROOT/normalization:$ROOT/persistence:$ROOT/pipeline:$ROOT/policies:$ROOT/security:$ROOT/validation"

python -m pytest \
  "$ROOT/tests/contract" \
  "$ROOT/tests/property" \
  "$ROOT/tests/security" \
  "$ROOT/tests/unit" \
  -q --tb=short
```

Previously observed result:

```text
156 passed in 0.40s
```

### Validation Boundaries

- The original 436-test result includes historical implementations.
- The published reference implementation passed 156 standalone tests.
- Artifact-dependent tests require separately authorized fixtures.
- Actual-artifact policy tests require approved Rego policies and OPA.
- Raw artifacts, proprietary backend source and partner policies are excluded.
- Earlier evidence references identify the original investigation workspace and are not currently included in this repository.
- The reference implementation is not a deployed production service.

---

**Internal Engineering — Confidential**
