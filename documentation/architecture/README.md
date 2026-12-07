# Veracode × AccuKnox — Proposed Integration Architecture

> **Status:** Proposed architecture based on validated technical feasibility.
> Native backend integration and production approval remain pending.

## End-to-End Architecture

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

## Architecture Legend

| Color | Meaning |
|---|---|
| Blue | Existing AccuKnox infrastructure |
| Purple | Veracode components and technical inputs |
| Green | Local reference implementation available |
| Orange | New development or integration required |
| Grey | Separate white-label workstream |

## Implementation Status

- Transformation-based ingestion validated in AccuKnox Dev.
- 3,498 of 3,511 source records reconciled (99.63%).
- Dedicated native parser proposed.
- Official Veracode technical contracts pending.
- Production integration and acceptance testing pending.

> This diagram represents the proposed architecture, not a deployed production integration.
