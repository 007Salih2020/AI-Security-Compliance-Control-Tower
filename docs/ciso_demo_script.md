# AI Control Tower CISO demo script

## Prepare a sample-only walkthrough

Use the README quick start with a fresh `.env.example` copy and no cloud credentials. `python cli.py demo` resets the configured store and report directory, then generates findings, model records, synthetic red-team outcomes, policy decisions, and evidence. Use separate paths if this workspace already contains collected data.

## Opening

AI Control Tower connects cloud and AI findings to model ownership, policy decisions, and evidence. This walkthrough uses sample data to show how a security team can trace a risk from its source to a reviewable report.

## Five-minute walkthrough

1. Open **Executive Overview**. Explain that all counts describe the current dataset; they are not organization-wide assurance metrics.
2. Open **Security Findings** and inspect a sample Azure logging finding. Show the risk score, control associations, and potential ATT&CK relevance. Prowler is a subtab on this page.
3. Open **AI / LLM Inventory** and select a model with missing ownership or approval. Show the source label, governance fields, risk score, and recommended actions.
4. Open **Red Team Posture**. Identify the synthetic demo results, then show OWASP LLM Top 10 signals, local ATLAS-aligned mappings, and missing-test coverage. Explain that a framework mapping is not proof of protection.
5. Open **Compliance Coverage**. Show framework readiness and the NIST AI RMF functions. Explain which inputs are demo seeds and that EU AI Act classifications require human review.
6. In **Policy Control Center**, evaluate `delete_resource` in production and compare baseline and layered decisions. A deny decision becomes enforcement only when an external agent calls and honors the policy boundary.
7. Open **Evidence Reports** and download a report. Show the input context, timestamp, evaluation results, and hash. Hashing supports change detection; it is not immutable storage.

## Questions to be ready for

**What is live today?** Azure inventory/security adapters, Bedrock inventory discovery, Prowler ingestion, and GitHub artifact ingestion are implemented and require configuration. The demo does not validate any particular tenant's connectivity.

**Does it run red-team tests?** It imports and presents results. Test execution belongs to the upstream test tool or pipeline.

**Does it certify compliance?** No. Selected control mappings and deterministic readiness rules help organize a review; applicability, complete evidence, and formal assessments remain separate work.

**What do Supply Chain Risk and SOC 2 Evidence show?** Deterministic SBOM/risk analysis and demo or uploaded engineering evidence. The SOC 2 view does not run a live Azure DevOps scanner.

**Is the official ATLAS catalog integrated?** The versioned reference bundle and validated offline loader are available. Current dashboard evidence mappings still use the project's local ATLAS-aligned rules.

**What is needed for production?** Authentication, tenant boundaries, durable persistence, concurrency controls, operational evidence sources, and enforcement/workflow integrations. The current application is a prototype.

## Close

Return to one model or finding and its evidence report. Show the traceable relationship between source data, accountable ownership, review decisions, and the generated artifact. Use the configuration guide for a separate, explicitly configured live-data demonstration.
