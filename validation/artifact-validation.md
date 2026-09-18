# ShadowMatrix CDF Artifact Validation

Generated: 2026-09-12T19:22:25.527Z

This report describes static artifact properties. It does not demonstrate operational effectiveness against real adversaries.

| Measure | Result |
|---|---:|
| Techniques | 42 |
| Unique technique identifiers | 42 |
| Lifecycle phases | 7 |
| Supported environment types | 6 |
| ATT&CK mapping entries | 60 |
| Distinct ATT&CK technique IDs | 34 |
| Techniques with one or more ATT&CK mappings | 28 |
| Techniques without an ATT&CK mapping | 14 |
| Techniques with code examples | 42 |
| Total code examples | 51 |

## Techniques by phase

- plan: 6
- prepare: 6
- deploy: 6
- lure: 6
- detect: 6
- analyze: 6
- respond: 6

## Optional ATT&CK annotations

The schema permits zero or more ATT&CK mappings. The following 14 planning, analysis, and response records have no direct ATT&CK annotation: SDF-PL02, SDF-PL06, SDF-AN01, SDF-AN02, SDF-AN03, SDF-AN04, SDF-AN05, SDF-AN06, SDF-RS01, SDF-RS02, SDF-RS03, SDF-RS04, SDF-RS05, SDF-RS06. Their absence is reported explicitly and was not treated as an identifier-resolution failure.

## Techniques by environment

- on-premise: 41
- cloud-aws: 42
- cloud-azure: 42
- cloud-gcp: 42
- hybrid: 42
- ot-ics: 26

## Techniques by category

- applications-services: 8
- data-documents: 9
- endpoint-systems: 7
- identity-access: 6
- network-infrastructure: 12

## Planner behavior

For a hybrid environment and intermediate maximum difficulty, both tested objective profiles returned 27 eligible techniques but produced different deterministic orderings.

| Objective | First three technique IDs | Scores |
|---|---|---|
| Early warning | SDF-PR04, SDF-PR05, SDF-DP02 | 6, 6, 6 |
| Intelligence | SDF-DT01, SDF-DT02, SDF-DT06 | 6, 6, 6 |

At foundational difficulty with the early-warning objective, eligible-technique counts were:

- on-premise: 6
- cloud-aws: 6
- cloud-azure: 6
- cloud-gcp: 6
- hybrid: 6
- ot-ics: 4

The objective profiles change ordering. The current AWS, Azure, GCP, and hybrid labels do not differentiate eligibility because all 42 records carry those labels; this is a catalogue limitation rather than evidence of provider-specific planning.
