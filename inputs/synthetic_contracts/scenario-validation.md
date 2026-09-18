# Synthetic Scenario Contract Validation

Generated: 2026-09-04T18:21:50.549Z

> **Reporting boundary:** These are deterministic synthetic contract tests. They verify plan generation, asset matching, and classification bookkeeping. They are not empirical cyber-range observations.

| Scenario | Environment | Events | TP | TN | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| aws-localstack | cloud-aws | 4 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| gcp-localgcp | cloud-gcp | 4 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| azure-local | cloud-azure | 4 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| hybrid-local | hybrid | 4 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |
| ot-ics-local | ot-ics | 4 | 2 | 2 | 0 | 0 | 1.00 | 1.00 |

## Scope boundaries

- **aws-localstack:** AWS APIs are emulated by LocalStack; no claim is made about AWS control-plane fidelity or production deployment.
- **gcp-localgcp:** Google Cloud APIs are emulated by LocalGCP; no claim is made about GCP IAM, control-plane, latency, or production fidelity.
- **azure-local:** Azure Blob Storage is emulated by Azurite by default. LocalStack for Azure requires an auth token and is an optional profile; neither path validates Azure production fidelity.
- **hybrid-local:** The hybrid scenario uses isolated local containers and synthetic enterprise identifiers; it does not reproduce a production directory or WAN.
- **ot-ics-local:** The listener emulates a minimal Modbus/TCP response path only; it is not a PLC, safety system, or physical-process validation.
