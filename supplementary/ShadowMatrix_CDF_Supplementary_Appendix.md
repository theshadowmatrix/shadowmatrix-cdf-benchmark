# Supplementary Materials for ShadowMatrix CDF: A Lifecycle Framework for Planning Cyber-Deception Operations

## Scope and evidence boundary

These materials support inspection and reproduction of the reported artifact checks, deterministic scenario contracts, and bounded Wazuh systems-integration experiment. They do not establish production detection effectiveness, field false-positive rates, production-cloud equivalence, adversary realism, enterprise scalability, or the empirical validity of all 42 proposed techniques.

The ShadowMatrix navigator source and unrelated website assets are not included. The package contains the minimal plan inputs, benchmark implementation, and results required to inspect the reported evaluation.

## S1. Technique provenance

### Table S1. Audited provenance and supporting basis for the ShadowMatrix CDF technique catalogue

This table documents the scholarly or design basis of each proposed technique. It does not claim that a cited publication validates ShadowMatrix CDF or establishes the operational effectiveness of the corresponding technique as implemented in a particular environment.

The classifications are:

- **Direct antecedent:** the source describes substantially the same mechanism or operational process.
- **Literature-informed design:** the source supports the broader mechanism or process, while the named ShadowMatrix record is an author-defined operational formulation.
- **Author-derived extension:** the record extends prior concepts or adds a lifecycle/governance function for which no sufficiently direct peer-reviewed antecedent was established.

The audit compared the source claims with the original publications or authoritative publication records. References correspond to the manuscript bibliography. Reference 35 is explicitly a non-peer-reviewed preprint.

| Technique | Proposed ShadowMatrix technique | Phase | Provenance classification | Supporting references | Scope of support |
|---|---|---|---|---|---|
| SDF-PL01 | Threat Landscape Assessment | Plan | Direct antecedent | [3,11,38] | Deception planning begins with threat understanding; Engage specifies assessment of CTI and the organizational threat landscape. |
| SDF-PL02 | Deception Objective Definition | Plan | Direct antecedent | [3,11] | Both sources require explicit strategic or operational objectives before selecting deception activity. |
| SDF-PL03 | Crown Jewel Identification | Plan | Direct antecedent | [11] | Engage explicitly requires identification of critical cyber assets and points to Crown Jewels Analysis. |
| SDF-PL04 | Adversary Profile Development | Plan | Direct antecedent | [11,29,38] | Engage requires research of the target adversary; ATT&CK supplies observed group behavior; controlled decoy research shows that attacker expectations affect behavior. |
| SDF-PL05 | Deception Architecture Blueprint | Plan | Direct antecedent | [3,11] | The sources describe planning the deception story and designing the engagement environment, network, collection points, and resources before deployment. |
| SDF-PL06 | Legal and Compliance Scoping | Plan | Direct antecedent | [10,11] | Spitzner analyzes privacy, entrapment, and liability; Engage requires legal and management participation, approvals, acceptable-risk boundaries, and rules of engagement. |
| SDF-PR01 | Shadow Network Provisioning | Prepare | Direct antecedent | [11,40] | Engage describes provisioning an isolated engagement network; Trassare et al. implement a synthetic deceptive topology. |
| SDF-PR02 | Decoy Host Fabrication | Prepare | Direct antecedent | [11,39] | Engage specifies building victim/decoy hosts and personas; Sun et al. construct realistic server decoys and replay activity to them. |
| SDF-PR03 | Service Emulation Engineering | Prepare | Literature-informed design | [10,31] | Honeypot literature and ADF support emulated deceptive services, while the engineering record and its prescribed fields are ShadowMatrix's formulation. |
| SDF-PR04 | Synthetic Data Generation | Prepare | Direct antecedent | [28,41] | The sources generate or discuss believable synthetic document content for monitored decoys. |
| SDF-PR05 | Identity Ecosystem Creation | Prepare | Literature-informed design | [28,32] | The sources establish decoy credentials and accounts, but do not propose the broader identity-ecosystem record used by ShadowMatrix. |
| SDF-PR06 | Monitoring Pipeline Setup | Prepare | Direct antecedent | [11,31,41] | The sources require collection, alerting, or monitoring infrastructure to be prepared before deceptive assets are operationally useful. |
| SDF-DP01 | Honeypot Placement | Deploy | Direct antecedent | [10,29] | The sources treat network placement and interspersion with real assets as material deployment choices. |
| SDF-DP02 | Canary Token Distribution | Deploy | Direct antecedent | [28,36,41] | Honeyfiles, monitored bogus credentials, beacons, and honeytokens are deployed so that their access or use raises an alert. |
| SDF-DP03 | Credential Trap Planting | Deploy | Direct antecedent | [32] | Honeywords are planted false passwords whose attempted use triggers an alarm. |
| SDF-DP04 | Decoy Service Activation | Deploy | Direct antecedent | [10,31] | Honeypot and ADF work describe activating emulated services or honey resources as deceptive targets. |
| SDF-DP05 | Network Breadcrumb Deployment | Deploy | Literature-informed design | [39,40] | The sources produce deceptive network observations and paths; ShadowMatrix's treatment of those artifacts as deployable breadcrumbs is a synthesis. |
| SDF-DP06 | Trap Document Seeding | Deploy | Direct antecedent | [28,41] | Both sources place monitored decoy documents in file systems to entice access and produce alerts. |
| SDF-LR01 | DNS Record Misdirection | Lure | Author-derived extension (preprint-informed) | [35,37,40] | Peer-reviewed sources support DNS-based honeytokens and deceptive network responses, but no direct peer-reviewed study of defensive fake-DNS-record lures was established. Reference 35 discusses the exact idea only as a preprint. |
| SDF-LR02 | Network Path Engineering | Lure | Direct antecedent | [27,40] | Achleitner et al. use SDN-based virtual topologies to deceive network reconnaissance; Trassare et al. implement and test presentation of a defender-chosen false route and topology to traceroute reconnaissance. |
| SDF-LR03 | Credential Breadcrumb Trails | Lure | Direct antecedent | [28,32] | The sources place false credentials where an attacker may discover and attempt to use them. |
| SDF-LR04 | Vulnerability Surface Crafting | Lure | Direct antecedent | [10,31] | Honeypots and adaptive deception applications expose apparently attractive or vulnerable services to shape attacker interaction. |
| SDF-LR05 | Lateral Movement Channels | Lure | Literature-informed design | [10,29] | Honeynets and interspersed decoys support attacker movement through a deceptive environment, but the named channel-engineering record is a ShadowMatrix formulation. |
| SDF-LR06 | Supply Chain Decoys | Lure | Author-derived extension | [30,33,34,36] | The sources establish honeytoken principles and supply-chain attack vectors, including typosquatting and malicious packages; none evaluates defensive decoy packages, registries, or vendor artifacts. |
| SDF-DT01 | Interaction Tripwire Monitoring | Detect | Direct antecedent | [36,41] | The sources treat interaction with a non-production deception resource as an alert-worthy event. |
| SDF-DT02 | Canary Alert Processing | Detect | Literature-informed design | [28,41] | The sources generate and deliver alerts from decoy access; the wider processing workflow is an author-defined operational record. |
| SDF-DT03 | Behavioral Fingerprinting | Detect | Literature-informed design | [10,29] | The sources capture or experimentally analyze attacker behavior on decoys, while the named fingerprinting workflow is broader than either source. |
| SDF-DT04 | Access Pattern Anomaly Detection | Detect | Direct antecedent | [28,36] | Access or attempted use of decoy information outside legitimate workflows is used to expose anomalous behavior. |
| SDF-DT05 | Credential Misuse Detection | Detect | Direct antecedent | [32] | The honeychecker detects submission of a honeyword and raises an alarm. |
| SDF-DT06 | Network Flow Surveillance | Detect | Direct antecedent | [10,31] | The sources capture and monitor network activity associated with deceptive systems and services. |
| SDF-AN01 | TTP Extraction and Cataloging | Analyze | Literature-informed design | [10,38] | Honeypots yield observed attacker activity and ATT&CK provides a TTP vocabulary; the combined cataloguing step is a ShadowMatrix synthesis. |
| SDF-AN02 | MITRE ATT&CK Correlation | Analyze | Literature-informed design | [38] | ATT&CK provides the knowledge base and relationship model, but the specific correlation workflow is defined by ShadowMatrix. |
| SDF-AN03 | IOC Harvesting | Analyze | Direct antecedent | [10,11] | Honeypot and Engage guidance describes collecting adversary tools, addresses, artifacts, and other indicators for analysis. |
| SDF-AN04 | Attack Path Reconstruction | Analyze | Author-derived extension | [38] | ATT&CK provides ordered adversary-behavior vocabulary, but the proposed reconstruction activity is an author-defined lifecycle step. |
| SDF-AN05 | Adversary Capability Assessment | Analyze | Author-derived extension | [29,38] | Attacker-behavior research and ATT&CK group data inform the activity, but do not directly validate this assessment record. |
| SDF-AN06 | Intelligence Report Synthesis | Analyze | Author-derived extension | [3,11] | The sources motivate post-operation analysis and reporting; the technique is an author-defined reporting step. |
| SDF-RS01 | Detection Rule Engineering | Respond | Literature-informed design | [11,38] | ATT&CK supports detection-analytic development and Engage calls for signatures, YARA rules, and mitigations from collected evidence; the record is ShadowMatrix's formulation. |
| SDF-RS02 | SOC Playbook Enhancement | Respond | Author-derived extension | [11] | Engage describes integrating observations and responses with SOC activity, but does not directly define the proposed playbook-enhancement record. |
| SDF-RS03 | Threat Feed Enrichment | Respond | Author-derived extension | [11,38] | The sources support shared IOC/TTP vocabularies and feeding collected indicators into defensive systems; the technique is an author-defined operational step. |
| SDF-RS04 | Infrastructure Hardening | Respond | Author-derived extension | [3,11] | The sources motivate applying deception observations to defensive improvement, but do not directly validate this specific lifecycle record. |
| SDF-RS05 | Deception Environment Refresh | Respond | Direct antecedent | [3,11,31] | The sources explicitly describe iterative or adaptive revision and redeployment in response to observations and changing adversary behavior. |
| SDF-RS06 | Stakeholder Reporting | Respond | Author-derived extension | [11] | Engage requires internal/external reporting and communication up the management chain; ShadowMatrix defines it as a discrete lifecycle technique. |

## Audit qualifications

The classifications establish provenance, not effectiveness. In particular:

1. A direct antecedent means that the mechanism or process is explicitly present in the source; it does not establish that ShadowMatrix's implementation guidance, cost, difficulty, time, detection-value, environment labels, or ATT&CK mappings are empirically correct.
2. Reference 35 is a preprint and is not represented as peer-reviewed evidence.
3. SDF-LR01 and SDF-LR06 remain research opportunities because a direct peer-reviewed antecedent for the exact proposed mechanism was not established.
4. The catalogue was not produced by a systematic review or saturation study and must not be described as exhaustive.


## S2. Benchmark scope and protocol

The predeclared protocol separates three forms of evidence:

1. static artifact validation, which checks catalogue structure and planner behavior;
2. deterministic scenario contracts, which test software interfaces and expected matching behavior; and
3. a controlled Wazuh experiment, which tests whether five planner-selected asset bindings can be compiled into monitoring policy and observed through the SIEM workflow.

The Wazuh experiment used five event families, ten positive and ten control trials per family, plus one excluded warm-up per family. A positive trial was a true positive when its family-specific deception rule linked to the declared asset during the trial window. A control was a true negative only when an independent control-receipt alert confirmed telemetry delivery and no deception alert linked to the control value. A control lacking both forms of evidence was classified as unverified rather than as a true negative.

The manager-layer acceptance criterion required 50 true positives, 50 true negatives, no false positives, no false negatives, no unverified controls, and no command failures. The indexer-layer criterion required exact reconciliation of sensor-originated manager alerts with indexed documents, indexed linkage for every first positive alert, no indexed deception alert for a control value, and dashboard-visible PostgreSQL results.

## S3. Inputs and deterministic contracts

### Table S2. Synthetic scenario contracts and scope boundaries

| Scenario | Local implementation | Measured fixture events | Expected positives | Expected controls | Explicit boundary |
|---|---|---:|---:|---:|---|
| AWS | LocalStack S3, Secrets Manager, and IAM interfaces | 4 | 2 | 2 | No AWS control-plane or production-fidelity claim |
| GCP | LocalGCP Cloud Storage; Secret Manager represented in the plan | 4 | 2 | 2 | No GCP IAM, latency, control-plane, or production-fidelity claim |
| Azure | Azurite Blob baseline | 4 | 2 | 2 | Blob API subset only; identity is represented as a fixture |
| Hybrid | Isolated HTTP decoy and local file/account fixtures | 4 | 2 | 2 | No enterprise directory or WAN reproduced |
| OT/ICS | Minimal Modbus/TCP listener and engineering-file fixture | 4 | 2 | 2 | Not a PLC, safety system, or physical process |

The five contracts processed 20 deterministic fixtures: ten designated positives and ten negative controls. The expected and observed classifications agreed in all 20 cases. These are regression tests, not empirical observations of operational effectiveness.

## S4. Plan-to-Wazuh compilation and laboratory implementation

The minimal plan contained five monitoring bindings across four framework techniques. The adapter canonicalized the asset values, checked that the five controls were absent from the generated lists, emitted four populated CDB lists, and generated five custom Wazuh deception rules. Empty CDB lists were not deployed because empty lists caused a Wazuh API failure during calibration.

The separate Ubuntu sensor hosted LocalStack with an S3 JSON proxy, PostgreSQL 16, BIND9, a file monitored by Wazuh file integrity monitoring, and a file watched by Linux Audit. A sensor-side PostgreSQL normalizer renamed the colliding top-level JSON field `timestamp` to `postgresql_timestamp` while preserving the original log. This prevented the Wazuh index mapping from rejecting PostgreSQL alerts. Benchmark-only receipt rules recorded control telemetry and were excluded from deception-alert scoring.

### Table S3. Compiled binding families

| Family | Sensor | Declared deception asset type | Deception rule | Control-receipt rule |
|---|---|---|---:|---:|
| W1 | LocalStack S3 through JSON proxy | Cloud resource | 110100 | 110200 |
| W2 | PostgreSQL JSON log | Database name | 110110 | 110210 |
| W3 | BIND9 query log | Hostname | 110120 | 110220 |
| W4 | Wazuh file integrity monitoring | File path | 110130 | 110230 |
| W5 | Linux Audit file read | File path | 110140 | 110240 |

## S5. Wazuh measured results

The accepted measured run was `wazuh-20260911T065500Z`. It contained 100 measured trials and five excluded warm-ups. All commands completed. All 50 positive trials generated the intended family-specific deception alert. All 50 controls had independent receipt evidence and generated no deception alert.

### Table S4. Trial-level classification results

| Family | Positive trials / TP | Controls / TN | FP | FN | Unverified controls | Dashboard-linked positives |
|---|---:|---:|---:|---:|---:|---:|
| W1 | 10 / 10 | 10 / 10 | 0 | 0 | 0 | 10 / 10 |
| W2 | 10 / 10 | 10 / 10 | 0 | 0 | 0 | 10 / 10 |
| W3 | 10 / 10 | 10 / 10 | 0 | 0 | 0 | 10 / 10 |
| W4 | 10 / 10 | 10 / 10 | 0 | 0 | 0 | 10 / 10 |
| W5 | 10 / 10 | 10 / 10 | 0 | 0 | 0 | 10 / 10 |
| Total | 50 / 50 | 50 / 50 | 0 | 0 | 0 | 50 / 50 |

### Table S5. First-alert timestamp differences for positive trials

| Family | n | Minimum (ms) | Median (ms) | Maximum (ms) |
|---|---:|---:|---:|---:|
| W1 | 10 | 96 | 910.5 | 1861 |
| W2 | 10 | 877 | 1291.5 | 2671 |
| W3 | 10 | 86 | 613.0 | 1986 |
| W4 | 10 | 43 | 53.5 | 136 |
| W5 | 10 | 57 | 929.0 | 1878 |
| Overall | 50 | 43 | 828.5 | 2671 |

These values are differences between trial-start timestamps and the first linked alert timestamps. They are not indexer ingestion latency or dashboard availability latency.

The raw manager export contained 294 records, of which 274 originated from the benchmark sensor and 20 were manager-originated records. The indexer export contained 274 sensor documents. Reconciliation matched all 274 sensor-originated manager alert identifiers one-to-one with indexed documents, with no missing, duplicated, or unexpected indexed documents. Rule 110110 produced 44 PostgreSQL documents at both layers. Multiple alerts from W2 and W4 were collapsed to trial level for classification, as specified before scoring.

Two earlier attempts are retained as deviations and not reported as results. The first stopped under the clock-drift criterion. The second ended when the sensor guest became unresponsive. The accepted run began only after time synchronization and sensor resource changes were documented.

### S5.2. Benign-traffic robustness test

The subsequent run `noise-20260913T132100Z` used the unchanged two rule files, one decoder, and five deployed CDB lists from the accepted measured run. Manager archiving was temporarily enabled to support telemetry inspection and restored afterward; these eight deployed rule, decoder, and list files were byte-identical before and after the test. The manifest defined 92 events, each executed twice: 90 events in benign classes A-C that were predeclared as must-not-alert, plus two benign asset-touching actions in Class D that were predeclared as alert-expected.

The predeclared criterion required zero deception alerts attributable to Classes A-C and zero unattributed deception alerts in the export window. It was not met. Of 180 Class A-C executions, 176 were silent and four produced eight false-positive alerts. All four false-positive executions were directory listings of the audited directory; `ls -la` caused `lgetxattr` and `listxattr` audit events to name the watched decoy path, and rule 110140 matched that exact path. All six deception alerts from the four Class D executions were expected. All 14 deception alerts were attributed and none was unattributed.

### Table S6. Benign-traffic results by predeclared class

| Class | Executions | Deception alerts | False-positive executions | Interpretation |
|---|---:|---:|---:|---|
| A: near-miss values | 46 | 4 | 2 | Both false-positive executions were `ls -la` directory listings in W5 |
| B: scanner and enumeration traffic | 86 | 0 | 0 | No deception alert |
| C: routine administration | 48 | 4 | 2 | Both false-positive executions included `ls -la` in W5 |
| A-C total | 180 | 8 | 4 | 176/180 executions were silent; criterion not met |
| D: benign actions touching a decoy | 4 | 6 | Not applicable | Alert expected by design in 4/4 executions |

### Table S7. Benign Classes A-C by event family

| Family | Executions | Deception alerts | False-positive executions | Expected needle telemetry observed |
|---|---:|---:|---:|---:|
| W1: LocalStack S3 through proxy log | 62 | 0 | 0 | 60/60 |
| W2: PostgreSQL JSON log | 32 | 0 | 0 | 24/32 |
| W3: BIND9 query log | 52 | 0 | 0 | 52/52 |
| W4: Wazuh file integrity monitoring | 20 | 0 | 0 | 14/16 |
| W5: Linux Audit | 14 | 8 | 4 | 10/4 |
| Total | 180 | 8 | 4 | 160/164 |

The W2 needle shortfall comprised six password-less probes that stopped client-side before PostgreSQL could log the expected user/database values and two refused maintenance-database connections whose statement needles did not execute. Family-source records were nevertheless present for all 32 W2 executions. The W4 shortfall comprised two `.swp` executions suppressed by Wazuh's default file-integrity ignore rule. Two database-size inventory executions also returned unexpected non-zero command status because `pg_database_size()` required CONNECT privilege on every listed database; their statements were logged and evaluated without a deception alert.

The noise run was authored and executed by the rule authors on one sensor without a production workload. The observed 176/180 silent executions and 4/180 false-positive executions describe only the scripted test set and must not be interpreted as estimates of production specificity or false-positive rate.

## S6. Static validation, planner behavior, and ATT&CK verification

### Table S8. Static artifact observations

| Measure | Observed value |
|---|---:|
| Framework techniques | 42 |
| Unique technique identifiers | 42 |
| Lifecycle phases | 7 |
| Techniques per phase | 6 |
| Environment labels | 6 |
| ATT&CK mapping entries | 60 |
| Distinct ATT&CK technique identifiers | 34 |
| Techniques with at least one ATT&CK mapping | 28 |
| Techniques without ATT&CK mappings | 14 |
| Techniques with at least one implementation example | 42 |
| Total implementation examples | 51 |

The planner test used a hybrid environment and intermediate maximum difficulty. The early-warning and intelligence objectives each left 27 eligible techniques but produced different deterministic orderings. The first three early-warning results were SDF-PR04, SDF-PR05, and SDF-DP02; the first three intelligence results were SDF-DT01, SDF-DT02, and SDF-DT06. At foundational difficulty with the early-warning objective, on-premise, AWS, Azure, GCP, and hybrid each returned six eligible techniques, while OT/ICS returned four.

The ATT&CK verification used Enterprise ATT&CK STIX data version 19.2 at repository commit `6cda5ad8462c79e14fbb872f4e09059b18e0cfc4`. After excluding revoked and deprecated attack patterns, the bundle contained 697 active technique identifiers. All 60 framework mapping entries resolved to an active identifier with the recorded name; no missing identifiers or name mismatches were found. This verifies identifier and name consistency only, not the conceptual or operational validity of the mappings.

## Reproduction order

1. Review `S2_protocol/CONTRACT.md`, its amendment, the protocol, and the evidence boundary.
2. Validate `S3_inputs_contracts/minimal-plan.json` and `trial-manifest.json` against their schemas.
3. Compile the plan with `S4_wazuh_implementation/adapter/compile_plan_to_wazuh.py`.
4. Provision the isolated sensor from the supplied Vagrant and container definitions.
5. Deploy the generated decoder, CDB lists, deception rules, and control-receipt instrumentation to an authorized Wazuh laboratory.
6. Run calibration before measured trials. Keep calibration and measured outputs separate.
7. Execute the fixed trial manifest and export manager and indexer alerts.
8. Score trials, reconcile alert identifiers, and compare the generated summaries with `S5_results/`.
9. Run the separately predeclared benign-traffic manifest with `run_noise.py`, then inspect and score both alert and archive exports with `score_noise.py`.
10. Verify file integrity using `checksums.sha256` at the package root.

The package is intended for an isolated, authorized laboratory. It must not be run against systems or assets for which the operator lacks explicit authorization.
