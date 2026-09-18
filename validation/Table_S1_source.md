# Table S1. Audited provenance and supporting basis for the ShadowMatrix CDF technique catalogue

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
