# ShadowMatrix CDF benchmark and reproducibility package

This repository holds the benchmark protocols, inputs, adapter, laboratory definitions, scoring tools and measured evidence behind the article **"ShadowMatrix CDF: A Lifecycle Framework for Planning Cyber-Deception Operations."** It exists so that a reader can inspect exactly what was run, check that the published numbers match the recorded evidence, and repeat the parts of the evaluation that do not require our laboratory.

It does **not** contain the ShadowMatrix website source or a distributable copy of the public framework navigator. The practitioner-facing artifact stays at <https://www.theshadowmatrix.org/>.

## Evidence boundary

Read `protocol/docs/EVIDENCE_BOUNDARY.md` before drawing conclusions from anything here. In short, the material supports bounded claims about:

- structural and MITRE ATT&CK reference checks of the evaluated artifact version;
- deterministic plan and event contracts;
- compilation of five exported asset families into Wazuh lists and rules;
- the accepted primary Wazuh run `wazuh-20260911T065500Z`; and
- the predeclared benign-traffic run `noise-20260913T132100Z`.

It does not establish production detection effectiveness, a production false-positive rate, production-cloud equivalence, adversary realism, or enterprise-scale performance. No human adversary took part in any run.

## Principal results

The accepted primary run exercised 50 declared-deception interactions and 50 independently verified controls across five event families. At trial level the result was 50 true positives, 50 true negatives, no false positives, no false negatives and no unverified controls, and every positive was visible through the Wazuh dashboard. The evidence sits in `results/wazuh-20260911T065500Z/`.

The later benign-traffic run applied 180 Class A to C near-miss, scanner and routine-administration executions to the unchanged rules. Of these, 176 were silent. Four `ls -la` executions produced eight alerts because the Linux Audit watch reported extended-attribute operations against the exact decoy path, so the predeclared zero-false-positive criterion was **not met**. Four separate Class D asset-touching administrative executions alerted as designed and are not false positives. The evidence sits in `results/noise-20260913T132100Z/`.

Both runs are reported in full, including the deviations, the superseded run and the two stopped runs. Nothing here has been re-run to produce a better number.

## Layout

| Directory | Contents |
|---|---|
| `protocol/` | Experiment contract, amendment, evidence boundary, protocols and runbook |
| `inputs/` | Minimal plan, schemas, trial and noise manifests, synthetic contracts |
| `wazuh/` | Adapter and tests, generated configuration, experiment tools, interaction scripts, Vagrant laboratory definitions |
| `results/` | Accepted-run evidence, benign-traffic evidence, screenshots, reports, deviations and per-run checksums |
| `validation/` | Static artifact, ATT&CK, scenario and technique-provenance validation outputs |
| `SANITIZATION.md` | What was excluded or sanitized before distribution, and why some operator paths remain |
| `checksums.sha256` | SHA-256 manifest for every repository file other than the manifest itself |

## Verifying this package

```
python verify_checksums.py
```

Expect `Verification passed: 182 files matched checksums.sha256.` Run it before relying on anything here. Each measured run also carries its own nested `checksums.sha256` and `inputs.sha256`, so evidence files can be checked independently of the repository manifest.

## Where to start

1. `protocol/docs/EVIDENCE_BOUNDARY.md`, for what the evidence does and does not support.
2. `protocol/docs/PROTOCOL.md` and `protocol/docs/NOISE_PROTOCOL.md`, for the predeclared procedures.
3. `results/RESULTS-2026-09-11-W2FIX.md` and `results/RESULTS-2026-09-13-NOISE.md`, for the reported outcomes.
4. The measured evidence under `results/wazuh-20260911T065500Z/` and `results/noise-20260913T132100Z/`.
5. `protocol/docs/RUNBOOK.md` and the component README files, to reproduce the applicable checks.

## Platform notes

The operational experiment used Wazuh 4.14.7 in a controlled Vagrant and VirtualBox laboratory with a separate Linux sensor. LocalStack, PostgreSQL, BIND9, Wazuh file integrity monitoring and Linux Audit supplied the five event families. Check the recorded environment metadata in each run directory before comparing a reproduction against the reported numbers.

Two host-side scripts, `wazuh/experiment/calibrate_families.sh` and `wazuh/experiment/postrun.sh`, still default to the original manager Vagrant directory. Set `MGRVG` to your own manager directory before using either. Some immutable evidence files also retain the original operator path; `SANITIZATION.md` explains why rewriting them would invalidate their nested checksums.

## Citing this work

Please cite the article and this release. `CITATION.cff` carries the machine-readable form, and GitHub's "Cite this repository" button reads it directly.

The frozen release for the journal submission is tagged `v1.0-jcp-submission`. The exact commit SHA for that tag is recorded in the release notes and in the article's Data Availability Statement. No DOI has been minted for this package; the release URL, tag and commit SHA are the stable identifiers.

## Licence

Source code and configuration are released under the Apache License, Version 2.0; see `LICENSE`. Documentation, protocol text, recorded results, screenshots and validation outputs are released under the Creative Commons Attribution 4.0 International licence; see `LICENSE-DATA`. Third-party software referenced or configured here, including Wazuh, LocalStack, PostgreSQL, BIND9 and Vagrant, remains under its own licence terms.

## Scope reminder for contributors

This repository is a frozen record of a published evaluation. Changes to any file under `results/` would break both the nested run checksums and the repository manifest, so those files should be treated as read-only. Corrections to the protocols, adapter or tooling are welcome as issues or pull requests, and any accepted change requires the repository manifest to be regenerated.

## Journal supplementary materials

The [supplementary appendix](supplementary/ShadowMatrix_CDF_Supplementary_Appendix.md), editable tables and [complete TIIS archive](supplementary/TIIS-supplement.zip) are available in `supplementary/`. The archive preserves its own package layout and checksum manifest.
