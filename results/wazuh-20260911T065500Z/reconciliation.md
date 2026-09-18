# Manager vs indexer reconciliation: run `wazuh-20260911T065500Z`

**Indexer criterion met: yes**

- manager alerts: 294 (274 with id)
- indexer documents: 274 (274 with id)
- matched by alert id: 274
- missing in indexer: 0
- unexpected in indexer: 0
- duplicate indexer documents: 0
- positive linkage problems: 0
- indexed control deception alerts: 0

## Positive indexer linkage per family

| Family | Positives | Manager-linked | Indexed-linked |
|---|---:|---:|---:|
| W1 | 10 | 10 | 10 |
| W2 | 10 | 10 | 10 |
| W3 | 10 | 10 | 10 |
| W4 | 10 | 10 | 10 |
| W5 | 10 | 10 | 10 |

## Indexed-document event-timestamp difference from trial start (ms)

This reuses the event timestamp stored in the indexed document and therefore
does not measure indexer transport, search availability, or dashboard display
latency.

| Family | n | min | median | max |
|---|---:|---:|---:|---:|
| W1 | 10 | 96 | 910.5 | 1861 |
| W2 | 10 | 877 | 1291.5 | 2671 |
| W3 | 10 | 86 | 613.0 | 1986 |
| W4 | 10 | 43 | 53.5 | 136 |
| W5 | 10 | 57 | 929.0 | 1878 |

## Counts per rule id

| Rule id | Manager | Indexer |
|---|---:|---:|
| 11 | 1 | 1 |
| 110100 | 11 | 11 |
| 110110 | 44 | 44 |
| 110120 | 11 | 11 |
| 110130 | 22 | 22 |
| 110140 | 11 | 11 |
| 110200 | 10 | 10 |
| 110210 | 40 | 40 |
| 110220 | 10 | 10 |
| 110230 | 20 | 20 |
| 110240 | 10 | 10 |
| 5402 | 17 | 17 |
| 5501 | 27 | 27 |
| 5502 | 27 | 27 |
| 5715 | 9 | 9 |
| 80730 | 4 | 4 |
