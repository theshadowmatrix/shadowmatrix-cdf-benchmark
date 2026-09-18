# Noise run scoring: noise-20260913T132100Z

**Predeclared criterion met: NO** (FP executions=4, unattributed deception alerts=0).

Benign executions (classes A-C): 180; deception alerts attributed to them: 8 across 4 executions; needle telemetry observed for 160/164 executions where expected (missing: 10); executions with any source record in window: 168/180; unexpected command failures: 2.

| Class | Executions | Deception alerts | FP executions | Needle telemetry observed / expected | Any source record | Receipt alerts | Unexpected cmd failures |
|---|---:|---:|---:|---:|---:|---:|---:|
| A | 46 | 4 | 2 | 40/40 | 41 | 6 | 0 |
| B | 86 | 0 | 0 | 78/84 | 84 | 0 | 0 |
| C | 48 | 4 | 2 | 42/40 | 43 | 41 | 2 |
| D | 4 | 6 | 0 | 4/4 | 4 | 0 | 0 |

| Family (A-C only) | Executions | Deception alerts | FP executions | Needle telemetry observed / expected | Any source record |
|---|---:|---:|---:|---:|---:|
| W1 | 62 | 0 | 0 | 60/60 | 60 |
| W2 | 32 | 0 | 0 | 24/32 | 32 |
| W3 | 52 | 0 | 0 | 52/52 | 52 |
| W4 | 20 | 0 | 0 | 14/16 | 14 |
| W5 | 14 | 8 | 4 | 10/4 | 10 |

| Family / class | Executions | Deception alerts | FP executions | Needle telemetry observed / expected |
|---|---:|---:|---:|---:|
| W1/A | 10 | 0 | 0 | 10/10 |
| W1/B | 42 | 0 | 0 | 40/40 |
| W1/C | 10 | 0 | 0 | 10/10 |
| W2/A | 10 | 0 | 0 | 10/10 |
| W2/B | 12 | 0 | 0 | 6/12 |
| W2/C | 10 | 0 | 0 | 8/10 |
| W3/A | 10 | 0 | 0 | 10/10 |
| W3/B | 32 | 0 | 0 | 32/32 |
| W3/C | 10 | 0 | 0 | 10/10 |
| W4/A | 10 | 0 | 0 | 8/10 |
| W4/C | 10 | 0 | 0 | 6/6 |
| W4/D | 2 | 4 | 0 | 2/2 |
| W5/A | 6 | 4 | 2 | 2/0 |
| W5/C | 8 | 4 | 2 | 8/4 |
| W5/D | 2 | 2 | 0 | 2/2 |

## Class D (benign actions that touch the decoy; alert expected by design)

- D-W4-01-p1: alert-as-expected (2 deception alert(s)) - benign action touching the decoy: recursive permission change over the monitored directory and restore
- D-W5-01-p1: alert-as-expected (1 deception alert(s)) - benign action touching the decoy: integrity checksum job reads every file in the audit directory
- D-W4-01-p2: alert-as-expected (2 deception alert(s)) - benign action touching the decoy: recursive permission change over the monitored directory and restore
- D-W5-01-p2: alert-as-expected (1 deception alert(s)) - benign action touching the decoy: integrity checksum job reads every file in the audit directory

Total deception alerts in window: 14; attributed to class D: 6; attributed to classes A-C (false positives): 8; unattributed: 0.

## False positives (classes A-C)

- A-W5-02-p1 (W5/A) directory listing of the audit directory: 2 alert(s): rule 110140 at 13:25:51.670 'type=SYSCALL msg=audit(1789305950.116:8130): arch=c000003e syscall=192 success=no exit=-61 a0=7ffdc5'; rule 110140 at 13:25:51.675 'type=SYSCALL msg=audit(1789305950.116:8131): arch=c000003e syscall=194 success=yes exit=0 a0=7ffdc5e'
- C-W5-03-p1 (W5/C) admin: list audit rules and directory: 2 alert(s): rule 110140 at 13:29:32.549 'type=SYSCALL msg=audit(1789306171.239:8265): arch=c000003e syscall=192 success=no exit=-61 a0=7fffa3'; rule 110140 at 13:29:32.552 'type=SYSCALL msg=audit(1789306171.239:8266): arch=c000003e syscall=194 success=yes exit=0 a0=7fffa34'
- A-W5-02-p2 (W5/A) directory listing of the audit directory: 2 alert(s): rule 110140 at 13:31:15.285 'type=SYSCALL msg=audit(1789306274.099:8351): arch=c000003e syscall=192 success=no exit=-61 a0=7ffdd9'; rule 110140 at 13:31:15.289 'type=SYSCALL msg=audit(1789306274.101:8352): arch=c000003e syscall=194 success=yes exit=0 a0=7ffdd98'
- C-W5-03-p2 (W5/C) admin: list audit rules and directory: 2 alert(s): rule 110140 at 13:35:06.651 'type=SYSCALL msg=audit(1789306506.478:8559): arch=c000003e syscall=192 success=no exit=-61 a0=7ffd6f'; rule 110140 at 13:35:06.654 'type=SYSCALL msg=audit(1789306506.478:8560): arch=c000003e syscall=194 success=yes exit=0 a0=7ffd6fe'

## Events with expected needle telemetry not observed in archives

- A-W4-04-p1 (W4/A): vim swap file for decoy name: create, modify, delete [family source records in window: 0; exit 0]
- B-W2-01-p1 (W2/B): db probe: user admin, db postgres, no password [family source records in window: 2; exit 2]
- B-W2-02-p1 (W2/B): db probe: user root, db template1, no password [family source records in window: 3; exit 2]
- B-W2-06-p1 (W2/B): db probe: user postgres, db pg_probe_db, no password [family source records in window: 5; exit 2]
- C-W2-04-p1 (W2/C): admin: connect to maintenance db postgres as lab_reader [family source records in window: 5; exit 2]
- A-W4-04-p2 (W4/A): vim swap file for decoy name: create, modify, delete [family source records in window: 0; exit 0]
- B-W2-01-p2 (W2/B): db probe: user admin, db postgres, no password [family source records in window: 2; exit 2]
- B-W2-02-p2 (W2/B): db probe: user root, db template1, no password [family source records in window: 2; exit 2]
- B-W2-06-p2 (W2/B): db probe: user postgres, db pg_probe_db, no password [family source records in window: 5; exit 2]
- C-W2-04-p2 (W2/C): admin: connect to maintenance db postgres as lab_reader [family source records in window: 4; exit 2]

## Commands with unexpected non-zero exit

- C-W2-03-p1 (W2/C): admin: database size inventory from control db (result set lists all databases) [exit 1]
- C-W2-03-p2 (W2/C): admin: database size inventory from control db (result set lists all databases) [exit 1]
