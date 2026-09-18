# Wazuh manager VM: snapshot, backup, restore

The manager `wazuh-4-14-dev` (guest `wazuh414-dev`, `192.168.56.21`, Vagrant project `<HOST_USER_HOME>\wazuh414-vagrant`, Wazuh `v4.14.7` revision `rc1`) is existing disposable lab infrastructure. It receives only the generated CDB lists, rules, optional decoders and the `<ruleset>` edit. It never hosts a tested service. Agent 001 (`cyberwarrior`, the Windows host) is out of scope: no script here reads, changes or filters anything except to **exclude** it.

## 1. Before any change: snapshot + file backup

On the host (PowerShell 5.1, from this directory):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1
```

The script:

1. refuses if free space on `C:` is below 10 GB (`-MinFreeGB` to change; design section 17 stop condition);
2. `vagrant halt` (clean power-off) and verifies `VMState="poweroff"`;
3. `VBoxManage snapshot wazuh-4-14-dev take "pre-shadowmatrix-wazuh-benchmark-<UTC yyyyMMddTHHmmssZ>" --description "..."`;
4. `VBoxManage snapshot wazuh-4-14-dev list --details`;
5. `vagrant up`;
6. transcribes everything to `results/calibration/<UTC>/snapshot-<UTC>.log` (`-LogDir` overrides; `results/baseline/` is the read-only pre-change inventory and is refused).

Then, inside the manager, take the file-level backup with SHA-256 hashes. Copy `config/manager/` into the guest once and run it there:

```powershell
cd <HOST_USER_HOME>\wazuh414-vagrant
vagrant upload <HOST_USER_HOME>\Documents\shadowmatrix\wazuh-benchmark\config\manager /home/vagrant/shadowmatrix-manager
vagrant ssh -c "sudo bash /home/vagrant/shadowmatrix-manager/backup-manager-config.sh"
```

Record the printed `BACKUP_DIR=/var/ossec/backup-shadowmatrix/<UTC>` and copy the hashes into `results/baseline/`.

Also confirm and record that `rc1` is intentionally retained (design section 2): `vagrant ssh -c "sudo /var/ossec/bin/wazuh-control info"`.

## 2. Deploy / rollback

```powershell
vagrant upload <deploy-dir> /home/vagrant/shadowmatrix-deploy
vagrant ssh -c "sudo bash /home/vagrant/shadowmatrix-manager/deploy-ruleset.sh /home/vagrant/shadowmatrix-deploy"
vagrant ssh -c "sudo bash /home/vagrant/shadowmatrix-manager/rollback-ruleset.sh /var/ossec/backup-shadowmatrix/<UTC>"
```

Rollback must be exercised once during calibration (design section 13) and its output kept under `results/calibration/<UTC>/`.

## 3. Restore procedure (VirtualBox snapshot)

**Export evidence BEFORE restoring.** A snapshot restore discards everything written on the manager after the snapshot, including `/var/ossec/logs/alerts/alerts.json`, deploy reports and `/var/ossec/backup-shadowmatrix/`. Copy to the host first:

- `results/measured/<runId>/raw-alerts.jsonl`, `export-report.json` (from `experiment/export_alerts.py`)
- `deploy-report-<UTC>/` from the deploy directory
- `/var/ossec/backup-shadowmatrix/<UTC>/` (hashes)
- `environment.json`, `checksums.sha256`

Then:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1 -ListOnly
powershell -NoProfile -ExecutionPolicy Bypass -File .\snapshot-manager.ps1 -Restore pre-shadowmatrix-wazuh-benchmark-<UTC> -IAcknowledgeEvidenceExported
```

The script halts the VM, refuses if it is not powered off, runs `VBoxManage snapshot wazuh-4-14-dev restore <name>`, lists snapshots and brings the VM back with `vagrant up`. The acknowledgement switch exists so that a restore is never a one-liner typed by reflex.

Configuration-only rollback (no VM restore) is `rollback-ruleset.sh` above; prefer it when only the ruleset changed, and reserve the snapshot restore for a full reset between repeated measured runs.

## 4. What is never done here

- No edits to `/var/ossec/etc/shared/**` (centralised agent configuration) or `client.keys`; every script hashes them before and after and aborts on any difference.
- No interaction with agent 001. `experiment/export_alerts.py` filters `agent.name == "cyberwarrior"` out of every export and counts what it excluded.
- No tested services on the manager (LocalStack, PostgreSQL, BIND9, FIM/Auditd targets live on `192.168.56.24`).
