# Linux sensor VM (`shadowmatrix-linux-sensor`, 192.168.56.24)

Reproducible definition of the only machine that hosts tested services. Identifiers are fixed by `../../CONTRACT.md` section 2; nothing here touches the Wazuh manager beyond the agent enrolling to it, and nothing touches the Windows host agent.

```
vagrant validate        # static check (no VM created)
vagrant up              # create + provision (box bento/ubuntu-24.04 202510.26.0 is already local)
vagrant provision       # re-run provision.sh; idempotent
vagrant ssh -c "sudo SM_ONLY_SELFCHECK=1 bash /home/vagrant/shadowmatrix-lab/linux-sensor/provision.sh"
vagrant destroy -f
```

`vagrant up` refuses to create the VM if 192.168.56.24 already answers a ping (design section 8 address-conflict check; `SM_SKIP_IP_CONFLICT_CHECK=1` overrides). Set `SM_REQUIRE_AGENT_CONNECTED=0` on the host to provision while the manager is offline (the self-check then warns instead of failing on the agent connection).

## What provision.sh builds

| Item | Where | Notes |
|---|---|---|
| Lab tree | `/opt/shadowmatrix-wazuh-lab/{fim,audit,logs/{proxy,postgres,named},inputs,results,bin}` | decoy/control files created once with synthetic content |
| Wazuh agent | `wazuh-agent=4.14.7-1`, held | fragment `config/agents/linux-agent.conf` inserted between markers in `/var/ossec/etc/ossec.conf`; duplicates of `<location>` refused |
| Auditd | `/etc/audit/rules.d/shadowmatrix.rules` | decoy AND control watched, key `shadowmatrix_read` (intentional) |
| BIND9 | `/etc/bind/named.conf.options`, `named.conf.local`, `db.shadow.test` | port 1053 on 127.0.0.1 + 192.168.56.24 only; query log file channel with `print-time yes`; AppArmor local rule |
| Docker CE | Docker apt repo | version resolved on first run and pinned in `results/docker-ce.pinned-version`; daemon default bind `127.0.0.1` |
| LocalStack + proxy | `containers/localstack-compose.yml` | `127.0.0.1:4566` and `127.0.0.1:18080`; init hook creates both buckets/objects (public-read) |
| PostgreSQL | `containers/postgresql-compose.yml` | `127.0.0.1:15432`; jsonlog to `logs/postgres/`, `log_file_mode=0644`; init creates both databases, table `synthetic_records`, role `lab_reader` (CONNECT + SELECT) |
| Secrets | `inputs/pg-lab-password`, `inputs/pg-lab-reader-password` (0600, uid 70), `inputs/pgpass-lab-reader`, `inputs/lab-env.sh` (0600 root) | random, never printed; `. /opt/shadowmatrix-wazuh-lab/inputs/lab-env.sh` before running trials as root |
| Versions | `results/provision-versions.json` | docker, image digests, bind9, auditd, wazuh-agent, postgres, awscli state |

The final self-check fails provisioning if any listener is outside `127.0.0.1`/`192.168.56.24` (ports 22 and 68/546 are allowed on any interface for Vagrant SSH and DHCP), if the agent is not `connected` within 120 s, if a decoy/control file is missing, or if any service probe fails. Probes use neutral names/paths (`ns1.shadow.test`, `/_localstack/health`, database `postgres`) so provisioning never produces trial-like telemetry.

## S3 client choice

The interactions do not need the AWS CLI: LocalStack does not enforce IAM by default and the objects are public-read, so an unsigned path-style `GET /<bucket>/<key>` through the proxy is a genuine object read, and nginx logs `$uri` as `request_path`. `tools/s3get.py` (installed to `/opt/shadowmatrix-wazuh-lab/bin/`) implements this with the standard library; `curl` works equally (that is what `interactions/families/w1.sh` uses). The Ubuntu `awscli` package is installed only when apt offers it (`INSTALL_AWSCLI=auto|yes|no`) and its state is recorded in `provision-versions.json`.

## Things only calibration can confirm

See the "assumptions" list in the build report: package availability of `wazuh-agent=4.14.7-1`, the exact BIND query-log line shape, whether the logcollector label appears as a decodable field for W2, PostgreSQL jsonlog file naming (`postgresql-*.json`), and LocalStack's handling of anonymous requests (if it returns 403, drop the anonymous path and use signed requests with dummy credentials; the CDB match on `request_path` is unaffected).
