# 명세: 보안 하드닝 롤(`roles/security`)

태그 `security`, `ssh`, `firewall`, `audit`. 변수는 `baseline_security_*`. `audit.yml`은 감사 규칙, `raw.yml`은 CentOS 6/7 raw 경로다. 감사 감시 키는 `audit-watch-keys.md`가 따로 고정한다.

표의 모든 행은 같은 ID의 태스크 이름과 글자까지 같아야 한다. 표에 없는 ID를 태스크에 쓰거나, 태스크에 없는 ID를 표에 두면 `scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 실패한다.

검증 열은 그 태스크를 어떻게 확인하는지다.

- `unit`: `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다. 검증기가 그 참조를 확인한다.
- `molecule:<시나리오>`: 그 시나리오가 verify를 갖고 이 태스크 파일을 converge로 돌린다. 검증기는 구조만 확인한다. 두 번째 실행 `changed=0`(idempotence)과 시나리오 verify가 결과를 본다.

새 태스크는 같은 변경에서 이 표에 행을 더한다.

| Spec ID | 태스크 이름 | 검증 |
| --- | --- | --- |
| [SEC-001] | Configure SSH hardening parameters | unit |
| [SEC-001-DROPIN] | Remove conflicting sshd_config.d drop-in files | molecule:fast |
| [SEC-002] | Ensure UFW is installed (Debian) | molecule:fast |
| [SEC-003] | Allow incoming TCP ports via UFW (Debian) | molecule:fast |
| [SEC-004] | Enable UFW with default deny incoming (Debian) | molecule:fast |
| [SEC-005] | Ensure firewalld is installed | molecule:fast |
| [SEC-006] | Ensure firewalld is started and enabled | molecule:fast |
| [SEC-006-IFACE] | Bind the physical interface to the interface zone | molecule:fast |
| [SEC-006-MASQ] | Disable masquerade on every zone except external | molecule:fast |
| [SEC-007] | Allow incoming TCP ports | molecule:fast |
| [SEC-007-SERVICES] | Allow standard services in the interface zone | molecule:fast |
| [SEC-007-SSH] | Enable ssh in the source zone | molecule:fast |
| [SEC-009] | Install fail2ban if available | molecule:fast |
| [SEC-010] | Ensure fail2ban is running and enabled (if installed) | molecule:fast |
| [SEC-011] | Configure SELinux (RHEL/Rocky) | molecule:fast |
| [SEC-012] | Deploy the auditd rules | unit |
| [SEC-013] | Ensure auditd is enabled | molecule:audit |
| [SEC-014] | Configure the sudo timestamp timeout and log file | molecule:fast |
| [SEC-015] | Deploy the fail2ban sshd jail | molecule:fast |
| [SEC-016] | Add the monitoring subnets to the dmz zone | molecule:fast |
| [SEC-017] | Add the private subnets to the internal zone | molecule:fast |
| [SEC-018] | Let docker traffic egress through the interface zone (RHEL 9+) | molecule:fast |
| [SEC-019] | Allow source-restricted ingress via UFW (Debian) | molecule:fast |
| [SEC-020] | Allow the ssh source addresses in the source zone | molecule:fast |
| [SEC-020-RICH] | Allow ingress ports from the listed sources | molecule:fast |
| [SEC-022] | Remove conflicting sshd_config.d drop-in files (raw) | molecule:raw |
| [SEC-023] | Read the current sshd_config (raw) | molecule:raw |
| [SEC-024] | Probe the sshd_config hash and mode (raw) | molecule:raw |
| [SEC-025] | Configure SSH hardening parameters via write-temp/validate/move (raw) | unit |
| [SEC-026] | Probe the sudo policy hash and mode (raw) | molecule:raw |
| [SEC-027] | Configure the sudo timestamp timeout and log file via write-temp/validate/move (raw) | unit |
| [SEC-028] | Install fail2ban if available (raw) | molecule:raw |
| [SEC-029] | Check whether fail2ban is installed (raw) | molecule:raw |
| [SEC-030] | Ensure fail2ban is enabled and running (raw) | molecule:raw |
| [SEC-031] | Probe the fail2ban sshd jail hash and mode (raw) | molecule:raw |
| [SEC-032] | Deploy the fail2ban sshd jail via write-temp/validate/move (raw) | molecule:raw |
| [SEC-033] | Check whether auditd is installed (raw) | molecule:raw |
| [SEC-034] | Probe the auditd rules hash and mode (raw) | molecule:raw |
| [SEC-035] | Deploy the auditd rules via write-temp/validate/move (raw) | unit |
| [SEC-036] | Ensure auditd is enabled and running (raw) | molecule:raw |
| [SEC-037] | Probe iptables INPUT rules for the allowed TCP ports (raw) | unit |
| [SEC-038] | Allow incoming TCP ports via iptables (raw) | unit |
| [SEC-039] | Probe iptables INPUT rules for source-restricted ingress (raw) | unit |
| [SEC-040] | Allow source-restricted ingress via iptables (raw) | unit |
| [SEC-041] | Configure SELinux (CentOS 7, raw) | unit |
| [SEC-042] | Ensure firewalld is installed (CentOS 7, raw) | unit |
| [SEC-043] | Ensure firewalld is enabled and running (CentOS 7, raw) | unit |
| [SEC-045] | Disable masquerade on every zone except external (CentOS 7, raw) | unit |
| [SEC-046] | Probe the firewalld permanent rules (CentOS 7, raw) | unit |
| [SEC-047] | Apply the firewalld permanent rules only where they differ (CentOS 7, raw) | unit |
| [SEC-048] | Detect firewalld runtime drift from the rule plan (CentOS 7, raw) | unit |
| [SEC-050] | Build the firewalld rule plan (CentOS 7, raw) | unit |
| [SEC-051] | Apply the firewall unless the host is in firewall_unmanaged | unit |
| [SEC-053] | Create the persistent journal directory and the journald drop-in directory | molecule:fast |
| [SEC-054] | Deploy the journald persistent storage drop-in | unit |
| [SEC-055] | Check which audit watch paths exist | molecule:audit |
| [SEC-056] | Keep only existing audit watch paths | molecule:audit |
| [SEC-070] | Validate the sshd source restriction list | molecule:fast |
| [SEC-071] | Apply the sshd Match Address source restriction block | molecule:fast |
| [SEC-072] | Verify the connecting source is still allowed by sshd -T -C | molecule:fast |
| [SEC-073] | Remove the sshd source restriction block after a failed guard | molecule:fast |
| [SEC-074] | Abort because the sshd source restriction would lock out this connection | molecule:fast |
| [SEC-080] | Look up the systemd-journal group | molecule:fast |
| [SEC-081] | Set the auditd log rotation limits (max_log_file, num_logs) | molecule:audit |
| [SEC-082] | Check whether the audit tools are installed and the kernel audit answers (read-only) | molecule:audit |
| [SEC-083] | Compare the loaded audit rules with the declared rules (read-only) | molecule:audit |
| [SEC-084] | Warn that the changed audit rules were not loaded (audit tools or kernel audit unavailable) | molecule:audit |
| [SEC-085] | Warn that the loaded audit rules could not be read (state unknown) | molecule:audit |
| [SEC-090] | Check which audit watch key paths exist | molecule:audit |
| [SEC-091] | Keep only existing audit watch key paths | molecule:audit |
| [SEC-092] | Probe which audit watch key paths exist (raw) | molecule:raw |
| [SEC-093] | Keep only existing audit watch key paths (raw) | unit |
| [SEC-094] | Probe which audit evidence watch paths exist (raw) | molecule:raw |
| [SEC-095] | Keep only existing evidence watch paths (raw) | unit |
| [SEC-096] | Probe which audit watch paths exist (raw) | molecule:raw |
| [SEC-097] | Keep only existing audit watch paths (raw) | unit |
| [SEC-098] | Warn that the sshd source restriction is not applied on the raw path | molecule:raw |
| [SEC-100] | Check which audit evidence watch paths exist | molecule:audit |
| [SEC-101] | Keep only existing evidence watch paths | molecule:audit |
