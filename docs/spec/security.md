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
| [SEC-001-DROPIN] | Remove conflicting sshd_config.d drop-in directives | molecule:fast |
| [SEC-002] | Ensure UFW is installed (Debian) | molecule:fast |
| [SEC-003] | Allow incoming TCP ports via UFW (Debian) | molecule:fast |
| [SEC-003-SERVICES] | Allow declared services via UFW (Debian) | unit |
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
| [SEC-022] | Remove conflicting sshd_config.d drop-in directives (raw) | molecule:raw |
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
| [SEC-110] | Validate the host exception registry | unit |
| [SEC-111] | Locate the OpenSCAP compliance audit tool and datastream (read-only) | unit |
| [SEC-112] | Fail when no supported compliance audit tool is available | unit |
| [SEC-113] | Run the read-only OpenSCAP compliance audit | unit |
| [SEC-114] | Build the compliance evidence summary | unit |
| [SEC-115] | Write the compliance evidence on the controller | unit |
| [SEC-116] | Show the compliance summary and expired exceptions | unit |
| [SEC-120] | Check for SUID and SGID files (read-only) | unit |
| [SEC-121] | Check for world-writable files (read-only) | unit |
| [SEC-122] | Inventory file capabilities (read-only) | unit |
| [SEC-123] | Verify package integrity with rpm -Va or debsums (read-only) | unit |
| [SEC-124] | Report integrity inventory findings | unit |
| [SEC-125] | Install AIDE | unit |
| [SEC-126] | Create the AIDE database directory | unit |
| [SEC-127] | Initialize the AIDE baseline database after all baseline changes | unit |
| [SEC-128] | Deploy the AIDE periodic check schedule | unit |
| [SEC-129] | Show the integrity and AIDE summary | unit |
| [SEC-130] | Warn that integrity checks and AIDE are not applied on the raw path | unit |
| [SEC-140] | Validate the sudo policy options | unit |
| [SEC-141] | Find sudoers drop-in files | unit |
| [SEC-142] | Enforce the sudoers file permissions | unit |
| [SEC-143] | Enforce sudoers drop-in permissions | unit |
| [SEC-144] | Check for /etc/pam.d/su (read-only) | unit |
| [SEC-145] | Restrict su to the allowed group with pam_wheel | unit |
| [SEC-146] | Warn that su restriction could not be applied because /etc/pam.d/su is missing | unit |
| [SEC-150] | Find conflicting sshd_config.d drop-in files | unit |
| [SEC-151] | Enforce the sshd_config permissions | unit |
| [SEC-152] | Find SSH host keys | unit |
| [SEC-153] | Enforce SSH host private key permissions | unit |
| [SEC-154] | Enforce SSH host public key permissions | unit |
| [SEC-155] | Read the effective sshd configuration (read-only) | unit |
| [SEC-156] | Verify the effective sshd configuration matches the expected policy | unit |
| [SEC-157] | Read the current system crypto policy (read-only) | unit |
| [SEC-158] | Set the system crypto policy for SSH | unit |
| [SEC-160] | Validate the firewall policy options | unit |
| [SEC-161] | Configure the UFW IPv6 policy (Debian) | unit |
| [SEC-162] | Configure the UFW default outgoing policy (Debian) | unit |
| [SEC-163] | Allow declared outgoing TCP ports via UFW (Debian) | unit |
| [SEC-164] | Configure UFW logging (Debian) | unit |
| [SEC-165] | Read the current UFW added rules (read-only) | unit |
| [SEC-166] | Remove stale UFW allow rules (Debian) | unit |
| [SEC-170] | Configure firewalld denied-packet logging | unit |
| [SEC-171] | Apply firewalld denied-packet logging at runtime | unit |
| [SEC-172] | Set the firewalld zone target | unit |
| [SEC-173] | Read the firewalld permanent zone files (read-only) | unit |
| [SEC-174] | Gather firewalld zone information (read-only) | unit |
| [SEC-175] | Compute stale firewalld rules | unit |
| [SEC-176] | Remove stale firewalld rules | unit |
| [SEC-180] | Validate the MAC policy options | unit |
| [SEC-181] | Check whether the AppArmor kernel interface is available (read-only) | unit |
| [SEC-182] | Warn that AppArmor is unavailable on this kernel | unit |
| [SEC-183] | Ensure the AppArmor package is present | unit |
| [SEC-184] | Ensure the AppArmor service is enabled and running | unit |
| [SEC-185] | Apply the AppArmor profile mode | unit |
| [SEC-186] | Disable the AppArmor service when the mode is disabled | unit |
| [SEC-187] | Verify the AppArmor profiles match the selected mode | unit |
| [SEC-190] | Deploy the rsyslog remote TLS configuration | unit |
| [SEC-191] | Remove the rsyslog remote configuration when disabled | unit |
| [SEC-192] | Validate the rsyslog remote options | unit |
| [SEC-193] | Validate the rsyslog configuration | unit |
| [SEC-194] | Enforce audit and login log file permissions | unit |
| [SEC-195] | Deploy the audit logrotate configuration | unit |
| [SEC-196] | Validate the logrotate configuration | unit |
| [SEC-197] | Verify the logrotate configuration exists and is readable | unit |
| [SEC-198] | Remove the baseline logrotate configuration when disabled | unit |
| [SEC-200] | Install the auditd package (required) | unit |
| [SEC-201] | Check whether /etc/audit/auditd.conf exists (read-only) | unit |
| [SEC-202] | Check whether the audit rules directory exists (read-only) | unit |
| [SEC-203] | Verify required auditd paths exist | unit |
| [SEC-204] | Configure auditd failure and log policy | unit |
| [SEC-205] | Warn that auditd is required but not installed on the raw path (raw) | unit |
| [SEC-206] | Warn that logging hardening options are not applied on the raw path (raw) | unit |
| [SEC-207] | Warn that firewall pruning, policy shell tasks and IPv6 policy are not applied on the raw path (raw) | unit |
| [SEC-208] | Install auditd when required (raw) | unit |
| [SEC-209] | Configure auditd local_events (startup-only) | unit |
| [SEC-210] | Ensure the compliance evidence directory exists on the controller | unit |
| [SEC-211] | Remove the AIDE periodic check schedule when disabled | unit |
| [SEC-212] | Report stale UFW allow rules before removal | unit |
| [SEC-213] | Report stale firewalld rules before removal | unit |
| [SEC-214] | Ensure the rsyslog GnuTLS driver package is installed when TLS is enabled | unit |
| [SEC-215] | Warn that SELinux could not be applied | unit |
| [SEC-216] | Fail when SELinux could not be applied in live mode | unit |
| [SEC-217] | Back up sshd configuration before applying changes | unit |
| [SEC-218] | Restore sshd configuration after a failed SSH policy verification | unit |
| [SEC-219] | Remove the temporary sshd configuration backup | unit |
| [SEC-220] | Warn that the kernel audit rules remain locked after immutable mode is disabled | unit |