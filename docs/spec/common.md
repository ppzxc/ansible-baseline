# 명세: 기본 OS 롤(`roles/common`)

태그 `common`, `base`. 변수는 `baseline_common_*`. `raw.yml`은 CentOS 6/7 raw 경로다.

표의 모든 행은 같은 ID의 태스크 이름과 글자까지 같아야 한다. 표에 없는 ID를 태스크에 쓰거나, 태스크에 없는 ID를 표에 두면 `scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 실패한다.

검증 열은 그 태스크를 어떻게 확인하는지다.

- `unit`: `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다. 검증기가 그 참조를 확인한다.
- `molecule:<시나리오>`: 그 시나리오가 verify를 갖고 이 태스크 파일을 converge로 돌린다. 검증기는 구조만 확인한다. 두 번째 실행 `changed=0`(idempotence)과 시나리오 verify가 결과를 본다.

새 태스크는 같은 변경에서 이 표에 행을 더한다.

| Spec ID | 태스크 이름 | 검증 |
| --- | --- | --- |
| [COMMON-001] | Set timezone | molecule:fast |
| [COMMON-003] | Install common packages | molecule:fast |
| [COMMON-008] | Configure chrony time servers | molecule:fast |
| [COMMON-009] | Ensure chrony is enabled and running | molecule:fast |
| [COMMON-011] | Apply sysctl kernel tuning | molecule:fast |
| [COMMON-012] | Ensure account primary groups exist | molecule:fast |
| [COMMON-013] | Ensure accounts exist with tier-specific permissions | molecule:fast |
| [COMMON-014] | Configure passwordless sudo for admin accounts | molecule:fast |
| [COMMON-015] | Deploy SSH public keys for accounts | molecule:fast |
| [COMMON-016] | Configure system limits (nofile, nproc) | molecule:fast |
| [COMMON-018] | Deploy shell aliases | molecule:fast |
| [COMMON-019] | Deploy the node environment (/etc/profile.d/98-node-env.sh) | molecule:fast |
| [COMMON-020] | Deploy the node environment (/etc/environment) | molecule:fast |
| [COMMON-021] | Ensure tzdata is installed before the timezone (Debian) | molecule:fast |
| [COMMON-022] | Revoke SSH public keys listed in revoked_keys | molecule:fast |
| [COMMON-023] | Remove the sudo drop-in of removed accounts | molecule:fast |
| [COMMON-024] | Read the current sysctl.conf (raw) | molecule:raw |
| [COMMON-025] | Probe the sysctl.conf hash and mode (raw) | molecule:raw |
| [COMMON-026] | Apply sysctl kernel tuning via write-temp/validate/move (raw) | molecule:raw |
| [COMMON-027] | Ensure account primary groups exist (raw) | molecule:raw |
| [COMMON-028] | Ensure accounts exist with tier-specific permissions (raw) | molecule:raw |
| [COMMON-029] | Probe the sudo drop-in hash and mode (raw) | molecule:raw |
| [COMMON-030] | Configure passwordless sudo via write-temp/validate/move (raw) | molecule:raw |
| [COMMON-031] | Deploy SSH public keys for accounts (raw) | molecule:raw |
| [COMMON-032] | Revoke SSH public keys listed in revoked_keys (raw) | molecule:raw |
| [COMMON-033] | Remove the sudo drop-in of removed accounts (raw) | molecule:raw |
| [COMMON-034] | Probe the limits file hash and mode (raw) | molecule:raw |
| [COMMON-035] | Configure system limits via write-temp/validate/move (raw) | molecule:raw |
| [COMMON-036] | Read the current limits file (raw) | molecule:raw |
| [COMMON-037] | Point the EOL CentOS repositories at the vault (raw) | molecule:raw |
| [COMMON-038] | Install common packages (raw) | molecule:raw |
| [COMMON-040] | Align the live sysctl values with the settings (raw) | molecule:raw |
| [COMMON-041] | Install the ntp package (CentOS 6, raw) | unit |
| [COMMON-042] | Probe the ntp.conf hash and mode (CentOS 6, raw) | unit |
| [COMMON-043] | Configure ntpd time servers via write-temp/validate/move (CentOS 6, raw) | unit |
| [COMMON-044] | Ensure ntpd is enabled and running (CentOS 6, raw) | unit |
| [COMMON-045] | Set the timezone (CentOS 7, raw) | molecule:raw |
| [COMMON-046] | Install the EPEL repository (CentOS 7, raw) | molecule:raw |
| [COMMON-047] | Probe the chrony.conf hash and mode (CentOS 7, raw) | molecule:raw |
| [COMMON-048] | Configure chrony time servers via write-temp/validate/move (CentOS 7, raw) | molecule:raw |
| [COMMON-049] | Ensure chronyd is enabled and running (CentOS 7, raw) | molecule:raw |
| [COMMON-052] | Probe the shell aliases hash and mode (raw) | molecule:raw |
| [COMMON-053] | Deploy shell aliases via write-temp/validate/move (raw) | molecule:raw |
| [COMMON-054] | Probe the node environment drop-in hash and mode (raw) | molecule:raw |
| [COMMON-055] | Deploy the node environment (/etc/profile.d/98-node-env.sh) via write-temp/validate/move (raw) | molecule:raw |
| [COMMON-056] | Probe the /etc/environment hash and mode (raw) | molecule:raw |
| [COMMON-057] | Deploy the node environment (/etc/environment) via write-temp/validate/move (raw) | molecule:raw |
