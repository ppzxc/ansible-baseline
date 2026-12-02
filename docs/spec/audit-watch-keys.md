# 감사 감시 키 고정 표

`roles/security/templates/audit.rules.j2`가 만드는 감사 규칙의 키 집합과 규칙 모양은 이 표 하나다. 표에 없는 키를 규칙에 넣으면 `tests/test_audit_rules.py`가 실패한다. 표만 고치고 규칙을 안 고쳐도 실패한다.

규칙 모양 표기.

- `watch wa`: `-w <경로> -p wa -k <키>`. 변경(w)과 속성(a)만 본다. 읽기는 감시하지 않는다.
- `watch rwa`: 위와 같되 읽기까지 본다. 시크릿 파일만 쓴다.
- `syscall`: `-a always,exit -F arch=b64|b32 -S ... -F auid>=<UID_MIN> -F auid!=<unset> -k <키>`. 로그인 사용자의 호출만 기록하고 b64와 b32 두 줄이다.

| Spec ID | 키 | 대상 종류 | 규칙 모양 | 대상 |
| --- | --- | --- | --- | --- |
| [AUDIT-001] | `identity` | 파일 | `watch wa` | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/security/opasswd` |
| [AUDIT-002] | `auth_config` | 파일, 디렉터리 | `watch wa` | `/etc/pam.d/`, `/etc/login.defs` |
| [AUDIT-003] | `sudo_config` | 파일, 디렉터리 | `watch wa` | `/etc/sudoers`, `/etc/sudoers.d/` |
| [AUDIT-004] | `sshd_config` | 파일, 디렉터리 | `watch wa` | `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/` |
| [AUDIT-005] | `container_config` | 디렉터리 | `watch wa` | `baseline_security_audit_container_config_paths` |
| [AUDIT-006] | `secret_access` | 파일 | `watch rwa` | `baseline_security_audit_watch_paths`. 기본은 빈 목록이다 |
| [AUDIT-007] | `audit_config` | 디렉터리 | `watch wa` | `baseline_security_audit_config_watch_paths` |
| [AUDIT-008] | `syslog_config` | 파일, 디렉터리 | `watch wa` | `baseline_security_audit_syslog_watch_paths` |
| [AUDIT-009] | `ssh_keys` | 파일 | `watch wa` | root와 키를 배포받는 계정의 `authorized_keys` |
| [AUDIT-010] | `firewall_config` | 디렉터리 | `watch wa` | `baseline_security_audit_firewall_watch_paths` |
| [AUDIT-011] | `var_log_delete` | 호출 | `syscall` | `/var/log` 아래 삭제, 이름 바꾸기, 자르기, 쓰기 열기 |
| [AUDIT-012] | `kernel_module` | 호출 | `syscall` | `init_module`, `finit_module`, `delete_module` |
| [AUDIT-013] | `sudo_logs` | 파일 | `watch wa` | `baseline_security_sudo_log_file` |
| [AUDIT-014] | `evidence_login_records` | 파일 | `watch wa` | `/var/log/wtmp`, `/var/log/btmp`, `/var/run/utmp`, `/var/log/lastlog` |
| [AUDIT-015] | `evidence_time_change` | 파일, 호출 | `watch wa`, `syscall` | `/etc/localtime`, `adjtimex`, `settimeofday`, `clock_settime` |
| [AUDIT-016] | `evidence_privileged_exec` | 호출 | `syscall` | uid나 gid가 바뀌는 `execve` |
| [AUDIT-017] | `evidence_file_delete` | 호출 | `syscall` | `unlink`, `unlinkat`, `rename`, `renameat` |
| [AUDIT-018] | `evidence_mount` | 호출 | `syscall` | `mount` |

`evidence_` 접두어 키는 알림 없이 사후 조사에만 쓴다.

## 규칙 순서

커널은 첫 번째로 맞는 규칙의 키 하나만 기록한다. `/var/log` 아래 파일을 다루는 감시는 `var_log_delete` 뒤에 둔다. 앞에 두면 로그인 사용자가 그 파일을 지울 때 앞 규칙의 키로만 남는다. 그래서 `sudo_logs`와 `evidence_*`는 `var_log_delete` 뒤에 있다. 템플릿 7절과 8절이 이 순서를 지킨다.

## 새 규칙을 더하는 절차

동결이 시작되면 새 감사 규칙은 이 저장소에서만 추가한다. 같은 변경에서 이 표에 행을 더한다. 표 행이 없는 규칙은 테스트가 막는다.

## 출처

이 표는 규칙 키의 출처다. `infra-automation`의 OpenObserve 알림, fixture, Security Regression이 이 표를 출처로 바꾸는 일은 그 저장소의 이슈다. 이 저장소는 그 저장소를 고치지 않는다.

규칙 파일 이름은 `overseer.rules`다. 이 롤이 대체하는 `infra-automation`의 보안 롤이 쓰던 이름과 같다. 다르면 두 파일이 합쳐져 같은 규칙이 중복으로 거부된다.

## 근사로 비교하는 것

적재된 규칙과 선언의 비교(`SEC-083`)는 근사다. watch는 (경로, 권한, 키), 그 밖의 규칙은 (키, arch, syscall 이름)으로 본다. 같은 키·arch·syscall의 줄이 필터만 달라 한쪽만 거부된 경우는 못 잡는다. 기준은 `module_utils/audit_rules.py` 머리말이다.
