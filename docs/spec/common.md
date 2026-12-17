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
| [COMMON-060] | Check the OS support matrix and EOL policy | unit |
| [COMMON-061] | Check root filesystem encryption | unit |
| [COMMON-062] | Check UEFI Secure Boot | unit |
| [COMMON-063] | Check required separate partitions | unit |
| [COMMON-064] | Check mount options | unit |
| [COMMON-065] | Check bootloader configuration permissions | unit |
| [COMMON-066] | Apply repository GPG and signature verification policy | unit |
| [COMMON-067] | Remove legacy packages | unit |
| [COMMON-068] | Disable unnecessary services | unit |
| [COMMON-069] | Restrict cron and at access to root | unit |
| [COMMON-070] | Configure automatic security updates (RedHat) | unit |
| [COMMON-071] | Configure automatic security updates (Debian) | unit |
| [COMMON-076] | Apply the kernel module blacklist | unit |
| [COMMON-077] | Restrict core dumps | unit |
| [COMMON-078] | Verify live sysctl values match the declared settings | unit |
| [COMMON-080] | Lock the root account password | unit |
| [COMMON-081] | Lock system account passwords | unit |
| [COMMON-082] | Validate local account security | unit |
| [COMMON-083] | Configure login.defs password and umask policy | unit |
| [COMMON-084] | Configure PAM password quality and history (Debian) | unit |
| [COMMON-085] | Configure PAM faillock (Debian) | unit |
| [COMMON-086] | Enable PAM features with authselect (RedHat) | unit |
| [COMMON-087] | Configure PAM security settings | unit |
| [COMMON-088] | Apply the system umask | unit |
| [COMMON-089] | Set managed home directory permissions | unit |
| [COMMON-090] | Deploy the login banner | unit |
| [COMMON-091] | Enforce the explicit legacy OS exception (raw) | unit |
| [COMMON-092] | Remove legacy packages (raw) | unit |
| [COMMON-093] | Disable unnecessary services (raw) | unit |
| [COMMON-094] | Configure the kernel module blacklist via write-temp/validate/move (raw) | unit |
| [COMMON-095] | Guard root password locking against the current su promotion | unit |
| [COMMON-096] | Guard the password-required sudo policy against current-run lockout | unit |
| [COMMON-097] | Install libpam-pwquality before changing the PAM stack (Debian) | unit |
| [COMMON-098] | Read the PAM authentication stack (Debian) | unit |
| [COMMON-099] | Ensure the faillock preauth and failure steps in common-auth (Debian) | unit |
| [COMMON-100] | Probe the managed core dump limit file (raw) | unit |
| [COMMON-101] | Apply the managed core dump limit (raw) | unit |
| [COMMON-102] | Remove the managed core dump limit when disabled (raw) | unit |
| [COMMON-103] | Guard the raw password-required sudo policy against current-run lockout | unit |

## 설치 체크리스트와 검증 경계

- S01 검사는 `roles/common/tasks/preflight.yml`이 `main.yml` 맨 앞에서 실행하며 호스트 설정을 바꾸지 않는다. 항목과 옵션 대응은 `docs/install-checklist.md`에 있다.
- `baseline_common_install_checks_strict: false`는 실패 항목을 경고로 낮춘다. `baseline_common_allow_legacy_os`는 호스트 옵션으로만 CentOS/RHEL 6·7 raw 경로를 허용한다.
- 컨테이너(`baseline_common_live: false` 또는 container fact)에서는 커널·펌웨어·블록 장치가 필요한 검사를 건너뛴다. 해당 검사는 가짜 fact와 명령 출력으로 단위 시험한다.
- 패치 정책 책임: `baseline_common_security_updates_enabled: true`이면 이 롤이 `dnf-automatic`(RedHat) 또는 `unattended-upgrades`(Debian/Ubuntu)를 설정한다. `false`이면 이 롤은 손대지 않고 외부 패치·재부팅 체계에 맡긴다. 자동 재부팅은 `baseline_common_automatic_reboot`로 켜며, Debian/Ubuntu는 `baseline_common_automatic_reboot_time`을 사용한다.
- Raw 경로 지원 범위: OS 예외 게이트, vault 저장소/EPEL 게이트, 패키지 설치·제거, 비활성 서비스, 병합 sysctl과 라이브 맞춤, limits·코어 덤프 제한, 커널 모듈 블랙리스트, 시간 동기화(ntpd/chrony, NTS는 chrony만 실제 지원), 계정·키·sudo를 지원한다. S01 커널·펌웨어·파티션 검사, 저장소 GPG 정책, 자동 보안 업데이트/재부팅, cron/at 제한, PAM·login.defs·배너·홈 권한 강제는 raw 호스트에서 실행하지 않으며 한계를 `roles/common/tasks/raw.yml`에 명시한다.
- `COMMON-014`/`COMMON-030`은 기본적으로 비밀번호 재인증 sudo(`ALL=(ALL) ALL`)를 쓰고, `baseline_security_sudo_nopasswd_accounts`에 명시한 자동화 계정만 `NOPASSWD:ALL`을 받는다.
