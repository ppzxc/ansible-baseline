# OS 베이스라인 옵션 카탈로그 (실행 순서)

목적: `docs/baseline-categories.md`의 실행 순서 범주 S00~S14에 필요한 옵션을 정의한다.
설정 분기는 **ENV > OpenBao > Inventory > 롤 기본값** 순이다.

---

## 1. 설정 해석 규칙

### 1.1 순위와 OpenBao 문서

```text
ENV (환경 변수, 실행 오버라이드)
  > OpenBao 호스트 문서 (inventory/assets/<host> 의 baseline.options)
  > OpenBao 공통 문서 (inventory/config/common)
  > Inventory 변수 (group_vars / host_vars / extra vars)
  > 롤 기본값 (Git)
```

- 빈 문자열/공백만 있는 문자열은 "값 없음"으로 보고 다음 계층으로 넘어간다.
- **호스트 고정 키(host-bound)** 는 ENV를 읽지 않는다. OpenBao 호스트 문서 > OpenBao 공통 문서 > Inventory > 기본값 순이다.
- **비밀(secret)** 은 ENV와 OpenBao 비밀 문서(`secrets/...`)만 읽는다. Inventory에 비밀 키가 있으면 값을 출력하지 않고 실패한다. 해당 태스크는 `no_log: true`.
- **선택자/구조 값** 은 Inventory와 extra vars에 남긴다(`provision_allowed`, `provision_excluded`, `firewall_unmanaged`, `raw_provisioning_path` 등).
- 구조 값(dict/list) 옵션을 ENV로 줄 때는 JSON 문자열로 준다. 예: `BASELINE_COMMON_SYSCTL_EXTRA_SETTINGS='{"vm.swappiness":10}'`, `BASELINE_COMMON_NTP_SERVERS='["time-a.example.com"]'`. JSON이 아니거나 기대 타입과 다르면 해석 관문이 실패한다. 일반 문자열 옵션은 그대로 문자열로 해석한다.
- OpenBao는 네임스페이스 `infra`, KV v2 마운트 `inventory/`와 `secrets/`다. 새 마운트를 만들지 않는다.
- Git의 롤 기본값에는 운영 방화벽, SSH 상세, IP, 포트, 비밀을 넣지 않는다. 테스트 픽스처 값만 허용한다.
- 키 이름은 롤 변수 이름(`baseline_<롤>_*`)과 같게 쓴다. ENV 이름은 키를 대문자로 쓴 것이다. 예: `baseline_security_ssh_max_auth_tries` → `BASELINE_SECURITY_SSH_MAX_AUTH_TRIES`. 단, 기존 실행 변수 `TARGET_HOSTS`, `BASELINE_APPLY`, `TARGET_REMOVED_USERS`, `VAULT_*`는 기존 이름을 유지한다.

### 1.2 문서 모양 (가짜 값)

```yaml
# OpenBao inventory/config/common (KV v2 value) — 그룹 공통 기본값
baseline_common_timezone: "UTC"
baseline_common_packages: ["chrony", "jq", "sudo"]
baseline_common_ntp_servers: ["time-a.example.com", "time-b.example.com"]
baseline_security_ssh_password_authentication: "no"
baseline_security_selinux_mode: "permissive"

# OpenBao inventory/assets/host-a (KV v2 value) — 호스트 덮어쓰기
baseline:
  enabled: true
  options:
    baseline_common_node:
      short_hostname: "host-a"
      interface: "eth0"
    baseline_security_firewall_allowed_tcp_ports: ["22", "443"]

# OpenBao inventory/operators/<account> — 계정 원본(현재 구조 유지)
#   name, tier, keys, revoked_keys, shell, comment, uid, gid, groups,
#   sudo, docker, principals, state

# OpenBao secrets/assets/<host>/credentials/<name> — 비밀
```

- OpenBao 공통 문서의 키가 기본값이고, 호스트 문서의 `baseline.options`가 같은 키를 덮어쓴다. 비밀 문서는 `secrets/config/common`과 `secrets/assets/<호스트>/baseline`을 읽는다.
- 구현 상태: `playbooks/baseline.yml`이 롤 적용 전에 단일 설정 관문(`ppzxc.baseline.baseline_config`, `plugins/module_utils/settings.py`)을 실행하고 해석된 값을 호스트 사실로 주입한다. 모든 롤 기본값 키는 `plugins/module_utils/settings_<롤>.py`에 E/H/S/I/D/T로 분류되어 있고, `tests/test_settings_gate.py`가 롤 기본값·분류·이 문서 표기의 1:1을 검증한다. `tests/test_config_gate_play.py`와 molecule `fast`가 가짜 OpenBao 공통 문서와 호스트 옵션 덮어쓰기를 확인한다.

### 1.3 표기

| 표기 | 뜻 |
| --- | --- |
| `E` | 일반 키: ENV > OpenBao(host > common) > Inventory > 기본값 |
| `H` | 호스트 고정: ENV 무시, OpenBao(host > common) > Inventory > 기본값 |
| `S` | 비밀: ENV > OpenBao secret만. Inventory에 있으면 실패, `no_log: true` |
| `I` | 선택자/구조 값: Inventory·extra vars(대상 선택은 env > OpenBao `baseline.enabled` > inventory) |
| `D` | 롤 기본값. 운영 값은 OpenBao로 옮기고 Git 기본값은 안전한 정적 값만 둔다 |
| `T` | 테스트/CI 전용 (운영 OpenBao에 두지 않는다) |
| 기존 | 현재 롤 defaults/변수에 이미 존재 |
| 신규 | 이번 표준 재조정에서 추가할 옵션 |

---

## 2. 단계별 옵션

### S00 실행 게이트: 대상·접속·raw 판별

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `target_hosts` | 없음/호스트 이름 목록 | `I` (`TARGET_HOSTS` env > OpenBao `baseline.enabled` > inventory) | 기존 | 그룹/패턴 거부, 쉼표 목록 |
| `baseline_apply` | `false`/`true` | env `BASELINE_APPLY` / extra var | 기존 | target 없이 전체 적용 확인 |
| `target_removed_users` | `[]` | env `TARGET_REMOVED_USERS` / extra var | 기존 | `baseline_common_removed_users`로 합쳐짐 |
| `baseline_enabled` | `false`/`true` | Inventory (OpenBao 없을 때만) | 기존 | OpenBao Asset `baseline.enabled`가 우선 |
| `provision_max_hosts` | `5` | `I` | 기존 | 정수, 양수 |
| `provision_allowed` / `provision_excluded` | 그룹 | `I` | 기존 | 제외가 허용보다 우선, 허용 비면 전부 거부 |
| `raw_provisioning_path` | 없음/`true`/`false` | `I` (host var/extra var) | 기존 | `/etc/redhat-release` 판별보다 우선 |
| `firewall_unmanaged` | 그룹 | `I` | 기존 | 방화벽 태스크 전체 건너뜀 |
| `VAULT_ADDR`/`OPENBAO_URL`, `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | 필수 | ENV only | 기존 | `S`(Secret ID), `no_log` |
| `VAULT_TOKEN`/`OPENBAO_TOKEN`, `VAULT_NAMESPACE` | token 없음, namespace `infra` | ENV only | 기존 | token 대안, namespace 선택 |
| `VAULT_CACERT`, `VAULT_SKIP_VERIFY` | 없음/`false` | ENV only | 기존 | 인증서 검증 예외는 운영 승인 필요 |
| 접속 사실(주소·포트·계정·키·become) | OpenBao 문서 | OpenBao | 기존 | 옵션이 아니라 `inventory/assets/<host>`, `endpoints`, `secrets/...`에서 해석 |

### S01 설치 시점 기준선: OS 매트릭스·부팅·파일시스템·암호화

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_common_os_support_matrix` | 표준 매트릭스 예: RedHat 9/10, Ubuntu 22.04/24.04, Debian 12/13 | `D` | 신규 | 지원 밖 OS는 실패/경고 |
| `baseline_common_allow_legacy_os` | `false` | `H` | 신규 | CentOS 6/7 EOL 예외(호스트별) |
| `baseline_common_install_checks_strict` | `true` | `E` | 신규 | false면 경고만, true면 assert 실패 |
| `baseline_common_require_encrypted_root` | `true` | `E` | 신규 | LUKS/TPM 루트 암호화 설치 검증 |
| `baseline_common_require_secure_boot` | `true` | `E` | 신규 | UEFI Secure Boot 상태 검증(정책 결정) |
| `baseline_common_required_partitions` | `["/", "/var", "/var/log", "/var/log/audit", "/home"]` | `E` | 신규 | 별도 파티션 존재 검증(가상/클라우드 예외는 호스트 옵션) |
| `baseline_common_mount_options` | `{"/tmp": "nodev,nosuid,noexec", "/var/tmp": "nodev,nosuid,noexec", "/dev/shm": "nodev,nosuid,noexec", "/home": "nodev,nosuid"}` | `E` | 신규 | fstab/활성 마운트 대조 |
| `baseline_common_bootloader_require_config_mode` | `"0400"` | `E` | 신규 | `/boot/grub/grub.cfg`/`grub2` 권한 검증 |

### S02 저장소·패키지·OS 패치·공급망

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_common_packages` | 현재 목록(wget, git, vim, ripgrep, bat, net-tools, chrony, jq, ca-certificates, tar, gzip, sudo) | `E` | 기존 | OpenBao 공통 문서에서 운영 값 관리. ripgrep(`rg`)·bat은 Rocky/RHEL에서 EPEL 저장소 필요 |
| `baseline_common_package_state` | `present`/`latest` | `E` | 신규 | provision 재현성 vs 패치 정책 분리 |
| `baseline_common_repo_gpgcheck` | `true` | `E` | 신규 | 저장소 메타데이터 서명 검증 강제 |
| `baseline_common_security_updates_enabled` | `true` | `E` | 신규 | unattended-upgrades/dnf-automatic 또는 패치 핸드오프 |
| `baseline_common_automatic_reboot` | `false` | `E` | 신규 | 자동 재부팅 정책(정책 결정) |
| `baseline_common_automatic_reboot_time` | `"03:00"` | `E` | 신규 | Debian/Ubuntu 등 |
| `baseline_common_removed_packages` | `["xinetd", "inetd", "tftp-server", "ypserv"]` | `E` | 신규 | 레거시·취약 패키지 제거(역할별 조정) |
| `baseline_common_disabled_services` | `[]` | `E` | 신규 | 불필요 서비스 목록(역할별 정책, 예: cups, avahi) |
| `baseline_common_epel_enabled` | `true` | `E` | 신규 | CentOS 7 raw EPEL 설치 제어 |

### S03 시간·로캘·호스트 기본

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_common_timezone` | `Asia/Seoul` (운영은 OpenBao 값 권장) | `E` | 기존 | |
| `baseline_common_ntp_pools` | `["kr.pool.ntp.org"]` | `E` | 기존 | 운영은 내부 NTP로 대체 |
| `baseline_common_ntp_servers` | `["time.kriss.re.kr", "time2.kriss.re.kr", "time.cloudflare.com"]` | `E` | 기존 | 운영은 내부/신뢰 시간원 |
| `baseline_common_ntp_nts_enabled` | `false` | `E` | 신규 | chrony NTS 인증 사용(정책 결정) |
| `baseline_common_node` | `{}` | `H` | 기존 | short_hostname, external/internal/wildcard hostname, internal_subdomain, primary_ipv4, interface, gateway, env, idc, role, ssh_port |
| `baseline_common_custom_environment` | `{}` | `H` | 기존 | `/etc/environment`, node-env에 추가 |
| `baseline_common_aliases` | 현재 docker/firewall 별칭 목록 | `E` | 기존 | 조직 셸 규약 |

### S04 커널·프로세스·리소스 한도

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_common_disable_ipv6` | `false` | `E` | 기존 | firewall/audit 정책과 일관되게 |
| `baseline_common_sysctl_settings` | 현재 성능 튜닝 dict | `E` | 기존 | 성능성 값 |
| `baseline_common_sysctl_hardening_settings` | 표준 보안 sysctl dict(새 기본값: `rp_filter`, `accept_redirects=0`, `send_redirects=0`, `accept_source_route=0`, `tcp_syncookies=1`, `log_martians=1`, `icmp_echo_ignore_broadcasts=1`, `dmesg_restrict=1`, `kptr_restrict=2`, `kexec_load_disabled=1`, `yama.ptrace_scope=1`, `unprivileged_bpf_disabled=1`, `perf_event_paranoid=2`, `suid_dumpable=0`, `protected_fifos=1`, `protected_regular=1`, `mmap_min_addr=65536` 등) | `E` | 신규 | 성능 튜닝과 분리, 적용 후 라이브 값 검증 |
| `baseline_common_sysctl_ipv6_settings` | 현재 IPv6 비활성 dict | `E` | 기존 | `disable_ipv6`일 때만 적용 |
| `baseline_common_sysctl_extra_settings` | `{}` | `E` | 기존 | 호스트 예외(예: 컨테이너 호스트 `net.ipv4.ip_forward=1`) |
| `baseline_common_kernel_modules_blacklist` | `["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "udf"]` | `E` | 신규 | `squashfs`는 Ubuntu snap 등 사용 여부 확인 후 호스트 조정 |
| `baseline_common_disable_core_dumps` | `true` | `E` | 신규 | `fs.suid_dumpable=0` + `* hard core 0` |
| `baseline_common_limit_nofile` | `65535` | `E` | 기존 | |
| `baseline_common_limit_nproc` | `65535` | `E` | 기존 | |
| `baseline_common_live` | `true` | `T` | 기존 | 컨테이너 테스트에서 false |

### S05 계정·그룹·SSH 키·인증(PAM)·sudo

#### 계정 원본(OpenBao `inventory/operators/<account>` + Asset `access`)

| 항목 | 값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `name` | 계정 이름 | OpenBao operators | 기존 | 필수 |
| `tier` | `admin`/`operator`/`user` | OpenBao operators | 기존 | admin은 관리자 성격 |
| `keys` / `revoked_keys` | SSH 공개키 목록 | OpenBao operators (공개키, 비밀 아님) | 기존 | 배포·철회 |
| `shell` | `/bin/bash` 등 | OpenBao operators | 기존 | 시스템 계정은 nologin |
| `comment` / `uid` / `gid` / `groups` | 선택 | OpenBao operators | 기존 | |
| `sudo` / `docker` | bool | OpenBao operators | 기존 | 최소 권한 기본값은 false |
| `principals` | 목록 | OpenBao operators | 기존 | 없으면 `baseline_access_security_allowed_principals` |
| `state` | `present`/`absent` | OpenBao operators | 기존 | `target_removed_users`가 absent 항목을 추가 |
| `baseline_common_accounts` | 파생 목록 | `I` (OpenBao operators/Asset 파생) | 기존 | 롤 변수로 주입, 직접 Inventory에 두지 않음 |
| `baseline_common_removed_users` | `[]` | `I` (ENV `TARGET_REMOVED_USERS` / extra var) | 기존 | 삭제 계정은 sudo drop-in도 제거 |
| `baseline_common_lock_root_account` | `true` | `E` | 신규 | root 비밀번호 잠금 검증·적용 |
| `baseline_common_lock_system_accounts` | `true` | `E` | 신규 | UID<1000 시스템 계정 잠금 검증·적용 |
| `baseline_common_umask` | `"027"` | `E` | 신규 | login.defs/profile |
| `baseline_common_home_mode` | `"0700"` | `E` | 신규 | 관리 계정 홈 디렉터리 권한 |
| `baseline_common_banner_enabled` | `true` | `E` | 신규 | `/etc/issue`, `/etc/issue.net` |
| `baseline_common_banner_text` | 표준 경고 문구 | `E` | 신규 | 운영 문구는 OpenBao로 관리 |
| `baseline_common_pam_password_min_length` | `14` | `E` | 신규 | 정책 결정(STIG는 15) |
| `baseline_common_pam_password_min_class` | `3` | `E` | 신규 | 대문자/소문자/숫자/기호 조합 |
| `baseline_common_pam_password_remember` | `5` | `E` | 신규 | 비밀번호 이력 |
| `baseline_common_pam_password_max_days` | `365` | `E` | 신규 | 정책 결정(90~365) |
| `baseline_common_pam_password_min_days` | `1` | `E` | 신규 | |
| `baseline_common_pam_password_warn_days` | `7` | `E` | 신규 | |
| `baseline_common_pam_password_hash` | `sha512`/`yescrypt` | `E` | 신규 | 배포판 지원 확인 |
| `baseline_common_pam_faillock_deny` | `5` | `E` | 신규 | 로컬/SSH 공통 잠금 |
| `baseline_common_pam_faillock_unlock_time` | `900` | `E` | 신규 | 초 |
| `baseline_common_pam_faillock_fail_interval` | `900` | `E` | 신규 | 초 |

#### 인증(PAM)·권한 상승 옵션

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_umask` | `"027"` | `E` | 신규 | login.defs/profile |
| `baseline_security_lock_root_account` | `true` | `E` | 신규 | root 비밀번호 잠금(로컬 콘솔 포함) |
| `baseline_security_lock_system_accounts` | `true` | `E` | 신규 | UID<1000 시스템 계정 nologin/잠금 검증 |
| `baseline_security_pam_password_min_length` | `14` | `E` | 신규 | 정책 결정(STIG는 15) |
| `baseline_security_pam_password_min_class` | `3` | `E` | 신규 | 대문자/소문자/숫자/기호 조합 |
| `baseline_security_pam_password_remember` | `5` | `E` | 신규 | 비밀번호 이력 |
| `baseline_security_pam_password_max_days` | `365` | `E` | 신규 | 정책 결정(90~365) |
| `baseline_security_pam_password_min_days` | `1` | `E` | 신규 | |
| `baseline_security_pam_password_warn_days` | `7` | `E` | 신규 | |
| `baseline_security_pam_password_hash` | `sha512`/`yescrypt` | `E` | 신규 | 배포판 지원 확인 |
| `baseline_security_pam_faillock_deny` | `5` | `E` | 신규 | 로컬/SSH 공통 잠금 |
| `baseline_security_pam_faillock_unlock_time` | `900` | `E` | 신규 | 초 |
| `baseline_security_pam_faillock_fail_interval` | `900` | `E` | 신규 | 초 |
| `baseline_security_banner_enabled` | `true` | `E` | 신규 | `/etc/issue`, `/etc/issue.net`, sshd Banner |
| `baseline_security_banner_text` | 표준 경고 문구 | `E` | 신규 | 운영 문구는 OpenBao로 관리 |
| `baseline_security_home_mode` | `"0700"` 또는 `"0750"` | `E` | 신규 | 홈 디렉터리 권한 |
| `baseline_security_sudo_require_password` | `true` | `E` | 신규 | 관리자 `NOPASSWD:ALL` 제거(자동화 계정은 예외) |
| `baseline_security_sudo_nopasswd_accounts` | `[]` | `H` | 신규 | 자동화 계정만 명시 |
| `baseline_security_sudo_use_pty` | `true` | `E` | 신규 | sudoers Defaults |
| `baseline_security_sudo_log_input` | `false` | `E` | 신규 | 정책 결정(입력 로깅) |
| `baseline_security_sudo_log_output` | `false` | `E` | 신규 | 정책 결정(출력 로깅) |
| `baseline_security_sudo_passwd_tries` | `3` | `E` | 신규 | |
| `baseline_security_sudo_restrict_su` | `true` | `E` | 신규 | `pam_wheel` 등으로 su 제한 |
| `baseline_security_sudo_su_group` | `""` (배포판 기본 wheel/sudo) | `E` | 신규 | 허용 그룹 |
| `baseline_security_sudo_timestamp_timeout` | `15` | `E` | 기존 | 분 |
| `baseline_security_sudo_log_file` | `/var/log/sudo.log` | `E` | 기존 | |

### S06 컨테이너 호스트(Docker)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_docker_engine_live` | `true` | `T` | 기존 | 테스트에서 dockerd 미기동 |
| `baseline_docker_engine_log_driver` | `json-file` | `E` | 기존 | |
| `baseline_docker_engine_log_max_size` | `"50m"` | `E` | 기존 | |
| `baseline_docker_engine_log_max_file` | `"3"` | `E` | 기존 | |
| `baseline_docker_engine_log_labels` | 현재 compose/OCI 라벨 목록 | `E` | 기존 | |
| `baseline_docker_engine_live_restore` | `true` | `E` | 기존 | |
| `baseline_docker_engine_metrics_enabled` | `true` (표준 기본은 `false` 검토) | `E` | 기존 | 메트릭 필요 여부 정책 |
| `baseline_docker_engine_metrics_address` | `127.0.0.1:9323` | `H` | 기존 | 루프백 바인딩 |
| `baseline_docker_engine_userland_proxy` | `false` | `E` | 기존 | |
| `baseline_docker_engine_iptables` | `true` | `E` | 기존 | |
| `baseline_docker_engine_experimental` | `false` | `E` | 신규 | 현재 하드코딩된 `"experimental": true` 대체 |
| `baseline_docker_engine_icc` | `false` | `E` | 신규 | 컨테이너 간 통신 차단 |
| `baseline_docker_engine_no_new_privileges` | `true` | `E` | 신규 | 데몬 기본 no-new-privileges |
| `baseline_docker_engine_userns_remap` | `""` | `H` | 신규 | 예: `default` 또는 `user:group`, 정책 결정 |
| `baseline_docker_engine_selinux_enabled` | RedHat 계열 `true`, Debian 계열 `false` (조건부 기본값) | `E` | 신규 | `selinux-enabled` 렌더링, 호스트 옵션으로 조정 |
| `baseline_docker_engine_seccomp_profile` | `""` (기본 프로파일) | `E` | 신규 | |
| `baseline_docker_engine_storage_driver` | `overlay2` | `E` | 신규 | |
| `baseline_docker_engine_default_ulimits` | `[]` | `E` | 신규 | 예: nofile/nproc |
| `baseline_docker_engine_gpg_fingerprint` | `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` (Docker 공식 공개 지문) | `E` | 신규 | Debian/Ubuntu 키 지문 검증, 다르면 실패, 비밀 아님 |
| `baseline_docker_engine_package_version` | `""` (배포판 최신 정책) | `E` | 신규 | 버전 고정/패치 정책 |
| `baseline_docker_engine_rootless` | `false` | `E` | 신규 | 정책 결정 |
| `baseline_docker_engine_daemon_json_extra` | `{}` | `E` | 신규 | 추가 daemon.json 병합 |
| `baseline_docker_engine_require_explicit_docker_access` | `true` | `E` | 신규 | tier가 admin/operator라는 이유만으로 `docker` 그룹에 넣지 않고 명시 계정만 허용 |
| `baseline_docker_engine_socket_mode` | `"0660"` | `E` | 신규 | Docker socket 권한 강제 |
| `baseline_docker_engine_socket_group` | `docker` | `D` | 신규 | socket 소유 그룹 |
| `baseline_docker_engine_audit_group_members` | `true` | `E` | 신규 | `docker`/`dockermgmt` 그룹 구성원을 감사·보고 |
| `baseline_docker_engine_prune_undeclared_docker_members` | `false` | `E` | 신규 | 미선언 `docker` 그룹 구성원 제거 여부(기본은 보고, 정책 결정) |
| `baseline_docker_engine_dockersvc_in_docker_group` | `false` | `E` | 신규 | `dockersvc`의 `docker` 그룹 가입 여부 재검토 |
| `baseline_security_audit_container_config_paths` | `["/etc/docker/"]` | `E` | 기존 | Docker 감사 대상에 `/var/lib/docker`, `/run/docker.sock`, containerd 설정 등을 추가·조정 |
| `baseline_docker_engine_mgmt_group` | `dockermgmt` | `D` | 기존 | 조직 표준 |
| `baseline_docker_engine_mgmt_gid` | `2000` | `D` | 기존 | 조직 표준 |
| `baseline_docker_engine_svc_user` | `dockersvc` | `D` | 기존 | 조직 표준 |
| `baseline_docker_engine_svc_uid` | `2000` | `D` | 기존 | 조직 표준 |
| `baseline_docker_engine_fhs_directories` | `/opt/services`, `/data`, `/backup` | `E` | 기존 | 조직 ADR-0002 |

### S07 SSH 서버 하드닝·출발지 제한

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_ssh_port` | `ansible_port`/`22` | `H` | 기존 | 호스트 포트 |
| `baseline_security_ssh_permit_root_login` | `no` | `E` | 기존 | |
| `baseline_security_ssh_password_authentication` | `yes` → **`no`** | `E` | 기존/기본값 변경 | 정책 결정, 예외 호스트만 yes |
| `baseline_security_ssh_pubkey_authentication` | `yes` | `E` | 기존 | |
| `baseline_security_ssh_max_auth_tries` | `3` | `E` | 기존 | |
| `baseline_security_ssh_client_alive_interval` | `300` | `E` | 기존 | |
| `baseline_security_ssh_client_alive_count_max` | `2` | `E` | 기존 | |
| `baseline_security_ssh_permit_empty_passwords` | `no` | `E` | 신규 | |
| `baseline_security_ssh_kbd_interactive_authentication` | `no` | `E` | 신규 | PAM 우회 차단 |
| `baseline_security_ssh_use_pam` | `yes` | `E` | 신규 | |
| `baseline_security_ssh_x11_forwarding` | `no` | `E` | 신규 | |
| `baseline_security_ssh_allow_agent_forwarding` | `no` | `E` | 신규 | |
| `baseline_security_ssh_allow_tcp_forwarding` | `no` | `E` | 신규 | 정책 결정(필요 시 제한) |
| `baseline_security_ssh_permit_tunnel` | `no` | `E` | 신규 | |
| `baseline_security_ssh_gateway_ports` | `no` | `E` | 신규 | |
| `baseline_security_ssh_permit_user_environment` | `no` | `E` | 신규 | |
| `baseline_security_ssh_login_grace_time` | `60` | `E` | 신규 | |
| `baseline_security_ssh_max_startups` | `"10:30:60"` | `E` | 신규 | |
| `baseline_security_ssh_max_sessions` | `10` | `E` | 신규 | |
| `baseline_security_ssh_log_level` | `VERBOSE` | `E` | 신규 | |
| `baseline_security_ssh_banner` | `/etc/issue.net` | `E` | 신규 | S05 `banner_enabled`와 연동 |
| `baseline_security_ssh_allow_groups` | `[]` | `H` | 신규 | 비면 제한 없음(정책 결정) |
| `baseline_security_ssh_crypto_policy` | `DEFAULT:NO-SHA1` (RHEL) | `E` | 신규 | RHEL crypto-policies |
| `baseline_security_ssh_ciphers` | `""` | `E` | 신규 | 비우면 배포판 기본, 명시 시 표준 목록 |
| `baseline_security_ssh_macs` | `""` | `E` | 신규 | |
| `baseline_security_ssh_kex_algorithms` | `""` | `E` | 신규 | |
| `baseline_security_ssh_host_key_algorithms` | `""` | `E` | 신규 | |
| `baseline_security_ssh_pubkey_accepted_algorithms` | `""` | `E` | 신규 | |
| `baseline_security_ssh_config_mode` | `"0600"` | `E` | 신규 | sshd_config/호스트 키 권한 |
| `baseline_security_ssh_remove_conflicting_dropins` | `true` | `E` | 신규 | sshd_config.d 전체 관리 |
| `baseline_security_ssh_allowed_source_ips` | `[]` | `H` | 기존 | 방화벽 출발지 제한 |
| `baseline_security_ssh_source_allowed` | `[]` | `H` | 기존 | sshd Match Address 출발지 |
| `baseline_security_ssh_source_guard_addr` | `ansible_env.SSH_CONNECTION` 첫 주소 | `H` | 기존 | 파생 값, lockout 가드 |
| `baseline_security_fail2ban_*` | S09 참조 | | 기존 | fail2ban 연동 |

### S08 호스트 방화벽·네트워크 접근 제어

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_firewall_managed` | `firewall_unmanaged` 그룹 부재 시 true | `I` (그룹 파생) | 기존 | 그룹으로만 제어 |
| `baseline_security_firewall_interface_zone` | `public` | `H` | 기존 | |
| `baseline_security_firewall_source_zone` | `work` | `H` | 기존 | |
| `baseline_security_firewall_interface` | 기본 IPv4 인터페이스/`bond0` | `H` | 기존 | |
| `baseline_security_firewall_drop_unbind_interfaces` | `["bond0","eno1","eno2"]` | `H` | 기존 | |
| `baseline_security_firewall_allowed_tcp_ports` | `["{{ ssh_port }}"]` | `H` | 기존 | 선언 목록과 양방향 reconcile |
| `baseline_security_firewall_allowed_services` | `[]` | `H` | 기존 | |
| `baseline_security_firewall_internal_subnets` | `[]` | `H` | 기존 | |
| `baseline_security_firewall_internal_ports` | `[]` | `H` | 기존 | |
| `baseline_security_firewall_dmz_ports` | `[]` | `H` | 기존 | |
| `baseline_security_firewall_monitoring_subnets` | `[]` | `H` | 기존 | |
| `baseline_security_firewall_stale_source_ips` | `ssh_allowed_source_ips` | `H` | 기존 | 오래된 출발지 정리 |
| `baseline_security_firewall_ingress_rules` | `[]` | `H` | 기존 | `{port, proto, sources}` |
| `baseline_security_admin_subnets` | `[]` | `H` | 기존 | fail2ban ignoreip |
| `baseline_security_firewall_prune_stale` | `true` | `E` | 신규 | 변수에서 뺀 허용 포트·서비스 회수 |
| `baseline_security_firewall_zone_target` | `DROP`/`REJECT` | `E` | 신규 | firewalld 존 기본 target 검증 |
| `baseline_security_firewall_logging` | `low`/`medium`/`high`/`off` | `E` | 신규 | UFW 로깅 |
| `baseline_security_firewall_log_denied` | `true` | `E` | 신규 | firewalld log-denied |
| `baseline_security_firewall_ipv6_enabled` | `true` | `E` | 신규 | IPv6 방화벽 정책 |
| `baseline_security_firewall_default_outgoing` | `allow`/`deny` | `E` | 신규 | UFW 기본 outgoing(정책 결정) |
| `baseline_security_firewall_allowed_outgoing_tcp_ports` | `[]` | `H` | 신규 | outgoing deny 시 허용 목록 |

### S09 침입 차단(fail2ban)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_live` | `true` | `T` | 기존 | 컨테이너 테스트에서 데몬 시작·커널 반영을 끈다 |
| `baseline_security_fail2ban_required` | `true` | `E` | 신규 | false면 기존 설치-if-available 동작 |
| `baseline_security_fail2ban_bantime` | `1h` | `E` | 기존 | |
| `baseline_security_fail2ban_findtime` | `10m` | `E` | 기존 | |
| `baseline_security_fail2ban_maxretry` | `5` | `E` | 기존 | |
| `baseline_security_fail2ban_banaction` | `""` (배포판 기본) | `E` | 기존 | 예: dummy는 운영자 명시 |
| `baseline_security_admin_subnets` | `[]` | `H` | 기존 | ignoreip |
| `baseline_security_fail2ban_backend` | `""` (auto) | `E` | 신규 | journald/rsyslog 환경 조정 |
| `baseline_security_fail2ban_logpath` | `""` (auto) | `E` | 신규 | |

### S10 MAC(SELinux/AppArmor)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_selinux_mode` | **`permissive` 유지** (`enforcing` 선택 옵션) | `H` | 기존 | 조직 정책으로 기본 permissive 유지. enforcing은 호스트·역할 옵션으로 선택, 환경변수 무시. 기본 permissive는 표준 이탈로 잠금표·예외/정책 기록에 남긴다 |
| `baseline_security_selinux_policy` | `targeted` | `E` | 기존 | |
| `baseline_security_apparmor_mode` | `enforce`/`complain`/`disabled` | `H` | 신규 | Debian/Ubuntu |

### S11 로깅(journald·rsyslog·로그 권한)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_journald_storage` | `persistent` | `E` | 기존 | |
| `baseline_security_journald_system_max_use` | `"1G"` | `E` | 신규 | 보존 한도 정책 |
| `baseline_security_journald_max_retention_sec` | `"30day"` | `E` | 신규 | 보존 기간 정책 |
| `baseline_security_journald_forward_to_syslog` | `true` | `E` | 신규 | rsyslog 연계 |
| `baseline_security_rsyslog_remote_enabled` | `false` | `E` | 신규 | 중앙 수집 여부 |
| `baseline_security_rsyslog_remote_address` | `""` | `E` | 신규 | 중앙 로그 서버 |
| `baseline_security_rsyslog_remote_port` | `6514` | `E` | 신규 | TLS 기본 포트 |
| `baseline_security_rsyslog_remote_tls` | `true` | `E` | 신규 | 평문 전송 금지 |
| `baseline_security_rsyslog_remote_ca_cert` | `""` | `E` | 신규 | CA 경로 |
| `baseline_security_rsyslog_remote_client_cert` | `""` | `E` | 신규 | mTLS 필요 시 |
| `baseline_security_rsyslog_remote_client_key` | `""` | `S` | 신규 | 키는 OpenBao secret/ENV만 |
| `baseline_security_log_file_permissions_enforce` | `true` | `E` | 신규 | `/var/log/audit`, 감사 로그, wtmp/btmp/lastlog 등 |
| `baseline_security_logrotate_enabled` | `true` | `E` | 신규 | 로테이션 검증/설정 |

### S12 감사(auditd)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_auditd_required` | `true` | `E` | 신규 | 패키지 설치·서비스 필수, 조용한 skip 제거 |
| `baseline_security_audit_watch_paths` | `[]` | `E` | 기존 | `secret_access` 감시 경로 |
| `baseline_security_audit_container_config_paths` | `["/etc/docker/"]` | `E` | 기존 | |
| `baseline_security_audit_config_watch_paths` | `["/etc/audit/"]` | `E` | 기존 | |
| `baseline_security_audit_syslog_watch_paths` | `["/etc/rsyslog.conf", "/etc/rsyslog.d/"]` | `E` | 기존 | |
| `baseline_security_audit_firewall_watch_paths` | `["/etc/firewalld/"]` | `E` | 기존 | |
| `baseline_security_audit_ssh_key_accounts` | 파생(키 배포 계정) | `E` (파생) | 기존 | 명시 시 기본 대체 |
| `baseline_security_audit_watch_key_paths` | 파생 dict | `D`(파생) | 기존 | 키별 후보 경로 |
| `baseline_security_audit_evidence_watch_paths` | 현재 wtmp/btmp/utmp/lastlog/localtime | `E` | 기존 | |
| `baseline_security_audit_login_uid_min` | `1000` | `E` | 기존 | |
| `baseline_security_audit_auid_unset` | `"4294967295"` | `E` | 기존 | |
| `baseline_security_audit_max_log_file` | `50` | `E` | 기존 | MB |
| `baseline_security_audit_num_logs` | `10` | `E` | 기존 | |
| `baseline_security_audit_rules_dir` | `/etc/audit/rules.d` | `D` | 기존 | |
| `baseline_security_audit_rules_file` | `{{ rules_dir }}/overseer.rules` | `D`(파생) | 기존 | 고정 표 계약 |
| `baseline_security_audit_space_left_action` | `syslog` | `E` | 신규 | `auditd.conf` |
| `baseline_security_audit_admin_space_left_action` | `halt` | `E` | 신규 | 정책 결정(`single`/`halt`) |
| `baseline_security_audit_max_log_file_action` | `rotate` | `E` | 신규 | |
| `baseline_security_audit_disk_full_action` | `halt` | `E` | 신규 | 정책 결정 |
| `baseline_security_audit_disk_error_action` | `syslog` | `E` | 신규 | 정책 결정 |
| `baseline_security_audit_flush` | `incremental_async` | `E` | 신규 | |
| `baseline_security_audit_freq` | `50` | `E` | 신규 | |
| `baseline_security_audit_local_events` | `yes` | `E` | 신규 | |
| `baseline_security_audit_log_format` | `RAW`/`ENRICHED` | `E` | 신규 | |
| `baseline_security_audit_immutable` | `false` → 정책에 따라 `true` | `E` | 신규 | `-e 2`, 적용 후 재부팅 필요 |

### S13 접근 제어(SSH CA·principals·Boundary)

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_access_security_host_key_verification` | `known_hosts` | `H` | 신규 | `known_hosts`/`ssh_ca`/`bootstrap_unverified`, 기본은 엄격 검증 |
| `baseline_access_security_known_hosts` | `""` | `H` | 신규 | 호스트 공개키 또는 `@cert-authority` known_hosts 내용 |
| `baseline_access_security_bootstrap_allow_unverified_host_key` | `false` | `H` | 신규 | 부트스트랩 미검증 명시적 예외 |
| `baseline_access_security_enabled` | `true` | `E` | 기존 | |
| `baseline_access_security_ssh_ca_enabled` | `true` | `E` | 기존 | CentOS 6는 경고 후 미적용 |
| `baseline_access_security_ssh_ca_public_key` | `""` | `E` (OpenBao 필수) | 기존 | 공개키, 비밀 아님 |
| `baseline_access_security_ssh_ca_path` | `/etc/ssh/trusted-user-ca-keys.pem` | `E` | 기존 | |
| `baseline_access_security_principals_dir` | `/etc/ssh/auth_principals` | `E` | 기존 | |
| `baseline_access_security_allowed_principals` | `["admin"]` | `E` | 기존 | 계정 `principals` 없을 때 기본값(범위 정책 필요) |
| `baseline_access_security_boundary_enabled` | `true` | `E` | 기존 | |
| `baseline_access_security_boundary_metadata_path` | `/etc/boundary/node-metadata.json` | `E` | 기존 | |
| `baseline_access_security_boundary_target_type` | `ssh` | `E` | 기존 | |
| `baseline_access_security_boundary_target_port` | `ansible_port`/`22` | `H` | 기존 | |
| `baseline_access_security_boundary_worker_tags` | `[]` | `H` | 기존 | 호스트별 태그는 OpenBao 호스트 문서 |

### S14 마무리 검증·무결성·표준 감사

| 옵션 | 기본값/허용값 | 해석 | 상태 | 메모 |
| --- | --- | --- | --- | --- |
| `baseline_security_integrity_check_enabled` | `true` | `E` | 신규 | SUID/SGID·세계 쓰기 가능·capability·패키지 무결성 인벤토리 |
| `baseline_security_aide_enabled` | `true` | `E` | 신규 | AIDE 설치·초기 DB·정기 점검 |
| `baseline_security_aide_schedule` | `daily` | `E` | 신규 | systemd timer/스케줄 |
| `baseline_security_compliance_profile` | `cis_server_l1` | `E` | 신규 | RHEL/Rocky=`cis_server_l1`, Ubuntu는 USG 프로파일 매핑 |
| `baseline_security_compliance_scan_enabled` | `false` | `E` | 신규 | CI/정기 감사 실행 시 true |
| `baseline_security_exceptions` | `[]` | `H` | 신규 | 항목: `{control, reason, owner, expires}`. 예외 등록부와 대조 |
| `baseline_security_compliance_evidence_dir` | `{{ playbook_dir }}/../.logs/compliance` | `E` | 신규 | 컨트롤러에 남기는 준수 증적 디렉터리 |

---

## 3. 즉시 정해야 하는 값 (운영 정책)

아래 값은 운영 환경에 따라 달라서 OpenBao 공통 문서에서 정해야 한다. 저장소 기본값이 이미 표준을 따르는 항목은 현재 기본과 변경 전 상태를 구분해 적는다.

| 옵션 | 현재/표준 기본 | 결정 필요 |
| --- | --- | --- |
| `baseline_security_ssh_password_authentication` | 현재 `no` (표준과 일치, 변경 전 기본은 `yes`) | 비상 접속이 필요한 호스트의 `yes` 예외와 절차 |
| `baseline_security_selinux_mode` | 표준 `enforcing`, **조직 정책으로 `permissive` 기본 확정** | enforcing 선택 호스트와 기본 permissive 표준 이탈 기록 |
| `baseline_security_sudo_require_password` | 현재 `true` 비밀번호 재인증, 명시 계정만 `NOPASSWD` (표준과 일치, 변경 전 기본은 전체 `NOPASSWD`) | `baseline_security_sudo_nopasswd_accounts` 범위와 현재 접속 계정 예외(적용 전 가드) |
| `baseline_security_auditd_required` | 현재 `true` 필수 설치·서비스 (표준과 일치, 변경 전 기본은 설치-if-available) | 필수 예외 호스트와 raw 경로 예외 |
| `baseline_security_audit_immutable` | `false` | `-e 2` 적용 여부(재부팅 필요) |
| `baseline_security_fail2ban_required` | 현재 `true` 필수 설치·서비스 (표준과 일치, 변경 전 기본은 설치 실패 무시) | 예외 호스트 |
| `baseline_common_ntp_servers` / `ntp_nts_enabled` | 공개 서버/NTS false | 내부 시간원·NTS |
| `baseline_security_rsyslog_remote_*` | 원격 전송 없음 | 중앙 로그 서버·TLS·mTLS |
| `baseline_common_require_encrypted_root` / `require_secure_boot` | 현재 `true` 설치 검사 필수 (표준과 일치, 변경 전 기본은 검증 없음) | 예외 호스트와 설치 기준 문서화 |
| `baseline_common_security_updates_enabled` | 현재 `true` 자동 업데이트 설정 (표준과 일치, 변경 전 기본은 패치 정책 없음) | 이 저장소 vs 외부 패치 체계 |
| `baseline_docker_engine_experimental` / `metrics_enabled` | `false`/`true` (실험 기능 기본 끔) | 메트릭 필요 여부 |
| `baseline_docker_engine_userns_remap` / `rootless` | 비활성(userns-remap 옵션, rootless는 별도 핸드오프) | 컨테이너 격리 수준 |
| `baseline_common_allow_legacy_os` | CentOS 6/7 raw 경로 | 이전 기한과 예외 등록 |
