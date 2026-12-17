# 일반 서버용 완화 옵션 가이드

이 가이드는 일반 서버, 개발 PC, Docker 워크로드 호스트, 기존 방화벽 규칙이 있는 호스트처럼 **기본 베이스라인의 엄격한 하드닝이 기존 운영을 깨뜨릴 수 있는 환경**을 위한 완화 옵션을 정리한다.

저장소 기본값은 바꾸지 않고, OpenBao 호스트 Asset의 `baseline.options`에 완화 값을 두는 방식을 사용한다. SSH·Docker·방화벽·사전 검사뿐 아니라 계정/PAM 정책도 일반 배포판 기본값 수준으로 되돌리고, 패키지 설치·감사·AIDE 같은 운영 기준은 유지하는 것이 목적이다.

> 이 문서의 예시 IP/CIDR, DNS, 호스트 이름은 모두 문서용 대역(`192.0.2.0/24`, `198.51.100.0/24`, `example.com`)이다. 실제 값과 비밀은 공개 저장소에 커밋하지 않고 OpenBao 호스트 옵션·secret 문서·로컬 Inventory에만 둔다.

## 1. 적용 원칙

- 값의 우선순위는 `ENV > OpenBao 호스트 Asset baseline.options > OpenBao inventory/config/common > Inventory > 롤 기본값`이다.
- 완화 값은 가능하면 호스트 Asset의 `baseline.options`에 둔다. 공통 문서(`inventory/config/common`)에 두면 같은 환경의 모든 호스트에 적용된다.
- `H`로 분류된 호스트 고정 옵션은 ENV로 덮을 수 없다. 호스트 옵션 또는 Inventory에 둔다.
- `S`로 분류된 비밀 옵션은 이 가이드에 값을 쓰지 않는다. OpenBao secret 문서나 ENV로만 전달한다.
- 먼저 `--check --diff`로 예상 변경을 확인하고, 적용 후 두 번째 실행에서 `changed=0`인지 확인한다.
- 이 가이드는 “하드닝 완전 해제”가 아니다. 아래에서 완화하지 않은 계정 잠금, 비밀번호/패키지 정책, 감사 규칙, AIDE, 로그 로테이션 등은 기본 베이스라인 정책을 유지한다.

## 2. 권장 완화 프로파일

일반 서버 기준으로 먼저 적용을 검토할 수 있는 전체 예시다. 필요한 항목만 남기고 호스트에 맞게 조정한다.

```yaml
baseline:
  enabled: true
  options:
    # 1) 사전 검사: 설치 기준선을 갖추지 못한 기존/일반 호스트는 경고로 처리
    baseline_common_install_checks_strict: false

    # 2) SELinux는 조직 기본 정책(permissive) 유지
    baseline_security_selinux_mode: permissive

    # 3) SSH 인증: 기본 OpenSSH/RHEL SSH 인증 수준으로 유지
    baseline_security_ssh_password_authentication: "yes"
    baseline_security_ssh_kbd_interactive_authentication: "yes"
    baseline_security_ssh_pubkey_authentication: "yes"
    baseline_security_ssh_permit_empty_passwords: "no"
    # OpenSSH 기본은 prohibit-password. root 키 로그인도 막으려면 "no"
    baseline_security_ssh_permit_root_login: "prohibit-password"
    baseline_security_ssh_use_pam: "yes"
    baseline_security_ssh_max_auth_tries: 6

    # 4) SSH 통신 기능: 기본 SSH처럼 포워딩/에이전트/X11 허용
    baseline_security_ssh_allow_tcp_forwarding: "yes"
    baseline_security_ssh_allow_agent_forwarding: "yes"
    baseline_security_ssh_x11_forwarding: "yes"
    # 아래 세 옵션은 일반 SSH 기본값(no)과 같다. 필요할 때만 켠다.
    baseline_security_ssh_permit_tunnel: "no"
    baseline_security_ssh_gateway_ports: "no"
    baseline_security_ssh_permit_user_environment: "no"
    baseline_security_ssh_allowed_source_ips: []
    baseline_security_ssh_source_allowed: []
    baseline_security_ssh_allow_groups: []

    # 세션/로그까지 기본 SSH에 가깝게 맞추려면 아래 주석을 해제한다.
    # 기본 베이스라인은 LoginGraceTime 60, ClientAlive 300/2, LogLevel VERBOSE,
    # 배너 사용, crypto policy DEFAULT:NO-SHA1을 적용한다.
    # baseline_security_ssh_login_grace_time: 120
    # baseline_security_ssh_client_alive_interval: 0
    # baseline_security_ssh_client_alive_count_max: 3
    # baseline_security_ssh_log_level: INFO
    # baseline_security_banner_enabled: false
    # baseline_security_ssh_crypto_policy: ""

    # 5) 계정/PAM: 일반 배포판 기본값 수준으로 되돌린다.
    # 경고: root/시스템 계정 잠금을 끄는 것은 "잠금 해제"가 아니라 해당 잠금 작업을 건너뛴다.
    baseline_security_lock_root_account: false
    baseline_security_lock_system_accounts: false
    baseline_security_umask: "022"
    baseline_security_home_mode: "0755"
    baseline_security_banner_enabled: false

    # PAM 비밀번호 품질·이력·만료 정책을 배포판 기본값 수준으로 완화
    baseline_security_pam_password_min_length: 8
    baseline_security_pam_password_min_class: 0
    baseline_security_pam_password_remember: 0
    baseline_security_pam_password_max_days: 99999
    baseline_security_pam_password_min_days: 0
    baseline_security_pam_password_warn_days: 7
    # 최신 배포판 기본 해시(yescrypt) 기준. 구형 배포판 기본이 sha512면 sha512로 바꾼다.
    baseline_security_pam_password_hash: yescrypt
    baseline_security_pam_faillock_deny: 3
    baseline_security_pam_faillock_unlock_time: 600
    baseline_security_pam_faillock_fail_interval: 900

    # sudo/su 기본 동작: 비밀번호 재인증은 유지하되 use_pty/pam_wheel 강제는 해제
    baseline_security_sudo_use_pty: false
    baseline_security_sudo_restrict_su: false

    # 6) 방화벽: 선언에 없는 기존 허용 규칙을 자동으로 회수하지 않는다.
    baseline_security_firewall_prune_stale: false
    # 방화벽 자체를 베이스라인이 건드리지 않게 하려면 인벤토리의
    # firewall_unmanaged 그룹에 호스트를 넣는다. (호스트 변수 아님)
    #
    # 방화벽을 관리하면서 기존 허용 규칙을 명시하려면 예시:
    # baseline_security_firewall_allowed_services:
    #   - http
    #   - https
    # baseline_security_firewall_internal_subnets:
    #   - 192.0.2.0/24
    # baseline_security_firewall_dmz_ports: []
    # baseline_security_admin_subnets:
    #   - 192.0.2.0/24

    # 7) 네트워크 sysctl: strict rp_filter가 멀티홈/Docker/VPN 경로를 막지 않게 loose
    baseline_common_sysctl_extra_settings:
      net.ipv4.conf.all.rp_filter: 2
      net.ipv4.conf.default.rp_filter: 2

    # 8) 외부 저장소: EPEL/서드파티 저장소에 repomd.xml.asc가 없으면 DNF 실패 가능
    # 서명된 저장소만 사용하는 호스트는 true 유지
    baseline_common_repo_gpgcheck: false

    # 9) Docker 하드닝: Docker 설치 직후 기본값으로 되돌리고 DNS는 보존
    baseline_docker_engine_daemon_json_extra:
      dns:
        - 192.0.2.53
        - 198.51.100.53
    baseline_docker_engine_icc: true
    baseline_docker_engine_iptables: true
    baseline_docker_engine_userland_proxy: true
    baseline_docker_engine_live_restore: false
    baseline_docker_engine_experimental: false
    baseline_docker_engine_no_new_privileges: false
    baseline_docker_engine_selinux_enabled: false
    # Docker 설치 직후 기본값에는 metrics-addr가 없다. 메트릭이 필요 없으면 false.
    # baseline_docker_engine_metrics_enabled: false
    # 기존 환경의 dockersvc가 docker 그룹 접근에 의존하면 true로 둔다.
    # baseline_docker_engine_dockersvc_in_docker_group: true

    # 10) 감사 디스크 가득 참 시 호스트 halt가 부담되면 가용성 우선으로 조정
    baseline_security_audit_admin_space_left_action: syslog
    baseline_security_audit_disk_full_action: syslog
```

## 3. 완화 항목 상세

### 3.1 사전 검사

| 옵션 | 기본값 | 완화 값 | 이유 |
| --- | --- | --- | --- |
| `baseline_common_install_checks_strict` | `true` | `false` | 암호화 루트, Secure Boot, 별도 파티션, 마운트 옵션, 부트로더 권한을 갖추지 못한 기존 호스트도 경고만 남기고 진행 |

사전 검사는 호스트를 바꾸지 않는다. 검사 항목별로 기준을 낮추고 싶으면 `baseline_common_require_encrypted_root`, `baseline_common_require_secure_boot`, `baseline_common_required_partitions`, `baseline_common_mount_options`, `baseline_common_bootloader_require_config_mode`를 호스트 실제 상태에 맞게 조정할 수 있다. 부트로더 파일 모드처럼 단일 값으로 맞추기 어려운 항목이 있으므로 일반 호스트에서는 `strict: false`가 실용적이다.

### 3.2 SSH 인증

기본 베이스라인은 비밀번호 인증과 kbd-interactive 인증을 끄고 `MaxAuthTries 3`, `PermitRootLogin no`를 적용한다. 완화 프로파일은 기본 OpenSSH/RHEL SSH 인증에 가깝게 되돌린다.

| 옵션 | 기본 SSH/RHEL SSH | 베이스라인 기본값 | 완화 값 |
| --- | --- | --- | --- |
| `baseline_security_ssh_password_authentication` | `yes` | `no` | `yes` |
| `baseline_security_ssh_kbd_interactive_authentication` | `yes` | `no` | `yes` |
| `baseline_security_ssh_pubkey_authentication` | `yes` | `yes` | `yes` |
| `baseline_security_ssh_permit_empty_passwords` | `no` | `no` | `no` |
| `baseline_security_ssh_permit_root_login` | OpenSSH 기본 `prohibit-password` | `no` | `prohibit-password` (사이트 정책상 `no` 가능) |
| `baseline_security_ssh_use_pam` | RHEL 패키지 기본 `yes` | `yes` | `yes` |
| `baseline_security_ssh_max_auth_tries` | OpenSSH 기본 `6` | `3` | `6` |

비밀번호 인증을 다시 허용하면 공격면이 커지므로, 일반 서버에서도 가능하면 관리망 제한(`baseline_security_ssh_allowed_source_ips` / `baseline_security_ssh_source_allowed`)이나 VPN을 함께 두는 것을 권장한다.

### 3.3 SSH 통신 기능

| 옵션 | 기본값 | 완화 값 | 효과 |
| --- | --- | --- | --- |
| `baseline_security_ssh_allow_tcp_forwarding` | `"no"` | `"yes"` | SSH 터널, `ssh -L/-R`, VS Code Remote 등 허용 |
| `baseline_security_ssh_allow_agent_forwarding` | `"no"` | `"yes"` | SSH agent forwarding 허용 |
| `baseline_security_ssh_x11_forwarding` | `"no"` | `"yes"` | X11 forwarding 허용 |
| `baseline_security_ssh_permit_tunnel` | `"no"` | `"no"` 유지 | L3 tunnel은 기본 SSH도 비활성. 필요할 때만 `"yes"` |
| `baseline_security_ssh_gateway_ports` | `"no"` | `"no"` 유지 | 원격 포워딩 non-loopback 바인딩은 기본 SSH도 비활성 |
| `baseline_security_ssh_allowed_source_ips` | `[]` | `[]` 유지 | 방화벽 SSH 출발지 제한 없음. 제한하려면 CIDR 명시 |
| `baseline_security_ssh_source_allowed` | `[]` | `[]` 유지 | sshd `Match Address` 제한 없음 |
| `baseline_security_ssh_allow_groups` | `[]` | `[]` 유지 | 그룹 제한 없음 |

기본 베이스라인은 여기에 더해 `LoginGraceTime 60`, `ClientAliveInterval 300`, `ClientAliveCountMax 2`, `LogLevel VERBOSE`, `/etc/issue.net` 배너, `DEFAULT:NO-SHA1` crypto policy, 충돌 `sshd_config.d` 정리, `sshd -T` 검증을 수행한다. 이 동작도 기본 SSH와 맞추려면 2장의 주석 옵션을 사용한다.

### 3.4 계정·PAM·sudo

기본 베이스라인은 root/시스템 계정 잠금, 강한 비밀번호 정책, umask 027, 로그인 배너, sudo `use_pty`, su 제한을 적용한다. 완화 프로파일은 계정/PAM 정책을 일반 배포판 기본값 수준으로 되돌린다.

| 옵션 | 베이스라인 기본값 | 일반 배포판 기본값 수준 완화 | 설명 |
| --- | --- | --- | --- |
| `baseline_security_lock_root_account` | `true` | `false` | root 비밀번호 잠금 작업을 건너뜀. 이미 잠긴 계정을 해제하지는 않음 |
| `baseline_security_lock_system_accounts` | `true` | `false` | 시스템 계정 비밀번호 잠금 작업을 건너뜀 |
| `baseline_security_umask` | `"027"` | `"022"` | `login.defs`와 `/etc/profile.d/99-umask.sh` 기본값 |
| `baseline_security_home_mode` | `"0700"` | `"0755"` | `baseline_common_accounts`로 관리하는 계정 홈 권한 |
| `baseline_security_banner_enabled` | `true` | `false` | `/etc/issue`, `/etc/issue.net`, sshd Banner를 쓰지 않음 |
| `baseline_security_pam_password_min_length` | `14` | `8` | 비밀번호 최소 길이 |
| `baseline_security_pam_password_min_class` | `3` | `0` | 문자 종류 조합 요구 해제 |
| `baseline_security_pam_password_remember` | `5` | `0` | 비밀번호 이력 검사 완화 |
| `baseline_security_pam_password_max_days` | `365` | `99999` | 비밀번호 만료 없음 |
| `baseline_security_pam_password_min_days` | `1` | `0` | 최소 사용 기간 없음 |
| `baseline_security_pam_password_warn_days` | `7` | `7` | 만료 경고일 기본값 |
| `baseline_security_pam_password_hash` | `sha512` | 배포판 기본 해시 | 최신 배포판은 `yescrypt`, 구형 RHEL 기본이 `sha512`면 `sha512` |
| `baseline_security_pam_faillock_deny` | `5` | `3` | faillock 기본 실패 허용 횟수 |
| `baseline_security_pam_faillock_unlock_time` | `900` | `600` | faillock 기본 잠금 해제 시간(초) |
| `baseline_security_pam_faillock_fail_interval` | `900` | `900` | 실패 카운트 구간(초) |
| `baseline_security_sudo_use_pty` | `true` | `false` | sudo `use_pty` 강제 해제 |
| `baseline_security_sudo_restrict_su` | `true` | `false` | `/etc/pam.d/su`의 `pam_wheel` 강제 해제 |

주의할 점:

- `baseline_security_lock_root_account: false`는 “root 잠금 해제”가 아니라 “베이스라인이 잠금 작업을 하지 않음”이다. 이미 잠겨 있으면 그대로 잠긴 상태다.
- Debian/Ubuntu에서는 `COMMON-084`/`COMMON-085`가 `pam_pwquality.so`, `pam_pwhistory.so`, `pam_faillock.so`를 PAM 스택에 계속 넣는다. 위 값으로 정책을 느슨하게 만들 수는 있지만 모듈 줄 자체를 제거하는 옵션은 없다.
- RHEL/Rocky에서는 `COMMON-086`이 authselect에 `with-pwquality`, `with-pwhistory`, `with-faillock` 기능이 있으면 활성화한다. 배포판 기본 프로필을 완전히 유지하려면 authselect 현재 상태를 확인한다.
- `baseline_security_sudo_require_password`는 기본 `true`(sudo 비밀번호 재인증)를 유지한다. 기존 `NOPASSWD` 계정이 `baseline_common_accounts`로 관리되면 `baseline_security_sudo_nopasswd_accounts`에 명시해야 한다.
- `COMMON-069`의 cron/at root 전용 제한은 별도 옵션이 없다.

### 3.5 방화벽

- 기본 베이스라인은 방화벽을 관리하고 `prune_stale: true`로 선언에 없는 기존 규칙을 제거한다.
- 일반 서버·기존 방화벽 호스트에서는 먼저 `baseline_security_firewall_prune_stale: false`로 설정해 기존 허용 규칙을 보존한다.
- 방화벽 규칙을 아예 건드리지 않으려면 인벤토리에서 `firewall_unmanaged` 그룹에 호스트를 넣는다. 이 경우 zone target, `LogDenied`, 기본 zone 서비스 정리도 실행되지 않는다.
- 방화벽을 관리하면서 기존 규칙을 명시하려면 `allowed_tcp_ports`, `allowed_services`, `internal_subnets`, `dmz_ports`, `ingress_rules`에 필요한 규칙을 선언한다.
- `prune_stale: false`만으로는 `LogDenied=all`, zone target `DROP`, 일부 zone 기본 서비스 제거가 남는다는 점을 기억한다.
- `baseline_security_admin_subnets`는 fail2ban `ignoreip`에 추가된다. 관리 대역이 없으면 내부 사용자도 반복 실패 시 ban될 수 있다.

### 3.6 네트워크·DNS·저장소

- `net.ipv4.conf.all.rp_filter`는 기본 베이스라인에서 `1`(strict)이다. Docker, VPN, 멀티홈, 비대칭 라우팅이 있는 호스트는 `baseline_common_sysctl_extra_settings`로 `2`(loose) 또는 `0`(off)을 덮어쓴다.
- 호스트 `/etc/resolv.conf`는 이 저장소가 관리하지 않는다. DNS 장애는 NetworkManager/systemd-resolved 등 호스트 설정을 별도로 확인한다.
- `baseline_common_disable_ipv6`는 기본 `false`라 IPv6는 끄지 않는다. IPv6를 끄는 것은 별도 정책 결정이다.
- `baseline_common_repo_gpgcheck: true`는 DNF 저장소 메타데이터 서명을 요구한다. EPEL, `netdata-edge`, `cloudflared` 등 `repomd.xml.asc`가 없는 저장소를 함께 쓰면 패키지 작업이 실패하므로 일반 서버에서는 `false` 예외를 검토한다. 패키지 자체의 `gpgcheck`는 계속 유지된다.
- `baseline_common_security_updates_enabled`는 기본 `true`다. 외부 패치 체계가 있으면 `false`로 두고 책임을 문서화한다.

### 3.7 Docker

일반 서버에 Docker가 이미 설치되어 있거나 Docker 워크로드가 있으면 **Docker 하드닝은 Docker CE 설치 직후 기본값으로 되돌린다.** Docker CE를 막 설치한 뒤 별도 `daemon.json`이 없는 상태의 기본 동작을 기준으로 맞춘다.

| 옵션 | 베이스라인 기본값 | Docker 설치 직후 기본값으로 완화 | 이유 |
| --- | --- | --- | --- |
| `baseline_docker_engine_daemon_json_extra` | `{}` | 기존 `dns`를 포함한 mapping | 템플릿 재작성으로 기존 `dns`가 삭제되는 것을 방지. 새 설치 기본값은 호스트 resolver 사용 |
| `baseline_docker_engine_icc` | `false` | `true` | 기본 bridge 컨테이너 간 통신 허용 |
| `baseline_docker_engine_iptables` | `true` | `true` 유지 | 컨테이너 외부 통신·포트 게시에 필요 |
| `baseline_docker_engine_userland_proxy` | `false` | `true` | 기본 Docker는 userland proxy 활성 |
| `baseline_docker_engine_live_restore` | `true` | `false` | 기본 Docker는 live-restore 비활성 |
| `baseline_docker_engine_experimental` | `false` | `false` 유지 | 기본 Docker도 experimental 비활성. 기존 환경이 쓰면 `true` |
| `baseline_docker_engine_no_new_privileges` | `true` | `false` | 기본 Docker는 컨테이너 no-new-privileges 비활성 |
| `baseline_docker_engine_selinux_enabled` | RedHat 계열 `true` | `false` | 기본 Docker 설치 직후 SELinux 라벨링 옵션 미지정 |
| `baseline_docker_engine_metrics_enabled` | `true` | 메트릭 불필요 시 `false` | 기본 Docker는 `metrics-addr` 없음 |
| `baseline_docker_engine_storage_driver` | `overlay2` | `overlay2` 유지 | Docker Linux 기본 드라이버와 동일. 기존 호스트가 다른 드라이버면 미리 확인 |
| `baseline_docker_engine_dockersvc_in_docker_group` | `false` | 기존 환경 의존 시 `true` | `dockersvc`를 docker 그룹에서 제거하지 않음 |

Docker 설치 직후 기본값과 완전히 같은 상태가 되지는 않는다. 위 완화와 별개로 이 롤은 아래 운영 표준을 계속 관리한다.

- `log-opts`의 `max-size`/`max-file` 로그 로테이션과 로그 라벨
- `metrics-addr` (`baseline_docker_engine_metrics_enabled: false`로 끌 수 있음)
- `/run/docker.sock` 권한을 `root:docker 0660`으로 강제하는 systemd drop-in
- Docker CE 패키지 상태 `latest` 정책과 저장소 구성
- 기본적으로 `dockersvc`를 docker 그룹에서 제거(`dockersvc_in_docker_group: true`로 유지)
- `dockermgmt`/`dockersvc`/FHS 디렉터리·ACL·umask 스크립트 관리

이 운영 표준까지 모두 피하고 Docker를 설치 직후 상태 그대로 두려면 Docker 롤을 실행하지 않는다(`--skip-tags docker,containers`).

주의할 점:

- Docker 롤은 `daemon.json`을 템플릿으로 다시 쓰므로 기존 파일에만 있던 키는 사라진다. `dns` 등 보존할 키는 `baseline_docker_engine_daemon_json_extra`에 넣는다.
- 위 옵션을 완화해도 로그 로테이션(`max-size`/`max-file`), 로그 라벨, `metrics-addr`, socket/systemd drop-in, 패키지 `latest`, `dockermgmt`/`dockersvc`/FHS 디렉터리 관리는 베이스라인이 계속 관리한다.
- Docker 롤을 아예 실행하지 않으려면 다음처럼 태그를 제외한다. 이 경우 Docker 설치·업데이트도 베이스라인이 하지 않는다.

```sh
uv run ansible-playbook site.yml -e target_hosts=host-a --skip-tags docker,containers --check --diff
```

- Docker 그룹은 root 동급 권한이다. 기본 `baseline_docker_engine_prune_undeclared_docker_members: false`는 기존 구성원을 제거하지 않고 보고만 한다. 계정 목록(`baseline_common_accounts`)과 `docker: true`를 명시하기 전에는 prune를 켜지 않는다.

### 3.8 감사·로그·SELinux

- `auditd` 기본 정책은 감사 로그 디스크가 부족할 때 `admin_space_left_action=halt`, `disk_full_action=halt`다. 일반 서버에서 가용성을 우선하면 위 프로파일처럼 `syslog`로 낮춘다.
- 감사 규칙은 인증·권한·로그 삭제·커널 모듈 중심으로 배포된다. `baseline_security_audit_immutable`은 기본 `false`다.
- AIDE 초기 DB와 매일 점검 크론은 기본 활성화된다. 대용량 데이터 디렉터리는 `/etc/aide.conf` 제외 정책을 검토한다.
- SELinux는 조직 기본 `permissive`다. enforcing이 필요한 호스트는 서비스 라벨을 확인한 뒤 `baseline_security_selinux_mode: enforcing`으로 올린다.
- 표준 준수 감사(OpenSCAP)는 기본 비활성이다. 필요하면 데이터스트림을 설치하고 `baseline_security_compliance_scan_enabled: true`로 켠다.

### 3.9 호스트별로 보존해야 할 값

일반 서버에서 기본값으로 덮이면 안 되는 호스트 메타데이터가 있으면 함께 호스트 옵션에 둔다.

```yaml
baseline_common_node:
  short_hostname: host-a
  internal_hostname: host-a.internal.example.com
  interface: eth0
  role: servers
baseline_common_custom_environment:
  OTEL_EXPORTER_OTLP_ENDPOINT: http://127.0.0.1:4317
baseline_access_security_boundary_worker_tags:
  - env=production
```

계정 목록(`baseline_common_accounts`)을 쓰는 호스트는 sudo 정책과 SSH 키 배포에 주의한다. 기본 관리자 sudo는 비밀번호 재인증이고, 적용 전 `COMMON-096` 가드가 현재 접속 계정의 lockout 가능성을 검사한다. 자동화 계정을 NOPASSWD로 유지해야 하면 `baseline_security_sudo_nopasswd_accounts`에 명시한다.

### 3.10 기본 패키지와 추가 도구

기본 패키지 목록에는 `git`, `vim`, `ripgrep`(명령 `rg`), `bat`이 포함되어 있다. `ripgrep`과 `bat`은 Rocky/RHEL 기본 저장소가 아니라 EPEL에서 제공되므로, EPEL이 설정된 호스트에서만 기본 패키지 설치가 성공한다. EPEL을 쓰지 않는 호스트는 `baseline_common_packages`를 호스트/그룹 옵션으로 조정하거나 EPEL 저장소를 먼저 구성한다.

HPE Smart Array 모니터링 도구(`ssacli`, 구형 `hpssacli`)는 Rocky/EPEL 저장소에 없고 HPE MCP 저장소가 필요하다. 기본 목록에 넣지 말고, HPE 저장소가 구성된 HPE 호스트/그룹에서만 기본 목록에 `ssacli`를 더해 지정한다.

```yaml
baseline_common_packages:
  - wget
  - git
  - vim
  - ripgrep
  - bat
  - net-tools
  - chrony
  - jq
  - ca-certificates
  - tar
  - gzip
  - sudo
  - ssacli  # HPE MCP 저장소가 구성된 HPE 호스트 전용
```

## 4. 적용 전 확인 절차

1. 현재 SSH·Docker·방화벽 상태를 읽기 전용으로 확인한다.

```sh
sudo sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|maxauthtries|allowtcpforwarding|allowagentforwarding|x11forwarding) '
sudo cat /etc/docker/daemon.json 2>/dev/null || true
sudo firewall-cmd --list-all
sudo firewall-cmd --list-all-zones
```

2. 먼저 check/diff로 변경 범위를 확인한다.

```sh
uv run ansible-playbook site.yml -e target_hosts=host-a --check --diff
```

3. diff에서 다음을 확인한다.
   - SSH 인증·포워딩 지시어가 의도한 완화 값으로 렌더링되는지
   - `/etc/docker/daemon.json`에 기존 `dns`와 필요한 키가 보존되는지
   - 방화벽에서 기존 허용 규칙이 제거될 항목이 있는지
   - `rp_filter` 오버라이드가 적용되는지
   - Docker 재시작·패키지 업데이트가 필요한지

4. 승인 후 적용하고, 두 번째 실행에서 `changed=0`인지 확인한다. SSH 잠금 위험이 있으면 콘솔/VNC 등 별도 접속 경로를 준비한다.

5. 적용 후 상태를 확인한다.

```sh
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|maxauthtries|allowtcpforwarding) '
sudo firewall-cmd --list-all
docker info 2>/dev/null || true
docker exec <container> getent hosts example.com 2>/dev/null || true
```

## 5. 이 프로파일의 남는 하드닝 수준

- **SSH**: 기본 SSH와 비슷한 통신·인증 수준. 세션 만료·로그·배너·crypto policy는 선택적으로 기본 베이스라인 유지 가능
- **방화벽**: 기존 규칙 보존(`prune_stale: false`) 또는 `firewall_unmanaged`로 기존 방화벽 유지 가능
- **Docker**: 통신·DNS·데몬 하드닝은 기본 Docker 수준. 로그·소켓·디렉터리·패키지 운영 표준은 베이스라인 유지
- **계정/PAM/sudo**: 일반 배포판 기본값 수준(root/system 잠금 미적용, 비밀번호 정책 8자/무복잡도, 만료 없음, faillock 3회/600초, umask 022, 배너 없음, sudo use_pty 및 su 제한 해제)
- **SELinux**: `permissive`로 강제 차단 없음
- **감사·패치**: 기본 베이스라인 정책 유지(감사 halt 정책은 가용성 우선으로 완화 가능)

즉 CIS Level 1/STIG 수준의 강제 하드닝이 아니라 **기존 운영 호환성을 우선한 완화형 일반 서버 베이스라인**이다.

## 6. 참고

- 전체 옵션 분류와 기본값: `docs/baseline-options.md`
- 운영 런북: `docs/runbook.md`
- 설치 기준선 체크리스트: `docs/install-checklist.md`
- 접근 정책: `docs/access-policy.md`
- 표준·예외: `docs/standards.lock.yml`, `docs/controls/`, `docs/policy-deviations.yml`
