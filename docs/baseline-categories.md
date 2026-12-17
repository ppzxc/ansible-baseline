# OS 베이스라인 실행 순서 범주

목적: 베이스라인을 실제 플레이북이 호스트에 적용하는 순서대로 범주화한다.
우선순위 원칙: **이미 존재하는 업계 컬렉션·모듈·역할을 먼저 채택하고, 자체 구현은 그 뒤에 둔다.** 자체 구현은 저장소 고유의 OpenBao 접속·대상 선택·SSH CA/Boundary 메타데이터·감시 키 고정 표·조직 디렉터리/ACL 규약처럼 기존 컬렉션이 대신할 수 없는 부분에만 남긴다.

각 단계에 필요한 설정 키와 해석 규칙(ENV > OpenBao > Inventory > 롤 기본값)은 `docs/baseline-options.md`에 정리한다.

---

## 1. 현재 플레이북 실행 골격

`playbooks/baseline_apply.yml`이 실제로 호스트에 닿는 순서다.

```text
pre-flight
  대상 선택·허용·제외·상한 (ppzxc.baseline.baseline_select / baseline_admit)
  OpenBao 접속 해석, 임시 SSH 키, become 정보 (baseline_connect / baseline_resolve)
  raw 경로 판별과 fact 수집 (detect_raw_path.yml)
        │
        ├─ 현대 경로
        │    common            basic OS (tag common, base)
        │    docker_engine     Docker host (tag docker, containers)
        │    security          SSH, firewall, fail2ban, SELinux, sudo, journald, auditd (tag security)
        │    access_security   OpenBao SSH CA, principals, Boundary metadata (tag access, ssh-ca, ...)
        │
        └─ raw 경로 (CentOS 6/7, python3 없음)
             common/raw.yml
             security/raw.yml
             (docker_engine, access_security는 실행하지 않음)
```

아래 S00~S14는 이 실행 순서를 범주 단위로 다시 뽑은 것이다. 현재 없는 항목은 "추가 필요"로 표시하고, 들어가야 할 실행 위치를 함께 적는다.

---

## 2. 실행 순서 범주 요약

| 순서 | 범주 | 현재 실행 위치 | 1순위 기존 컬렉션/모듈 | 상태 |
| --- | --- | --- | --- | --- |
| S00 | 실행 게이트: 대상·접속·raw 판별 | apply 전 플레이 | `ppzxc.baseline` 자체 모듈(대체 불가) | 현행 유지 |
| S01 | 설치 시점 기준선: OS 매트릭스·부팅·파일시스템·암호화 | (신규) `common` 앞 검증 | `ansible.builtin.assert`, OpenSCAP/ComplianceAsCode, RHEL System Roles `storage`/`bootloader`/`nbde_client`, `community.crypto.luks_device` | 신규 |
| S02 | 저장소·패키지·OS 패치·공급망 | `common` (COMMON-003/021/037/038/046) | `ansible.builtin.dnf`/`apt`/`package`/`deb822_repository`/`apt_repository`/`yum_repository`/`rpm_key`; ansible-lockdown CIS(참고) | 확장 |
| S03 | 시간·로캘·호스트 기본 | `common` (COMMON-001/008/009/018/019/020/041~049) | `community.general.timezone`, RHEL System Roles `timesync` | 확장 |
| S04 | 커널·프로세스·리소스 한도 | `common` (COMMON-011/016) | `ansible.posix.sysctl`, `community.general.kernel_blacklist`/`modprobe`/`pam_limits`, RHEL System Roles `kernel_settings` | 확장 |
| S05 | 계정·그룹·SSH 키·인증(PAM)·sudo | `common` (COMMON-012~015/022/023) + `security` (SEC-014) | `ansible.builtin.user`/`group`, `ansible.posix.authorized_key`, `community.general.sudoers`/`pamd`/`pam_limits`, RHEL System Roles `sudo` | 통합·확장 |
| S06 | 컨테이너 호스트(Docker) | `docker_engine` (DOC-001~020) | `community.docker`, `geerlingguy.docker`(설치·설정 참고), `docker/docker-bench-security`(감사 참고) | 확장 |
| S07 | SSH 서버 하드닝·출발지 제한 | `security` 앞단 (SEC-001/001-DROPIN/070~074, raw SEC-022~025/098) | RHEL System Roles `sshd`(RHEL), `devsec.hardening.ssh_hardening`·ansible-lockdown CIS/STIG(참고), `ansible.posix.authorized_key` | 확장 |
| S08 | 호스트 방화벽·네트워크 접근 제어 | `security` (SEC-051 블록, 002~020, raw SEC-037~051) | `ansible.posix.firewalld`/`firewalld_info`, `community.general.ufw`, `ansible.builtin.iptables`, RHEL System Roles `firewall` | 확장 |
| S09 | 침입 차단(fail2ban) | `security` (SEC-009/010/015, raw SEC-028~032) | `geerlingguy.security`(참고), `ansible.builtin.package`/`service`/`template` | 확장 |
| S10 | MAC(SELinux/AppArmor) | `security` (SEC-011, raw SEC-041) | RHEL System Roles `selinux`, `ansible.posix.selinux`/`seboolean`, `community.general.apparmor` | 기본 permissive 유지·enforcing 옵션 |
| S11 | 로깅(journald·rsyslog·로그 권한) | `security` (SEC-080/053/054 + 핸들러) | RHEL System Roles `journald`, `logging`; `ansible.builtin.file`/`template` | 확장 |
| S12 | 감사(auditd) | `security/audit.yml` (SEC-012/013/055/056/081~085/090/091/100/101, raw SEC-033~036/092~097) | RHEL System Roles `auditd`(패키지·`auditd.conf`), 자체 규칙 템플릿·drift 비교·고정 표(유지) | 확장 |
| S13 | 접근 제어(SSH CA·principals·Boundary) | `access_security` (ACC-001~009) | 자체 구현(대체 불가). `community.hashi_vault`는 OpenBao 호환성 검증 후 선택 | 현행 유지 |
| S14 | 마무리 검증·무결성·표준 감사 | (신규) 전 롤 뒤 / CI·정기 | OpenSCAP+ComplianceAsCode, Ubuntu USG, RHEL System Roles `aide`, `ansible.builtin.assert`, `ansible-lint`, `ansible-test`, Molecule | 신규 |

---

## 3. 단계별 상세

### S00 실행 게이트: 대상·접속·raw 판별

- 현재: `playbooks/baseline.yml`의 `baseline_select`·`baseline_admit`, OpenBao `baseline_connect`/`baseline_resolve`, `detect_raw_path.yml`이 `common` 롤보다 먼저 돈다.
- 1순위: 기존 자체 모듈. 업계 컬렉션으로 대체할 영역이 아니다(대상 허용 목록, 최대 대수, OpenBao AppRole, raw 판별).
- 유지: `check_mode`/diff 기본화, `provision_allowed`/`provision_excluded`, `provision_max_hosts`, 비밀 `no_log`.
- 비고: SSH 호스트 키 검증(`StrictHostKeyChecking=no` 제거)은 이 단계의 보강 항목이다.

### S01 설치 시점 기준선: OS 매트릭스·부팅·파일시스템·암호화

- 실행 위치: 신규. `common`이 패키지·계정을 만들기 전에 검증(또는 설치/이미지 파이프라인에서 수행).
- 포함: 지원 OS/버전·EOL 게이트, 디스크 암호화(LUKS/TPM), Secure Boot/UEFI, 부트로더 권한, 파티션 분리, `/tmp`·`/var/tmp`·`/dev/shm`·`/home`·`/var/log/audit` 마운트 옵션, sticky bit, 불용 파일시스템 모듈, 코어 덤프 제한.
- 1순위 기존 컬렉션:
  - `ansible.builtin.assert` + facts로 지원 OS·마운트 옵션 검증
  - OpenSCAP + ComplianceAsCode SCAP Security Guide 프로파일로 사전 감사
  - RHEL 계열 이미지/설치: `redhat.rhel_system_roles.storage`, `bootloader`, `nbde_client`(업스트림 `fedora.linux_system_roles`)
  - LUKS: `community.crypto.luks_device`
  - 마운트: `ansible.posix.mount`, `community.general.parted`
- 자체 구현: 사전 검증 플레이만. 파티션 재구성·암호화는 이미 설치된 호스트에 사후 적용하지 않는다.
- 비고: `devsec.os_hardening`은 불용 파일시스템 차단·코어 덤프 설정 참고용.

### S02 저장소·패키지·OS 패치·공급망

- 현재: `common`의 tzdata 설치(COMMON-021), 공통 패키지(COMMON-003), raw 저장소/패키지(COMMON-037/038/046).
- 추가: 저장소 서명/GPG 검증, 지원 OS 매트릭스 게이트, 보안 패치 정책(`dnf-automatic`/`unattended-upgrades` 또는 외부 패치 체계 핸드오프), 취약·불필요 패키지 제거, 역할별 패키지 최소화.
- 1순위 기존 컬렉션/모듈:
  - `ansible.builtin.dnf`/`apt`/`package`, `ansible.builtin.deb822_repository`/`apt_repository`/`yum_repository`, `ansible.builtin.rpm_key`
  - RHEL System Roles `rhc`(구독·Insights 연계)
  - ansible-lockdown CIS의 저장소·패키지 업데이트 통제(통째로 쓰기보다 통제 목록 참고)
  - Debian/Ubuntu 자동 업데이트: `geerlingguy.security` 변수/태스크 참고
- 자체 구현: 버전 고정, Docker GPG 지문 검증, EOL 예외 처리.
- 비고: OS 패치·재부팅·버전 고정 정책을 책임지는 공식 크로스 배포판 역할은 없다. 패치 책임 범위를 먼저 정한다.

### S03 시간·로캘·호스트 기본

- 현재: 타임존(COMMON-001), chrony 설정·서비스(COMMON-008/009), raw 시간 설정(COMMON-041~049), 노드 환경/별칭(COMMON-018/019/020).
- 1순위 기존 컬렉션/모듈:
  - `community.general.timezone`
  - RHEL 계열: `redhat.rhel_system_roles.timesync`(업스트림 `fedora.linux_system_roles.timesync`)
  - Debian/Ubuntu: `ansible.builtin.template`+`service`로 chrony 설정(현재 방식 유지)
- 추가: 내부 신뢰 시간원·NTS 인증 정책, 시간원 검증.
- 자체 구현: 노드 환경 파일(`/etc/environment`, `/etc/profile.d/98-node-env.sh`, 별칭)은 조직 고유 규약이라 유지.

### S04 커널·프로세스·리소스 한도

- 현재: `common`의 sysctl tuning(COMMON-011), limits(COMMON-016).
- 추가: 보안 sysctl(`rp_filter`, redirect/source-route 차단, `tcp_syncookies`, `dmesg_restrict`, `kptr_restrict`, `ptrace_scope`, `unprivileged_bpf_disabled`, `perf_event_paranoid`, `suid_dumpable`, `protected_fifos/regular`), 커널 모듈 블랙리스트, 노드 역할별 `ip_forward` 프로파일, 라이브 값 검증.
- 1순위 기존 컬렉션/모듈:
  - `ansible.posix.sysctl`
  - `community.general.kernel_blacklist`, `community.general.modprobe`, `community.general.pam_limits`
  - RHEL 계열: `redhat.rhel_system_roles.kernel_settings`
- 참고: `devsec.os_hardening`(sysctl·불용 모듈·코어 덤프). Docker 호스트는 `net.ipv4.ip_forward=1` 예외를 프로파일로 둔다.

### S05 계정·그룹·SSH 키·인증(PAM)·sudo

- 현재 실행 위치: 계정·그룹·키·철회·sudo drop-in은 `common`(COMMON-012~015/022/023), sudo timestamp/logfile은 `security`의 SEC-014. 재조정 시 이 범주로 모은다.
- 추가: root/시스템 계정 잠금·검증, 빈 비밀번호·UID 0 점검, `login.defs`, `pam_pwquality`/`pam_pwhistory`/`pam_faillock`, umask·홈 권한, 로그인 배너, `su` 제한, 관리자 `NOPASSWD:ALL` 제거(자동화 계정만 예외).
- 1순위 기존 컬렉션/모듈:
  - `ansible.builtin.user`/`group`, `ansible.posix.authorized_key`
  - `community.general.sudoers`(visudo 검증, check mode 전체 지원), `community.general.pamd`, `community.general.pam_limits`
  - RHEL 계열: `redhat.rhel_system_roles.sudo`(업스트림 `fedora.linux_system_roles.sudo`)
- 참고: ansible-lockdown CIS 계정/PAM/sudo 구역, `devsec.os_hardening`(PAM 품질·시스템 계정·umask·홈/shadow 권한). RHEL `authselect`와 Debian `common-auth` 차이는 별도 처리.

### S06 컨테이너 호스트(Docker)

- 현재: `docker_engine`(DOC-001~020). `common` 뒤, `security` 앞.
- 1순위 기존 컬렉션/모듈:
  - `community.docker` 컬렉션(모듈·플러그인)
  - `ansible.builtin.get_url`/`template` + GPG 지문·checksum 검증
  - `geerlingguy.docker`(GitHub 2.3k stars, Galaxy 31M downloads; 저장소·패키지·서비스·`daemon.json` 변수 참고, CIS 하드닝 역할은 아님)
  - `docker/docker-bench-security`(GitHub 9.7k stars; 공식 Docker 벤치마크 감사 도구, Ansible 역할은 아님 — CIS 점검 기준으로 참고)
- 유지: 조직 표준 ADR-0002의 `dockermgmt`/`dockersvc`, FHS 디렉터리·ACL·umask·심볼릭 링크는 기존 롤 유지.
- 추가: `experimental` 정리, `icc: false`, `no-new-privileges`, userns/rootless 정책, SELinux/seccomp, socket 권한, Debian 키 지문 검증.
- 사용자·그룹 접근 통제: `docker` 그룹은 Docker daemon/socket 접근 권한(사실상 root 동등)이고 `dockermgmt`는 Compose·데이터 운영 접근 권한이다. 두 그룹을 분리하고 `docker` 그룹은 명시 계정만 허용한다. socket 권한(`root:docker`, `0660`), 그룹 구성원과 미선언 구성원을 감사·보고·정책에 따라 제거한다. `dockersvc`의 `docker` 그룹 가입 필요성을 재검토하고 rootless/user namespace 정책을 함께 검토한다.
- 감사: Docker 설정·상태 경로(`/etc/docker`, `/var/lib/docker`, `/run/docker.sock`, containerd 설정 등)를 기존 `container_config` 감시 키 경로에 포함할 수 있게 한다.
- 비고: CIS Docker 데몬 하드닝을 완비한 공식 역할은 없다. 모듈+자체 `daemon.json` 템플릿으로 채우고 커뮤니티 역할은 참고한다.

### S07 SSH 서버 하드닝·출발지 제한

- 현재: `security` 앞단(SEC-001-DROPIN/001, 070~074; raw SEC-022~025/098). `sshd -t` 검증과 출발지 제한 lockout 가드가 있다.
- 1순위 기존 컬렉션/모듈:
  - RHEL 계열: `redhat.rhel_system_roles.sshd`(업스트림 `willshersystems/ansible-sshd`)
  - `ansible.posix.authorized_key`
  - 참고/통제 목록: `devsec.hardening.ssh_hardening`(OpenSSH 5.3+ 지향, `sshd -T` 검증·0600 권한·암호화 목록), ansible-lockdown CIS/STIG SSH 구역
- 유지: 현재 `Match Address` 출발지 제한·lockout 가드·CA 지시어 삽입 위치·drop-in 제어는 자체 구현으로 유지.
- 추가: `PasswordAuthentication no` 기본화, `PermitEmptyPasswords no`, `KbdInteractiveAuthentication no`, forwarding/X11 제한, `LogLevel`, `Banner`, `AllowGroups`, crypto policy, drop-in 전체 관리, `sshd -T` 유효 설정 대조, sshd/host key 권한.
- 비고: `sshd` 역할은 설정 파일 전체를 템플릿으로 덮는 경우가 있어 현재 구조와 충돌한다. 항목·검증 방식 참고용으로 쓰고, 우리 `validate`/복구 흐름을 유지한다.

### S08 호스트 방화벽·네트워크 접근 제어

- 현재: `security`의 `SEC-051` 블록. Debian UFW, RedHat firewalld, raw iptables, `firewall_unmanaged` 예외.
- 1순위 기존 컬렉션/모듈:
  - `ansible.posix.firewalld` / `firewalld_info`
  - RHEL 계열: `redhat.rhel_system_roles.firewall`
  - Debian/Ubuntu: `community.general.ufw`
  - raw/iptables: `ansible.builtin.iptables`
- 참고: ansible-lockdown CIS/STIG 방화벽 구역.
- 추가: 스테일 허용 포트·서비스 회수(양방향 reconcile), IPv6 정책, firewalld 기본 target/존 검증, UFW 로깅, shell 태스크의 `changed_when: false`/`failed_when: false` 제거.

### S09 침입 차단(fail2ban)

- 현재: `security`의 SEC-009/010/015, raw SEC-028~032.
- 1순위 기존 컬렉션/모듈:
  - `ansible.builtin.package`/`service`/`template`
  - 커뮤니티: `geerlingguy.security`(fail2ban 설치·jail 설정 참고)
  - ansible-lockdown CIS/STIG 참고
- 추가: 필수/선택 여부와 실패 시 동작 명확화(현재 설치 실패를 `failed_when: false`로 숨김), SSH 소스 제한·방화벽과 역할 중복 정리.

### S10 MAC(SELinux/AppArmor)

- 현재: `security`의 SEC-011(SELinux, 현재 기본 `permissive`), raw SEC-041.
- 1순위 기존 컬렉션/모듈:
  - RHEL 계열: `redhat.rhel_system_roles.selinux`, `ansible.posix.selinux`, `ansible.posix.seboolean`
  - Debian/Ubuntu: `community.general.apparmor`
- 참고: ansible-lockdown CIS MAC 구역.
- 결정: SELinux는 조직 정책에 따라 기본 `permissive`를 유지한다. 호스트·역할 옵션으로 `enforcing`을 선택할 수 있다. 기본 permissive는 CIS/STIG 표준 이탈이므로 표준 잠금표·예외/정책 기록에 남긴다.
- 추가: AppArmor enforce 상태 검증, 거부 이벤트 감사.

### S11 로깅(journald·rsyslog·로그 권한)

- 현재: `security`의 SEC-080(getent), SEC-053/054(journald 영구 저장)와 관련 핸들러.
- 1순위 기존 컬렉션/모듈:
  - RHEL 계열: `redhat.rhel_system_roles.journald`, `redhat.rhel_system_roles.logging`(rsyslog, 로컬/원격/Elasticsearch 출력)
  - 공통: `ansible.builtin.file`/`template`/`lineinfile`로 로그 권한·로테이션·설정
- 추가: journald 보존 한도, rsyslog 설정·원격 TLS 전송, `/var/log/audit`·감사 로그·wtmp/btmp/lastlog 권한, 로그 로테이션 검증.
- 비고: `logging` 역할 도입 시 현재 journald→rsyslog 핸들러 순서와 auth 로그 확인 테스트를 유지해야 한다.

### S12 감사(auditd)

- 현재: `security/tasks/audit.yml`의 규칙 배포·적재·drift 비교(SEC-012/013/055/056/081~085/090/091/100/101, raw SEC-033~036/092~097).
- 1순위 기존 컬렉션/모듈:
  - RHEL 계열: `redhat.rhel_system_roles.auditd`(패키지 설치·`auditd.conf`·규칙 조각; 최근 추가 역할이라 설치 버전 확인 필요)
  - 공통: `ansible.builtin.template`/`lineinfile`/`service`
- 유지: `docs/spec/audit-watch-keys.md` 고정 표, `audit.rules.j2`, `augenrules --load` 핸들러, 적재 규칙 drift 비교(`SEC-083`). 기존 컬렉션 역할로 규칙 본문을 대체하면 고정 표·테스트 계약이 깨지므로 `auditd.conf`·패키지·서비스 쪽만 채택하고 규칙은 유지한다.
- 추가: auditd 패키지 필수 설치, 실패 시 동작(`space_left_action` 등), `-e 2` 불변 모드 정책, 조용한 skip 제거.
- 참고: ansible-lockdown CIS/STIG, `devsec.os_hardening`(auditd 설치·설정).

### S13 접근 제어(SSH CA·principals·Boundary)

- 현재: `access_security`(ACC-001~009). 마지막 롤이며 raw 경로에는 없다. `TrustedUserCAKeys`/`AuthorizedPrincipalsFile`을 security의 출발지 제한 블록 앞에 삽입한다.
- 1순위: 자체 구현 유지가 합리적이다.
  - OpenBao SSH CA 신뢰·계정별 principals·Boundary 노드 메타데이터는 공식 Ansible 역할이 없고, 현재 저장소 명세·고정 동작이 있다.
  - `community.hashi_vault`/`hashicorp.vault`는 Vault API 참고용이며, OpenBao 호환성과 현재 `no_log` 흐름을 검증한 뒤에만 선택한다.
- 추가: CA/principal 정책(인증서 TTL·발급 범위), break-glass 키 관리 절차, CentOS 6 CA 미지원 예외 문서화, Boundary 메타데이터 계약.

### S14 마무리 검증·무결성·표준 감사

- 실행 위치: 신규. `access_security`까지 끝난 뒤(또는 CI·정기 감사) 실행. `--check --diff` 드리프트 점검과 분리한다.
- 포함: AIDE 초기 DB·정기 점검, SUID/SGID·세계 쓰기 가능 파일·file capability 인벤토리, `rpm -Va`/`debsums` 패키지 무결성, OpenSCAP/ComplianceAsCode 프로파일 스캔(RHEL/Rocky는 `scap-security-guide`, Ubuntu는 USG 프로파일), 예외 등록부와의 대조.
- 1순위 기존 컬렉션/도구:
  - RHEL 계열: `redhat.rhel_system_roles.aide`
  - `ansible.builtin.assert`/`stat`/`command`로 검사 결과 수집
  - OpenSCAP/ComplianceAsCode, Ubuntu USG, ansible-lockdown Audit(Syver/Goss)
  - 개발/CI: `ansible-lint`, `ansible-test`, Molecule, `pytest-testinfra`
- 비고: AIDE 초기 기준선은 S13에서 sshd_config가 최종 변경된 뒤에 만들어야 한다.

---

## 4. 기존 컬렉션 채택 우선순위

1. **이미 저장소에 있는 컬렉션**: `ansible.posix`(2.1.0), `community.general`(14.0.1). 현재 쓰는 모듈을 그대로 더 많이 활용한다.
2. **공식/벤더 컬렉션·모듈 추가**
   - `community.crypto` — LUKS 검증/관리(LUKS/Secure Boot는 설치 시점 검사 우선)
   - `community.docker` — Docker 호스트 정보·모듈
   - `fedora.linux_system_roles`(공개 Galaxy) / `redhat.rhel_system_roles`(RHEL RPM·Automation Hub) — `timesync`, `kernel_settings`, `firewall`, `selinux`, `sshd`, `sudo`, `journald`, `logging`, `auditd`, `aide`, `storage`, `bootloader`, `nbde_client`, `rhc`. RHEL 계열에서 적극 채택하고, Debian/Ubuntu에는 공통 모듈·자체 태스크를 유지한다.
3. **업계 커뮤니티 검증 역할** — `ansible-lockdown` CIS/STIG, `devsec.hardening`(`os_hardening`, `ssh_hardening`), `geerlingguy.security`/`docker`, `geerlingguy.firewall`, `docker/docker-bench-security`(감사 도구). 통째로 의존하기보다 통제 목록·설정 검증·감사 기준으로 쓰고, 현재 구조와 충돌하지 않는 부분만 채택한다.
4. **자체 구현 최소 유지 영역** — S00 대상 선택·OpenBao 접속/해석, S05+S07의 lockout 가드·`sshd -T` 검증 흐름, S06 조직 ADR-0002 디렉터리/ACL, S12 감시 키 고정 표·드리프트 비교, S13 SSH CA/principals/Boundary, raw 경로(CentOS 6/7 EOL 예외).

### GitHub 인기도 검증 (2026-12-16 조회)

GitHub 스타 수는 공식 Ansible 컬렉션(Ansible 패키지·Galaxy로 배포)에는 과소평가 지표이므로, GitHub 스타·포크와 Galaxy 다운로드 수·최근 릴리스/커밋을 함께 봤다.

| 저장소/컬렉션 | GitHub stars | forks | Galaxy downloads | 최근 활동 | 판정 |
| --- | ---: | ---: | ---: | --- | --- |
| `ansible-collections/community.general` | 1,083 | 1,894 | 296,158,635 | 2026-12-15 | 채택(공식 Ansible 컬렉션) |
| `ansible-collections/ansible.posix` | 213 | 192 | 161,900,661 | 2026-11-16 | 채택(공식 Ansible 컬렉션) |
| `ansible-collections/community.docker` | 264 | 152 | 72,872,060 | 2026-12-14 | 채택(공식 Ansible 컬렉션) |
| `ansible-collections/community.crypto` | 127 | 107 | 51,954,883 | 2026-12-15 | 채택(공식 Ansible 컬렉션) |
| `ansible-collections/community.hashi_vault` | 113 | 83 | 25,159,772 | 2026-12-15 | 선택(OpenBao 호환성 검증 후) |
| `dev-sec/ansible-collection-hardening` | 5,573 | 843 | 5,090,764 | 2026-12-13 | 참고/선택 채택(매우 인기) |
| `ansible-lockdown/RHEL9-CIS` | 224 | 150 | — | 2026-12-08 | 참고(통제·감사 기준) |
| `ansible-lockdown/UBUNTU24-CIS` | 231 | 66 | — | 2026-12-10 | 참고(통제·감사 기준) |
| `ansible-lockdown/DEBIAN12-CIS` | 97 | 25 | — | 2026-12-10 | 참고(통제·감사 기준) |
| `geerlingguy/ansible-role-docker` | 2,311 | 896 | 31.1M(role) | 2026-11-16 | 참고/선택(매우 인기) |
| `geerlingguy/ansible-role-security` | 964 | 215 | 2.0M(role) | 2026-11-01 | 참고(fail2ban·자동 업데이트) |
| `geerlingguy/ansible-role-firewall` | 581 | 220 | — | 2026-12-09 | 선택 참고 |
| `fedora/linux_system_roles` / `redhat.rhel_system_roles` | 28(문서 저장소) | 27 | 3,377,397(업스트림) | 2026-12-14 | 벤더 공식(RHEL 지원·RPM/Automation Hub), GitHub 스타 기준 아님 |
| `willshersystems/ansible-sshd` | 274 | 143 | — | 2026-12-15 | 벤더 채택(Red Hat System Roles sshd 업스트림) |
| `ansible/ansible-lint` | 3,944 | 792 | — | 2026-12-16 | 도구 채택 |
| `ansible/molecule` | 4,177 | 684 | — | 2026-12-15 | 도구 채택 |
| `OpenSCAP/openscap` | 1,873 | 468 | — | 2026-12-10 | 도구 채택 |
| `ComplianceAsCode/content` | 2,875 | 860 | — | 2026-12-16 | 도구 채택 |
| `docker/docker-bench-security` | 9,721 | 1,030 | — | 2026-06-04 | 감사 참고(인기) |
| `MVladislav/ansible-docker` | 9 | 1 | — | 2026-12-16 | **제외: GitHub 인기 기준 미달** |

- `MVladislav/ansible-docker`는 CIS Docker 참고 구현이지만 9 stars·1 fork로 인기 기준을 충족하지 못해 제외했다. Docker는 `community.docker` + `geerlingguy.docker`(2.3k stars, 31M downloads)를 중심에 두고 `docker/docker-bench-security`(9.7k stars)를 감사 기준으로 쓴다.
- RHEL System Roles는 GitHub 스타 수가 낮아 보이지만 Red Hat이 RHEL RPM·Automation Hub로 지원하는 벤더 공식 콘텐츠이며, Galaxy 업스트림(`fedora.linux_system_roles`)도 337만 다운로드·활발한 릴리즈(2.9.0, 2026-12-14)다. "GitHub 인기"보다 "벤더 지원 + 실제 배포 규모"가 강한 근거다.
- 공식 Ansible 컬렉션 4종은 스타 수는 수백 수준이어도 Ansible 패키지·Galaxy에서 각각 5천만~3억 다운로드 규모다.
- ansible-lockdown OS 역할은 스타 100~230 수준으로 중간 정도지만, CIS/STIG 벤치마크 통제 ID·NIST 태그·감사 도구가 있어 통째 채택보다 통제 목록·감사 기준으로 쓰는 것이 적절하다.

### 라이선스·운영 주의

- ansible-lockdown MIT, devsec Apache-2.0, geerlingguy MIT, Red Hat/Linux System Roles는 역할별 GPL/LGPL/MIT 혼합이다.
- `redhat.rhel_system_roles`는 공개 Galaxy가 아니라 RHEL RPM 또는 Red Hat Automation Hub에서 받는다. `collections/requirements.yml`에 추가할 때 설치 경로와 버전 고정을 함께 정한다.
- 커뮤니티 역할은 check mode/멱등성 보장이 역할마다 다르다(ansible-lockdown 일부 역할은 check mode 비보장을 명시). 도입 전 현재 molecule 시나리오와 두 번째 실행 `changed=0` 검증을 통과해야 한다.
- CentOS 6/7은 최신 업계 역할 지원 대상에서 빠져 있다(RHEL7-CIS retired, devsec 최신 EL8+). raw 경로는 이전 기한이 있는 예외로 유지한다.

---

## 5. 기존 감사 문서(B01~B13)와 대응

| 기존 주제 분류 | 실행 순서 범주 |
| --- | --- |
| B01 거버넌스·증적 | S00, S14 |
| B02 수명주기·패치·공급망 | S01, S02 |
| B03 초기 설치·부팅·파일시스템 | S01 |
| B04 패키지·서비스·스케줄러 | S02, S04 |
| B05 커널·프로세스 | S04 |
| B06 계정·인증·PAM | S05 |
| B07 sudo·최소 권한 | S05 |
| B08 SSH·접근 신뢰 | S07, S13 |
| B09 네트워크·방화벽 | S08, S09 |
| B10 MAC·무결성 | S10, S14 |
| B11 로깅·감사·시간 | S03, S11, S12 |
| B12 컨테이너 호스트 | S06 |
| B13 자동화·검증 | S00, S07, S14 |

상세 진단과 우선순위는 `docs/baseline-standards-audit.md`, 표준 매핑은 같은 문서 1~3절을 함께 본다.
