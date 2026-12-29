# OS 베이스라인 표준 모델과 현재 저장소 감사

작성일: 2026-12-16
목적: 업계 표준 기반으로 OS 베이스라인의 범주를 먼저 정의하고, 이 저장소의 현재 구현을 그 범주에 비추어 감사한 뒤 재조정 방향을 정한다. 이 문서는 구현 변경 전에 합의할 기준선이다.

---

## 1. 기준으로 삼는 표준

| 표준 | 이 문서에서 쓰는 용도 |
| --- | --- |
| CIS Critical Security Controls v8.1 | 프로그램 수준의 구성·패치·계정·접근·로그·취약점 관리 통제 (특히 Control 4 Secure Configuration, 5 Account Management, 6 Access Control, 7 Continuous Vulnerability Management) |
| CIS Benchmarks (운영체제별) | OS 설정의 구체적 항목과 Level 1/2 프로파일. RHEL/Rocky/Ubuntu/Debian 등 운영 배포판의 해당 버전 벤치마크를 쓴다 |
| DISA STIG / GPOS SRG | CIS보다 엄격한 고보증 환경. CAT I/II/III와 항목별 설정값을 제공한다 |
| NIST SP 800-53 Rev. 5 | 통제 패밀리 매핑: CM-2/3/5/6/7, AC-2/3/4/6/17, IA-2/4/5, AU-2/3/6/8/9/11/12, SI-2/3/7/16, SC-7/8/12/13/28/45, CP-9, RA-5 |
| NIST SP 800-123 | 서버 보안의 설치·구성·운영 절차와 체크리스트 관점 |
| NIST SP 800-207 | SSH CA·경계 프록시·자격 증명 같은 제로트러스트 접근 신뢰 모델 |
| SCAP 1.2/1.3, OpenSCAP, ComplianceAsCode SCAP Security Guide | 자동 감사·증적으로 베이스라인 충족률을 측정한다. 프로파일 예: `cis_server_l1`, `cis`, `stig`, `anssi_bp28_*` |
| CIS Docker Benchmark | 컨테이너 호스트(Docker daemon·socket·runtime) 기준 |
| Ansible 공식 문서 | 멱등성, check/diff 모드, `validate`, 핸들러, `no_log` 같은 자동화 안전성 기준 |

- 기본 목표는 **CIS Benchmark Level 1 Server**로 두고, 위험도가 높은 시스템에만 Level 2/STIG를 추가한다. Level 2와 STIG 항목은 기능·성능 영향이 있으므로 개별 통제가 아니라 프로파일로 선택한다.
- 벤치마크 버전과 프로파일은 시점에 따라 바뀌므로 이 문서에 고정하지 않는다. 운영할 때 `docs/standards.lock.yml` 같은 잠금 표에 배포판·버전·프로파일·STIG 릴리스·매핑 버전을 고정하고, 갱신 절차와 담당자를 둔다.
- 표준 준수와 별개로, 운영상의 이탈은 **예외 등록부**에 소유자·사유·보상 통제·만료일을 남긴다. 등록되지 않은 이탈은 감사 실패로 본다.

---

## 2. OS 베이스라인 범주 지도

아래 B01~B13은 표준 주제별 진단용 분류다. 실제 플레이북 실행 순서대로 다시 뽑고 기존 업계 컬렉션을 1순위로 배치한 범주는 `docs/baseline-categories.md`(S00~S14)를 본다.

| ID | 범주 | 반드시 포함할 요소 | 대표 표준 | 참고 Ansible 구현 |
| --- | --- | --- | --- | --- |
| B01 | 기준선 거버넌스·예외·증적 | 벤치마크/프로파일 버전 고정, 통제 매핑, 예외 등록부, 변경 통제, 자동 감사 결과 보관, 소유권 | NIST CM-2/CM-3/CM-5/CM-6, CIS Control 4 | OpenSCAP/ComplianceAsCode, ansible-lockdown Audit, USG, ansible-lint/ansible-test |
| B02 | OS 수명주기·패치·공급망 | 지원 OS 매트릭스, EOL 차단, 보안 패치/자동 업데이트, 재부팅 정책, 저장소 GPG 검증, 패키지 출처/버전 정책 | NIST SI-2, CM-7, CIS Control 2/7 | `ansible.builtin.dnf`/`apt`, `deb822_repository`/`yum_repository`, ansible-lockdown CIS, geerlingguy.security |
| B03 | 초기 설치·부팅·파일시스템 | 디스크 암호화, Secure Boot/UEFI, 부트로더 권한, 파티션 분리, 마운트 옵션(`nodev/nosuid/noexec`), `/dev/shm`·`/tmp`, 불용 파일시스템 모듈 차단, 코어 덤프 제한 | CIS 1.1, NIST SC-28/MP-2/AC-3/CM-7 | RHEL System Roles `storage`/`bootloader`/`nbde_client`, `community.crypto.luks_device`, `ansible.posix.mount`, `community.general.parted`, devsec.os_hardening |
| B04 | 패키지·서비스 최소화·작업 스케줄러 | 역할별 패키지 허용 목록, 취약/불필요 패키지 제거, 불필요 서비스 비활성화, cron/at 접근 제한, 패키지 무결성 검증 | CIS 1.2/2, NIST CM-7/CM-7(2), CIS Control 2 | ansible-lockdown CIS, devsec.os_hardening, `ansible.builtin.dnf`/`apt`/`systemd_service`, `ansible.builtin.cron`, `ansible.posix.at`, RHEL System Roles `systemd` |
| B05 | 커널·프로세스 강화 | 네트워크 sysctl, 커널 정보 노출 차단, ptrace/BPF/perf/kexec, ASLR·suid dump·보호 링크/파이프, 커널 모듈 블랙리스트, user namespace·capability 정책 | CIS 1.5, 3.2, 3.3, NIST SC-7/AC-6/SI-16 | `ansible.posix.sysctl`, `community.general.kernel_blacklist`/`modprobe`, RHEL System Roles `kernel_settings`, devsec.os_hardening |
| B06 | 계정·인증·비밀번호(PAM) | 로컬 계정 인벤토리, root/시스템 계정 잠금, 빈 비밀번호·UID 0 검증, 비밀번호 품질·이력·만료, faillock 잠금, PAM, 홈 디렉터리 권한, umask, 배너 | CIS 5.1/5.2, NIST IA-2/4/5, AC-2/6, CIS Control 5/6 | ansible-lockdown CIS, devsec.os_hardening, `ansible.builtin.user`/`group`, `community.general.pamd`/`pam_limits`, `ansible.posix.authorized_key` |
| B07 | 권한 상승·sudo | 최소 권한 sudoers, NOPASSWD 예외 범위, 명령 제한, timestamp/logfile, `use_pty`, 입력/출력 로깅, `su` 제한, sudoers 파일 권한 | CIS 5.3, NIST AC-6/AC-6(1), AU-2 | RHEL System Roles `sudo`, `community.general.sudoers`, ansible-lockdown CIS |
| B08 | 원격 접속·SSH·접근 신뢰 | sshd 지시어, 암호화 정책, drop-in 포함 유효 설정 검증, 설정/호스트 키 권한, 접속 주체 제한, fail2ban/IDS, SSH CA·principals·경계 메타데이터, 자동화 접속 호스트 키 검증 | CIS 5.2, NIST AC-17/IA-2/SC-8, SP 800-207 | RHEL System Roles `sshd`, devsec.ssh_hardening, `ansible.posix.authorized_key`, geerlingguy.security, ansible-lockdown CIS/STIG (CA/Boundary는 자체 구현 + `community.hashi_vault`) |
| B09 | 네트워크·호스트 방화벽 | 기본 거부 인바운드(및 정책에 따른 아웃바운드), 포트/서비스 허용 목록의 양방향 동기화, IPv4/IPv6 동등성, 존/출발지 분리, 로깅, 영속성, 컨테이너 방화벽 연동 | CIS 3.4, NIST SC-7/SC-7(5)/AC-4 | `ansible.posix.firewalld`, RHEL System Roles `firewall`, `community.general.ufw`, `ansible.builtin.iptables`, ansible-lockdown CIS/STIG |
| B10 | MAC·격리·무결성 | SELinux enforcing/AppArmor, 거부 이벤트 감사, SUID/SGID·세계 쓰기 가능 파일·capability 점검, AIDE/파일 무결성 모니터링, 패키지 무결성 검증 | CIS 1.6, NIST AC-3(3)/AC-6/SI-3/SI-7 | RHEL System Roles `selinux`/`aide`/`fapolicyd`, `ansible.posix.selinux`/`seboolean`, `community.general.apparmor`, ansible-lockdown CIS |
| B11 | 로깅·감사·시간 동기화 | auditd 패키지·규칙·불변성·실패 시 동작, journald 영구 저장과 한도, rsyslog 설정·권한·원격 전송(TLS), 로그 파일 권한·로테이션, 신뢰 시간원(NTS/내부), 중앙 수집 연계 | CIS 4, NIST AU-2/3/6/8/9/11/12, SC-45 | RHEL System Roles `auditd`/`logging`/`journald`/`timesync`/`tlog`, ansible-lockdown CIS/STIG, devsec.os_hardening |
| B12 | 컨테이너 호스트(Docker) | 공식 저장소와 GPG 지문 검증, daemon.json 하드닝, socket/디렉터리 권한, rootless/user namespace 정책, containerd 설정, 이미지 신뢰·스캔 연계, docker 그룹 위험 관리 | CIS Docker Benchmark, NIST CM-6/SC-7/AC-6 | `community.docker`(모듈), geerlingguy.docker(설치·설정), docker/docker-bench-security(감사 참고), 데몬 하드닝은 자체 구현 |
| B13 | 자동화 안전성·검증·운영 | 멱등성, check/diff, 원자적 쓰기와 사전 검증, 최소 권한 자동화 자격 증명, 비밀 `no_log`, 대상 허용 목록·상한, 롤백/비상 접속, 표준 대비 자동 감사, CI 회귀 | NIST CM-3/CM-5/SA-11, Ansible 문서 | `ansible-lint`, `ansible-test`, Molecule, ansible-lockdown Audit/Syver, OpenSCAP/ComplianceAsCode, `pytest-testinfra` |

### B01 기준선 거버넌스·예외·증적

- 현재: `docs/spec/*.md`와 Spec ID, `scripts/validate_specs.py`, 고정 표가 태스크·테스트를 1:1로 묶는 구조는 강점이다. 그러나 표준 항목 ID(CIS 규칙 번호, NIST 통제, STIG ID) 매핑이 없고, 벤치마크 버전 고정표·예외 등록부·자동 준수 감사 결과가 없다.
- 부족: OS별 목표 프로파일/버전 선정과 갱신 절차, 통제 추적성 매트릭스, 예외(소유자/사유/보상 통제/만료), OpenSCAP 등으로 측정한 충족률과 증적 보관, 변경 승인·감사 기록.

### B02 OS 수명주기·패치·공급망

- 현재: 패키지는 `state: present`로 설치만 하고 OS 보안 패치·자동 업데이트·재부팅 정책이 없다. 지원 OS 버전을 검증하는 게이트가 없다. CentOS 6/7 raw 경로는 EOL OS를 계속 지원한다.
- 현재: Docker 저장소는 RedHat은 `gpgcheck: true`지만, Debian은 공개 키를 URL에서 받아 지문(fingerprint) 확인 없이 `signed-by`로 쓴다. 시스템 저장소 서명/키 검증은 저장소 관리 범위 밖이다.
- 부족: 지원 OS 매트릭스와 EOL/미지원 OS 차단 또는 명시적 경고, 보안 저장소 서명 검증, 패치 자동화(`dnf-automatic`/`unattended-upgrades` 또는 외부 패치 체계와의 핸드오프), 커널 재부팅/livepatch 정책, 패키지 버전 고정·재현성 정책, EOL 예외의 이전 기한.

### B03 초기 설치·부팅·파일시스템

- 현재: 타임존·패키지·sysctl tuning만 있고 파일시스템/부팅 하드닝이 사실상 없다.
- 부족: 디스크 암호화(LUKS/TPM)와 Secure Boot의 설치 시점 요구사항, 부트로더 설정 파일 권한/비밀번호, 별도 파티션(`/var`, `/var/log`, `/var/log/audit`, `/home` 등) 확인, `/tmp`·`/var/tmp`·`/dev/shm`·`/home` 마운트 옵션, sticky bit, 불용 파일시스템 모듈(`cramfs`, `freevxfs`, `jffs2`, `hfs`, `hfsplus`, `squashfs`, `udf` 등) 및 USB 저장장치 정책, 코어 덤프 제한(`fs.suid_dumpable=0`, limits `core 0`), 세계 쓰기 가능/SUID/SGID 파일 점검.
- 주의: 파티션 재구성·암호화는 이미 설치된 호스트에 사후 적용할 수 없다. 설치 전 체크리스트(또는 이미지 빌드 단계)와 설치 후 검증 태스크를 분리해야 한다.

### B04 패키지·서비스 최소화·작업 스케줄러

- 현재: `wget`, `git`, `vim`, `ripgrep`, `bat`, `net-tools`, `chrony`, `jq`, `ca-certificates`, `tar`, `gzip`, `sudo`를 기본 설치한다. 불필요·취약 패키지 제거, 불필요 서비스 비활성화, cron/at 접근 제한은 없다.
- 부족: 역할별 패키지 최소화, telnet/rsh/tftp/ypbind/xinetd 등 레거시 서비스 제거, 불필요 systemd 서비스 비활성화(cups, avahi, bluetooth 등), `/etc/cron.allow`/`at.deny`와 cron 파일 권한, `rpm -Va`/`debsums` 같은 패키지 무결성 검증.
- 참고: 현재 패키지 목록은 "공통 운영 도구"에 가깝다. 서버 역할별 프로필로 분리할지, 공통 도구를 유지할지 정책 결정이 필요하다.

### B05 커널·프로세스 강화

- 현재: `fs.protected_hardlinks`, `fs.protected_symlinks`, `kernel.randomize_va_space=2`와 성능성 sysctl이 있다. 네트워크·커널 보안 sysctl의 상당수가 빠져 있다.
- 부족: `rp_filter`, `accept_redirects`, `secure_redirects`, `send_redirects`, `accept_source_route`, `log_martians`, `icmp_echo_ignore_broadcasts`, `tcp_syncookies`, IPv6 redirect/source-route/RA, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.kexec_load_disabled`, `kernel.yama.ptrace_scope`, `kernel.unprivileged_bpf_disabled`, `kernel.perf_event_paranoid`, `fs.suid_dumpable`, `fs.protected_fifos`, `fs.protected_regular`, `vm.mmap_min_addr`, 커널 모듈 블랙리스트, user namespace 정책.
- 현재 `net.ipv4.ip_forward`를 고정하지 않는다. Docker/컨테이너 호스트는 forwarding이 필요하므로, 표준 값을 전체 호스트에 일괄 적용하면 안 되고 노드 역할별 프로파일이 필요하다. IPv6도 `disable_ipv6` 토글만 있고 방화벽·감사와 일관된 정책이 없다.
- 개선: 성능 튜닝(`baseline_common_sysctl_settings`)과 보안 하드닝(sysctl)을 분리하고, 적용 후 실제 커널 값이 선언과 같은지 검증한다.

### B06 계정·인증·비밀번호(PAM)

- 현재: OpenBao/인벤토리에서 계정을 만들고 그룹·sudo·SSH 키 배포/철회를 관리한다. 계정 삭제 시 sudo drop-in을 지우는 방어도 좋다.
- 부족: root/시스템 계정 잠금과 nologin 확인, UID 0 중복·빈 비밀번호·레거시 `+` 항목 점검, `login.defs` 비밀번호 만료/경고/umask/해시 알고리즘, `pam_pwquality`(길이·복잡도·재시도), `pam_pwhistory`, `pam_faillock`(로컬/SSH 공통 잠금), 기본 umask와 홈 디렉터리/도트 파일 권한, 비밀번호 미설정 계정 상태, 로컬 계정 인벤토리와 미선언 UID>=1000 계정 탐지, 로그인 배너(`/etc/issue`, `/etc/issue.net`, sshd Banner), `su` 제한.
- 현재 기본 `PasswordAuthentication: yes`와 결합하면 비밀번호 정책 부재가 실제 노출로 이어진다. 키/CA 기반 운영과 일관되게 비밀번호 인증 정책을 먼저 결정해야 한다.

### B07 권한 상승·sudo

- 현재: 모든 admin 성격 계정(`tier=admin` 또는 `sudo=true`)에 `NOPASSWD:ALL`을 배포한다(COMMON-014). `SEC-014`는 timestamp timeout과 logfile을 설정한다.
- 이탈: CIS/STIG의 최소 권한·재인증 원칙과 정면으로 다르다. 자동화 계정이 아니면 대화형 관리자에게 sudo 비밀번호 재인증을 요구하고, 명령 범위를 제한하는 것이 표준이다.
- 부족: `Defaults use_pty`, `log_input`/`log_output`(정책에 따라), `passwd_tries`, `!visiblepw`, `env_reset`, `secure_path`, `/etc/sudoers`와 `/etc/sudoers.d` 권한 강제, sudo 그룹 구성원 감사, `su`/polkit 제한, NOPASSWD 예외의 계정·명령 단위 제한.

### B08 원격 접속·SSH·접근 신뢰

- 현재: `PermitRootLogin no`, `MaxAuthTries 3`, `ClientAlive*`, `PubkeyAuthentication yes`, `sshd -t` 검증, 출발지 제한 블록과 lockout 가드(`sshd -T -C` 후 롤백), OpenBao SSH CA 공개키·AuthorizedPrincipalsFile·계정별 principals, Boundary 노드 메타데이터가 있다. 접근 제어 설계는 SP 800-207 방향과 잘 맞는다.
- 이탈: `PasswordAuthentication: yes`가 기본이다. CA/키 기반 접근이 이미 있으므로 기본값을 `no`로 하고, 예외 호스트만 명시적으로 허용하는 것이 표준이다.
- 부족한 sshd 항목: `PermitEmptyPasswords no`, `KbdInteractiveAuthentication no`, `UsePAM`, `X11Forwarding no`, `AllowAgentForwarding no`, `AllowTcpForwarding`/`PermitTunnel`/`GatewayPorts no`, `PermitUserEnvironment no`, `IgnoreRhosts`/`HostbasedAuthentication no`, `LoginGraceTime`, `MaxStartups`, `MaxSessions`, `LogLevel`, `Banner`, `AllowUsers`/`AllowGroups`, 암호화 스위트(`Ciphers`/`MACs`/`KexAlgorithms`/`HostKeyAlgorithms` 또는 RHEL crypto-policy 정책).
- drop-in: `SEC-001-DROPIN`은 `01-permitrootlogin.conf` 한 파일만 지운다. RHEL 9 계열은 `/etc/ssh/sshd_config.d/*.conf`가 먼저 읽혀 메인 설정을 덮어쓸 수 있다. 모든 drop-in을 관리하거나 `sshd -T`로 유효 설정을 표준과 대조해야 한다.
- 권한: `/etc/ssh/sshd_config`(0600), 호스트 키(0600)와 공개키(0644), 디렉터리 권한을 강제하지 않는다.
- 자동화 접속: `playbooks/baseline.yml`이 `StrictHostKeyChecking=no`와 `UserKnownHostsFile=/dev/null`을 쓴다. 부트스트랩 예외라도, 표준 자동화 채널은 known_hosts 또는 SSH CA로 호스트 키를 검증해야 한다.
- fail2ban: 설치 실패를 `failed_when: false`로 삼키고 선택적으로 동작한다. 표준 기준선에서는 필수 여부를 명시하고, 실패를 조용히 성공으로 보고하지 않아야 한다.
- CA/경계: principals 기본값이 `admin` 하나로 넓다. OpenBao 측 인증서 TTL·principal 발급 정책, 비상 접속(break-glass) 키의 소유·회전·보관 절차를 저장소 문서와 연결해야 한다. CentOS 6는 CA 미지원 경고만 있으므로 EOL 예외로 명시한다.

### B09 네트워크·호스트 방화벽

- 현재: Debian UFW(기본 deny incoming, 허용 포트, 출발지 제한), RedHat firewalld(인터페이스 존, 소스 존, rich rule, 기본 서비스 정리, Docker egress 정책), raw iptables, `firewall_unmanaged` 그룹, SSH 출발지 제한과 lockout 가드가 있다.
- 부족/이탈:
  - 방화벽 규칙이 **추가만 하고 오래된 허용 포트/서비스를 회수하지 않는다**. 변수에서 포트를 빼도 이전 허용 규칙이 남는다. 선언 상태와 양방향으로 맞추는 조정(reconcile)이 필요하다.
  - UFW는 기본 방향/로깅/IPv6 정책이 명시적이지 않고, raw iptables 경로는 IPv4만 다룬다. IPv6 방화벽 정책 부재.
  - firewalld 존의 기본 target(`DROP`/`REJECT`)과 기본 존을 명시적으로 검증하지 않는다.
  - `SEC-006-MASQ`, `SEC-018`은 shell에서 `changed_when: false`, `failed_when: false`로 실행되어 실패·변경이 감사에 드러나지 않는다.
  - 아웃바운드 제한은 보통 Level 2/정책 사항이므로 기본값과 예외를 문서화해야 한다.
- fail2ban은 SSH 소스 제한·방화벽과 역할이 겹치므로 "필수 vs 선택"과 실패 시 동작을 정해야 한다.

### B10 MAC·격리·무결성

- 현재: RHEL 계열 SELinux를 다루지만 기본값이 `permissive`다. Debian/Ubuntu AppArmor 상태는 관리하지 않는다.
- 결정: SELinux 기본값은 조직 정책에 따라 `permissive`를 유지한다. 호스트·역할 옵션으로 `enforcing`을 선택할 수 있다. 기본 `permissive`는 CIS/STIG 표준 이탈이므로 표준 잠금표·예외/정책 결정 기록에 남긴다.
- 부족: AppArmor enforce 상태 검증, AIDE 등 파일 무결성 모니터링 설치·스케줄·초기 DB, `rpm -Va`/`debsums` 패키지 무결성 검사, SUID/SGID·파일 capability·세계 쓰기 가능 파일 인벤토리, 코어 덤프/MAC 거부 감사.
- 컨테이너 호스트는 별도로 user namespace, seccomp, no-new-privileges, SELinux/AppArmor 라벨 정책이 필요하다(B12).

### B11 로깅·감사·시간 동기화

- 현재: auditd 규칙 템플릿은 감시 키 고정 표와 테스트로 잘 관리되고, 적재 규칙과 선언의 drift 비교(SEC-083), 로그 회전 한도(SEC-081), journald 영구 저장(SEC-053/054), chrony 설정이 있다.
- 이탈/부족:
  - auditd 패키지를 설치하지 않고, 디렉터리/서비스가 없으면 조용히 건너뛴다. 표준 베이스라인에서는 auditd가 기본 필수다.
  - `audit.rules`에 `-e 2` 불변 모드가 없다. 운영 제약(규칙 변경 시 재부팅)을 검토해 정책으로 정해야 한다.
  - `/etc/audit/auditd.conf`의 실패 시 동작(`space_left_action`, `admin_space_left_action`, `max_log_file_action`, `disk_full_action`, `disk_error_action`), `flush`/`freq`, 로그 형식 등이 빠져 있다.
  - `/var/log/audit`와 감사 로그 파일 권한·소유, `/var/log` 주요 로그 권한, `wtmp`/`btmp`/`lastlog`/`utmp` 권한을 강제하지 않는다.
  - rsyslog 설정·원격 전송(TLS)·로테이션은 전혀 관리하지 않는다. journald도 `Storage`만 설정하고 보존 한도·압축·전송 정책이 없다.
  - 시간 동기화는 chrony 설정이 있으나 기본 NTP가 공개 풀/서버이고, 내부 신뢰 시간원·NTS 인증·시간원 검증 정책이 없다. 시간 변경 감사 규칙은 이미 있으므로 일관된다.
  - 중앙 로그 수집/알림 연계는 이 저장소 밖(`infra-automation`, OpenObserve 등)이지만, 감사 키 표와의 핸드오프 계약은 잘 정의되어 있다. 전송 경로 설정 자체를 누가 맡는지 명시해야 한다.

### B12 컨테이너 호스트(Docker)

- 현재: 공식 Docker 저장소 사용, 충돌 패키지 제거, `daemon.json`(json-file 로그 크기/라벨, `live-restore`, `userland-proxy: false`, `iptables: true`, 로컬 메트릭), `dockermgmt` GID 2000/`dockersvc` UID 2000, 디렉터리 ACL/umask, 운영 계정 그룹 관리가 있다.
- 이탈/부족:
  - `daemon.json`에 `"experimental": true`가 켜져 있다. 실험 기능 전체를 켜는 것은 최소 기능 원칙에 어긋난다. 메트릭 요구와 분리해 검토한다.
  - CIS Docker Benchmark 호스트/데몬 항목 중 `icc: false`, `no-new-privileges`, `userns-remap`(또는 rootless), `selinux-enabled`(RHEL), seccomp 프로파일, storage driver/기본 ulimit, audit/authorization plugin 설정이 없다.
  - `/var/run/docker.sock` 권한과 docker 그룹이 사실상 root 동등 권한이라는 위험을 문서화/통제하지 않는다. `dockersvc`도 docker 그룹에 속한다.
  - Debian GPG 키 지문 검증 부재, 패키지 버전 고정/패치 정책 부재, containerd 설정 하드닝 부재.
  - 이미지 서명·스캔·레지스트리 신뢰는 애플리케이션/배포 계층 경계로 문서화하고 핸드오프를 정해야 한다.

### B13 자동화 안전성·검증·운영

- 현재: 멱등성(`changed=0`)과 molecule 시나리오, `ansible-lint`, Spec ID 1:1 검증, 고정 표 테스트, 대상 허용 목록·제외·상한(`provision_max_hosts`), 넓은 실행의 check/diff 기본화, OpenBao 자격 증명 격리와 `no_log`, sshd `validate`, 방화벽/SSH lockout 가드, raw 경로가 강하다.
- 부족:
  - 표준 대비 적합성을 기계적으로 측정하지 않는다. OpenSCAP/SSG 스캔을 CI·molecule 또는 정기 감사에 연결하지 않는다.
  - Spec ID는 내부 추적용일 뿐 표준 통제 ID와 연결되지 않는다.
  - `failed_when: false`(fail2ban, SELinux, firewalld shell, raw probe 등)로 정책 태스크의 실패를 숨기는 곳이 많다. "의도적 선택"과 "조용한 실패"를 구분해야 한다.
  - 지원 OS 게이트가 없고, raw 경로는 check 모드에서 변경 태스크를 건너뛰며, Docker 일부 태스크도 check 모드에서 생략된다. 미리보기 한계를 문서화하고 표준 검증은 별도 감사 모드로 보완해야 한다.
  - 자동화 접속의 SSH 호스트 키 검증이 꺼져 있다(B08).
  - 표준 준수 증적을 남기는 주기적 drift/audit 실행 주체가 저장소 책임인지 `infra-automation` 핸드오프인지 정해야 한다. 현재 README는 사람이 수동 실행한다.

### 설치·플랫폼 경계(저장소 밖 또는 제조 시점)

- 설치 시점/이미지: LUKS/TPM 디스크 암호화, Secure Boot, 부트로더 정책, 파티션 레이아웃, 초기 이미지 패키지 최소화.
- 플랫폼/운영 계층: 하이퍼바이저·클라우드 보안 그룹, EDR/호스트 에이전트(`ansible-provisioning`), 취약점 스캐너, 백업/복구, CMDB/자산 인벤토리, 침해 대응, 비밀 관리 운영 정책.
- 이 요소들은 저장소가 직접 적용하지 않더라도 **베이스라인 완료 조건과 핸드오프 계약**에 포함해야 한다. 현재 완료 표식(Automation Identity SSH 접속)은 접속 가능성만 정의하므로, 표준 위반 예외와 미완료 항목이 남아 있지 않은지 완료 조건을 보강할 필요가 있다.

---

## 3. 범주별 참고 Ansible 구현 조사

"공식/벤더"는 Ansible 프로젝트·Red Hat·Canonical·DISA/ComplianceAsCode가 배포·지원하는 콘텐츠, "커뮤니티 검증"은 벤치마크 구현으로 널리 쓰이지만 공급자 지원이 아닌 콘텐츠다. 역할을 그대로 채택하기보다 우리 저장소의 OpenBao 설정 해석·lockout 가드·Spec ID·check/diff·양 OS 매트릭스에 맞는 부분만 채택하거나 감사 기준(oracle)으로 쓰는 것을 전제로 조사했다.

| 범주 | 공식/벤더 콘텐츠 | 커뮤니티 검증 콘텐츠 | 핵심 모듈·컬렉션 | 적용 메모 |
| --- | --- | --- | --- | --- |
| B01 거버넌스·증적 | OpenSCAP + ComplianceAsCode SCAP Security Guide(`scap-security-guide` RPM, `ssg-*-ds.xml`, 프로파일별 Ansible 플레이북 생성), Ubuntu USG(`usg audit`/`usg fix`, Landscape USG profiles), DISA Cyber Exchange STIG Ansible zip, `ansible-lint`, `ansible-test` | ansible-lockdown `*-Audit` 저장소(Syver/Goss), ComplianceAsCode 생성 플레이북 | `ansible.builtin.command`/`assert`, SCAP/USG CLI | 예외 등록부·표준 매핑·증적 수집을 해 주는 공식 Ansible 역할은 없다. 벤치마크 버전을 잠그고 감사 실행을 별도 모드/플레이북으로 둔다. USG는 Ubuntu Pro 구독이 필요하다 |
| B02 수명주기·패치·공급망 | `ansible.builtin.dnf`/`apt`/`package`, `deb822_repository`/`apt_repository`/`yum_repository`, `rpm_key`, RHEL System Roles `rhc`(구독/Insights) | ansible-lockdown CIS 역할의 저장소·업데이트 통제, `geerlingguy.security`(Debian/Ubuntu unattended-upgrades, 재부팅 예약 변수) | `ansible.builtin.package_facts`, `ansible.builtin.dnf`/`apt`, `get_url`(checksum), `rpm_key`, `deb822_repository` | OS 패치·재부팅을 책임지는 공식 크로스 배포판 역할은 없다. `devsec.os_hardening`은 문서에 패치·업데이트를 하지 않는다고 명시한다. Docker GPG는 지문 검증 태스크를 따로 둔다 |
| B03 초기 설치·부팅·파일시스템 | RHEL System Roles `storage`, `bootloader`, `nbde_client`(업스트림 `fedora.linux_system_roles`), `community.crypto.luks_device` | ansible-lockdown CIS 초기 설정/파일시스템 구역, `devsec.os_hardening`(미사용 파일시스템 모듈 차단, 코어 덤프, umask) | `community.crypto.luks_device`, `ansible.posix.mount`, `community.general.parted`/`filesystem`, `community.general.pam_limits` | 디스크 암호화·파티션 분할은 설치 시점 작업이라 이미 설치된 호스트에 사후 적용하지 않는다. Secure Boot 키 등록은 1차 Ansible 역할이 없어 이미지/펌웨어 단계와 `bootctl`/`mokutil` 검증으로 다룬다 |
| B04 패키지·서비스·스케줄러 | `ansible.builtin.dnf`/`apt`/`package`, `ansible.builtin.systemd_service`, `service_facts`, `ansible.builtin.cron`, `ansible.posix.at`, RHEL System Roles `systemd` | ansible-lockdown CIS Section 2 Services, `devsec.os_hardening`(xinetd·inetd·tftp-server·ypserv 제거, 불용 파일시스템 차단) | `ansible.builtin.package_facts`, `service_facts`, `systemd_service`, `cron`, `ansible.posix.at` | `ansible.posix.at`은 at 예약용이고 `at.deny`/`cron.allow` 정책은 파일 템플릿으로 관리한다. 역할별 패키지 허용 목록을 먼저 정해야 한다 |
| B05 커널·프로세스 | `ansible.posix.sysctl`, `community.general.kernel_blacklist`, `community.general.modprobe`, RHEL System Roles `kernel_settings` | `devsec.os_hardening`(sysctl 하드닝, 불용 모듈 차단), ansible-lockdown CIS 커널 파라미터·모듈 구역 | `ansible.posix.sysctl`, `community.general.kernel_blacklist`/`modprobe` | Docker 호스트는 `net.ipv4.ip_forward=1`이 필요하므로 노드 역할별 sysctl 프로파일을 나눈다. 적용 뒤 라이브 값이 선언과 같은지 검증한다 |
| B06 계정·인증·PAM | `ansible.builtin.user`/`group`, `ansible.posix.authorized_key`, `community.general.pamd`, `community.general.pam_limits` | ansible-lockdown CIS 계정/PAM 구역, `devsec.os_hardening`(PAM 비밀번호 품질, 시스템 계정, umask, 홈·shadow 권한) | `ansible.builtin.user`/`group`, `community.general.pamd`/`pam_limits`, `ansible.builtin.template`/`lineinfile` | 계정·PAM 전체를 한 번에 맡는 공식 역할은 없다. RHEL은 `authselect`, Debian/Ubuntu는 `common-auth`/`system-auth` 차이가 있고 `community.general.pamd`는 authselect 프로파일을 다루지 않는다는 제약이 있다. `devsec.os_hardening`은 비밀번호 만료가 SSH 키 로그인을 막을 수 있다고 경고한다 |
| B07 권한 상승·sudo | RHEL System Roles `sudo`(업스트림 `fedora.linux_system_roles.sudo`), `community.general.sudoers`(visudo 검증, check mode 전체 지원), `ansible.builtin.copy`+`validate: visudo -cf %s` | ansible-lockdown CIS sudo 구역 | `community.general.sudoers`, `ansible.builtin.copy`/`template` | 현재 저장소의 `copy`+`visudo` 방식도 표준적이다. `sudoers` 모듈의 `defaults` 옵션으로 `use_pty`·로그 정책을 표현할 수 있다 |
| B08 SSH·접근 신뢰 | RHEL System Roles `sshd`(업스트림 `willshersystems/ansible-sshd`), `ansible.posix.authorized_key`; OpenBao/Vault API는 `community.hashi_vault`(OpenBao 호환성 검증 필요) | `devsec.hardening.ssh_hardening`(OpenSSH 5.3+ 지향, `sshd -T` 검증, 0600 권한, 암호화 목록, moduli 점검; 최신 지원 OS는 EL8+/Ubuntu 22·24/Debian 12·13), ansible-lockdown CIS/STIG SSH 구역, `geerlingguy.security`(fail2ban) | `ansible.posix.authorized_key`, `community.general.pamd`(sshd PAM), `template`/`lineinfile`+`validate: sshd -t` | `sshd` 계열 역할은 sshd_config 전체를 템플릿으로 덮는 경우가 많아 현재 `Match Address` 블록·CA 지시어·drop-in 관리와 충돌할 수 있다. 설정 항목과 검증 방법의 참고로 쓰고, CA/principals/Boundary는 자체 롤을 유지한다. Boundary는 공식 Ansible 컬렉션이 없다 |
| B09 네트워크·방화벽 | `ansible.posix.firewalld`/`firewalld_info`, RHEL System Roles `firewall`, `community.general.ufw`, `ansible.builtin.iptables` | ansible-lockdown CIS/STIG 방화벽 구역(배포판별 UFW/firewalld/nftables/iptables), `geerlingguy.firewall`(간단한 커뮤니티 역할), `geerlingguy.security`(fail2ban) | `ansible.posix.firewalld`, `community.general.ufw`, `ansible.builtin.iptables` | 모듈은 규칙 추가에 강하고 스테일 규칙 회수는 직접 구현해야 한다(`firewalld_info`로 현재 규칙과 대조). IPv6는 UFW/firewalld와 별도로 `ip6tables` 경로를 검증한다 |
| B10 MAC·무결성 | RHEL System Roles `selinux`, `aide`, `fapolicyd`(버전별 제공 확인), `ansible.posix.selinux`/`seboolean`, `community.general.apparmor` | ansible-lockdown CIS MAC 구역, `devsec.os_hardening`(SELinux 활성화, SUID/SGID 제거—업무 영향 검토 필요) | `ansible.posix.selinux`/`seboolean`, `community.general.apparmor`, RHEL System Roles `aide` | AIDE는 설치·초기화·정기 점검(`aide --init`/스케줄)까지 설계해야 한다. AppArmor는 프로파일 개별 강제와 거부 로그 확인이 필요하다 |
| B11 로깅·감사·시간 | RHEL System Roles `auditd`, `logging`(rsyslog, 로컬/원격/Elasticsearch 출력), `journald`, `timesync`, `tlog`, `ansible.builtin.template`/`file` | ansible-lockdown CIS/STIG 감사·로깅 구역, `devsec.os_hardening`(auditd 설치·설정) | RHEL System Roles `auditd`/`logging`/`journald`/`timesync`, `ansible.builtin.template`/`lineinfile`/`file` | `auditd` 역할은 RHEL System Roles의 최근 추가분이라 컬렉션/RPM 버전을 확인한다. 현재 저장소의 감시 키 고정 표·drift 비교·`augenrules --load` 핸들러가 더 구체적이므로 규칙 본문은 유지하고 `auditd.conf`·패키지 설치·로깅 쪽만 참고/채택한다. `logging` 역할 도입 시 journald→rsyslog 핸들러 순서와 검증 테스트를 유지해야 한다 |
| B12 컨테이너 호스트 | `community.docker`(모듈·플러그인; 하드닝 역할은 아님), Docker 공식 저장소 문서 | `geerlingguy.docker`(GitHub 2.3k stars, Galaxy 31M downloads; 저장소·패키지·서비스·`daemon.json` 변수, rootless extras; CIS 하드닝 역할 아님), `docker/docker-bench-security`(GitHub 9.7k stars; 공식 Docker 벤치마크 감사 도구) | `community.docker.docker_host_info` 등, `get_url`(지문/체크섬 검증), `template` | CIS Docker 데몬 하드닝을 완전히 제공하는 공식 역할은 없다. 인기 기준 미달인 `MVladislav/ansible-docker`(9 stars)는 제외했다. 현재 저장소의 조직 표준(ADR-0002 디렉터리/ACL, `dockermgmt`/`dockersvc`)은 유지하고 데몬 설정·socket·GPG 검증만 보완한다 |
| B13 자동화·검증 | `ansible-lint`, `ansible-test`(컬렉션 sanity/unit/integration), ansible-core `--check --diff`, `ansible.builtin.assert`/`stat`/`command`, Molecule | ansible-lockdown `*-Audit`(Syver/Goss), OpenSCAP/ComplianceAsCode 스캔, `pytest-testinfra` | `ansible.builtin.assert`, Molecule, OpenSCAP/USG CLI | 표준 충족률 측정은 변경 플레이와 분리된 감사 모드로 둔다. 현재 저장소의 `validate_specs.py`·고정 표·molecule·idempotence 검사는 유지하고 감사 도구를 CI/정기 실행에 연결한다 |

### 재사용 판단 기준

- **Ansible 유지 컬렉션 모듈을 우선한다.** `ansible.posix`, `community.general`, `community.crypto`, `community.docker` 같은 컬렉션은 공식 문서·테스트 체계가 있고 우리 롤에 부분 적용하기 쉽다.
- **Red Hat System Roles는 RHEL 계열 전용으로 본다.** `redhat.rhel_system_roles`는 RHEL RPM 또는 Red Hat Automation Hub에서 제공되고(공개 Galaxy의 업스트림 컬렉션은 `fedora.linux_system_roles`), Debian/Ubuntu 경로는 대체하지 못한다. 도입 시 `collections/requirements.yml`에 버전을 고정하고 CI 설치 경로를 정해야 한다.
- **ansible-lockdown/devsec은 감사 기준과 통제 인벤토리로 활용한다.** 두 프로젝트 모두 OS별·통제별 태그(CIS ID, NIST 참조, level 태그)와 감사 콘텐츠를 제공하므로, 우리 Spec 표와 표준 매핑을 만들 때 누락 통제를 찾는 기준으로 쓰고, 역할을 통째로 넣기보다 필요한 태스크만 검토해 흡수한다.
- **EOL/특수 경로는 기존 구현을 유지한다.** CentOS 6/7은 공식·커뮤니티 최신 역할의 지원 대상에서 빠지거나(RHEL7-CIS retired, devsec 최신은 EL8+) raw 경로가 필요하다. CentOS 6/7에 맞는 이전 버전 역할을 끌어오지 말고 이전 기한을 정한 예외로 둔다.
- **충돌 확인이 필요한 지점**: `sshd` 역할(전체 템플릿 vs 현재 `match` 블록/drop-in/CA), `devsec.os_hardening`의 SUID 제거·`ip_forward` 덮어쓰기, 패치 업데이트를 하지 않는 정책, RHEL `authselect` vs `pamd`, auditd 불변 규칙(`-e 2`)과 `augenrules --load` 재적용, USG의 Ubuntu Pro 구독·Landscape 의존성.
- **라이선스/공급망**: ansible-lockdown은 MIT, devsec는 Apache-2.0, geerlingguy는 MIT, Red Hat System Roles는 역할별 GPL/LGPL/MIT 혼합이다. 현재 저장소 라이선스와 호환되지만, 컬렉션 버전 고정·출처 검증·CI 재현성을 함께 갖춰야 한다.

---

## 4. 현재 저장소 종합 평가

| 범주 | 상태 | 요약 |
| --- | --- | --- |
| B01 거버넌스·증적 | △ | 내부 추적성은 강하나 표준 매핑·버전 고정·예외 등록부·자동 감사 없음 |
| B02 수명주기·패치·공급망 | ✗ | 패치/자동 업데이트·OS 게이트 없음, EOL raw 경로, Docker 키 지문 검증 없음 |
| B03 설치·부팅·파일시스템 | ✗ | 마운트 옵션·모듈 차단·부트/디스크 암호화·코어 덤프 없음 |
| B04 패키지·서비스·스케줄러 | △ | 고정 패키지 설치만 있고 최소화·서비스 정리·cron/at 없음 |
| B05 커널·프로세스 | △ | 일부 보안/성능 sysctl뿐, 핵심 하드닝·모듈 차단 없음 |
| B06 계정·인증·PAM | △ | 계정/키 수명주기는 좋으나 비밀번호 정책·PAM·잠금·root/system 점검 없음 |
| B07 sudo·최소 권한 | ⚠ 이탈 | 모든 관리자에 `NOPASSWD:ALL`, sudoers 하드닝 부족 |
| B08 SSH·접근 신뢰 | ⚠/△ | CA·출발지 가드는 강하나 비밀번호 인증 허용, sshd 항목·drop-in·호스트 키 검증 부족 |
| B09 네트워크·방화벽 | △ | 기본 거부·존·가드 있으나 추가 전용 규칙, IPv6 공백, 실패/변경 숨김 |
| B10 MAC·무결성 | ⚠/✗ | SELinux permissive(조직 정책 유지·enforcing 옵션), AppArmor·FIM·무결성 검증 없음 |
| B11 로깅·감사·시간 | △ | 감사 규칙·drift 비교는 강하나 auditd 미설치·설정/권한·rsyslog·NTS 공백 |
| B12 컨테이너 호스트 | △ | 저장소·로그·디렉터리 규약은 있으나 데몬 하드닝·지문 검증·socket 정책 부족 |
| B13 자동화·검증 | ✓/△ | 엔지니어링 통제는 강하나 표준 감사·표준 매핑·OS 게이트·조용한 실패 보완 필요 |

---

## 5. 재조정 원칙과 우선순위

### 원칙

1. **표준을 먼저 고정한다.** 배포판별 목표 프로파일(CIS L1 Server 기본, 위험 기반 L2/STIG)과 버전을 `docs/standards.lock.yml`에 고정하고, Spec ID 옆에 표준 통제 ID를 추적한다.
2. **이탈은 예외로만 허용한다.** `PasswordAuthentication yes`, `NOPASSWD:ALL`, `firewall_unmanaged`, CentOS 6/7 raw 경로, `experimental: true` 같은 값은 기본값에서 제거하고 호스트별 예외로 소유자·사유·만료를 남긴다. SELinux `permissive`는 조직 정책으로 승인한 기본값 편차로 표준 잠금표·예외/정책 기록에 남기고, `enforcing`은 호스트·역할 옵션으로 선택한다.
3. **조용한 성공을 없앤다.** 필수 통제는 실패를 드러내고, 선택 기능은 옵션과 결과 상태를 명시한다. check/diff와 감사 모드의 한계는 별도 감사 경로로 보완한다.
4. **설치 시점과 사후 적용을 분리한다.** 디스크 암호화·Secure Boot·파티션 레이아웃은 설치/이미지 체크리스트와 검증 태스크로, 나머지는 롤 태스크로 다룬다.
5. **역할 구조는 유지하되 범주별로 나눈다.** 기존 `common`/`security`/`access_security`/`docker_engine` 진입과 태그를 유지하고, `security` 내부를 `ssh`, `firewall`, `kernel`, `auth`, `audit`, `logging`, `mac`, `filesystem`, `services` 같은 범주 파일로 나눠 표준 매핑과 Spec 표를 범주 단위로 관리한다. 대규모 롤 이름 변경은 운영 churn이 크므로 후순위다.
6. **자동화 안전성을 유지한다.** 지금의 멱등성·대상 허용 목록·lockout 가드·check/diff·테스트 체계를 회귀 기준으로 삼고, 새 통제도 같은 테스트·증적 규칙을 따른다.

### 우선순위

**P0 — 표준 기본값과 직접 충돌하거나 위험이 큰 항목**

1. SSH `PasswordAuthentication` 기본 `no`와 비상 접속 절차, 누락 sshd 지시어·유효 설정(`sshd -T`)·drop-in·권한 정비
2. 계정 인증 기준선: `login.defs`, `pam_pwquality`, `pam_pwhistory`, `pam_faillock`, root/시스템/빈 비밀번호 점검, umask·홈 권한, 배너
3. sudo 최소 권한: 관리자 `NOPASSWD:ALL` 제거 또는 자동화 계정으로 분리·명령 제한, sudoers 하드닝
4. SELinux 기본 `permissive` 유지·`enforcing` 옵션 제공(기본 permissive는 표준 이탈로 기록), Debian/Ubuntu AppArmor 상태 검증
5. auditd 필수화(패키지·`auditd.conf` 실패 동작·로그 권한·불변 모드 정책), 조용한 skip 제거
6. 패치·공급망 기준: 지원 OS 매트릭스와 EOL 게이트, 저장소 서명 검증, 자동 보안 업데이트/핸드오프, Docker GPG 지문 검증
7. 방화벽 양방향 조정(스테일 규칙 제거), IPv6 정책, Docker/방화벽 shell 태스크의 변경·실패 은폐 제거
8. 자동화 접속 SSH 호스트 키 검증과 CA/principal·break-glass 정책 문서화
9. 예외 등록부와 표준 버전 잠금표 도입(특히 CentOS 6/7 EOL, `firewall_unmanaged`)

**P1 — 표준 커버리지 확대**

1. 커널 보안 sysctl·모듈 블랙리스트·코어 덤프·user namespace/BPF/perf 정책, 역할별 프로파일(컨테이너 호스트의 forwarding 등)
2. 파일시스템 마운트 옵션·sticky bit·SUID/SGID/세계 쓰기 가능 파일 점검, 설치 전 체크리스트(LUKS/Secure Boot/파티션)
3. 패키지·서비스 최소화, cron/at 제한, 패키지 무결성 검증
4. 로깅: rsyslog 설정·원격 TLS·로그 권한·로테이션, journald 보존 한도, 내부/NTS 시간원 정책
5. Docker 데몬 CIS 하드닝(`icc`, `no-new-privileges`, userns/rootless, SELinux/seccomp, socket 권한, experimental 정리)
6. fail2ban 필수/선택 및 실패 동작 명확화

**P2 — 증적·검증·고도화**

1. OpenSCAP/SSG 기반 자동 준수 감사와 충족률/예외 리포트(CI 또는 정기 실행), 통제 매핑 커버리지 테스트
2. AIDE/파일 무결성 모니터링과 스케줄, 패키지 무결성 정기 점검
3. 역할/프로파일 정리, 표준 갱신 절차, 문서·Spec 표 갱신
4. 완료 표식에 표준 예외·미적용 항목 노출 여부 검토

---

## 6. 구현 전에 정해야 할 정책 질문

1. **대상 OS와 프로파일**: 실제 운영 배포판/버전 매트릭스는 무엇이고 기본 목표는 CIS L1 Server인가, 일부는 STIG/L2인가? CentOS 6/7 raw 경로의 이전 기한은 언제인가?
2. **SSH 비밀번호 인증**: 기본 `no`로 전환 가능한가? 비밀번호+MFA가 필요한 예외 호스트가 있는가? 비상 접속 키는 누가 보관·회전하는가?
3. **SELinux/AppArmor**: SELinux는 기본 `permissive`를 유지하고 `enforcing`을 옵션으로 선택하는 것으로 결정했다. 표준 이탈 기록은 어떻게 관리할 것인가? Debian/Ubuntu AppArmor는 어느 수준까지 강제할 것인가?
4. **sudo 정책**: 대화형 관리자에게 비밀번호 재인증을 요구할 수 있는가? 자동화 계정의 NOPASSWD는 어느 명령까지 허용하는가?
5. **패치 책임**: 보안 패치·자동 업데이트·재부팅 정책을 이 저장소가 설정할 것인가, 별도 패치 체계로 넘길 것인가?
6. **디스크 암호화·Secure Boot**: 설치/이미지 표준으로 포함할 것인가, 현재 인프라에서 지원 가능한가?
7. **로그 수집**: rsyslog/원격 전송·감사 불변 모드·보존 한도를 이 저장소가 맡는가, 중앙 로깅 체계와의 계약만 정의할 것인가? 내부 NTP/time source는 무엇인가?
8. **Docker**: 메트릭(`experimental`)이 실제로 필요한가? user namespace/rootless를 도입할 수 있는가? docker 그룹 root 동등 권한을 수용하는가? 이미지 스캔/서명 책임은 어디인가?
9. **fail2ban과 예외 관리**: fail2ban을 필수로 할 것인가? 예외 등록부를 OpenBao 호스트 문서에 둘 것인가, 저장소 문서에 둘 것인가?

---

## 7. 참고 출처

- CIS Benchmarks & CIS Controls v8.1 — <https://www.cisecurity.org/cis-benchmarks>, <https://www.cisecurity.org/controls>
- DISA STIG / Cyber Exchange — <https://www.cyber.mil/stigs>, <https://www.cyber.mil/stigs/downloads>
- NIST SP 800-53 Rev. 5 — <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>
- NIST SP 800-123, Guide to General Server Security — <https://csrc.nist.gov/pubs/sp/800/123/final>
- NIST SP 800-207, Zero Trust Architecture — <https://csrc.nist.gov/pubs/sp/800/207/final>
- OpenSCAP / SCAP Security Guide — <https://www.open-scap.org/security-policies/scap-security-guide>, <https://github.com/ComplianceAsCode/content>
- Ansible check mode / idempotency / validation — <https://docs.ansible.com/ansible/latest/playbook_guide/playbooks_checkmode.html>, <https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_intro.html>
- CIS Docker Benchmark — <https://www.cisecurity.org/benchmark/docker>
- Linux System Roles / RHEL System Roles — <https://linux-system-roles.github.io/>, <https://galaxy.ansible.com/ui/repo/published/fedora/linux_system_roles/>, <https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/automating_system_administration_by_using_rhel_system_roles/index>
- Ansible Lockdown CIS/STIG — <https://ansible-lockdown.readthedocs.io/>, <https://github.com/ansible-lockdown>
- dev-sec hardening collection — <https://github.com/dev-sec/ansible-collection-hardening>
- DISA supplemental automation content — <https://public.cyber.mil/stigs/supplemental-automation-content>
- Ubuntu Security Guide (USG) — <https://documentation.ubuntu.com/security/compliance/usg>
- Ansible collections — `ansible.posix` <https://github.com/ansible-collections/ansible.posix>, `community.general` <https://docs.ansible.com/projects/ansible/latest/collections/community/general>, `community.crypto` <https://docs.ansible.com/projects/ansible/latest/collections/community/crypto>, `community.docker` <https://docs.ansible.com/projects/ansible/latest/collections/community/docker>, `community.hashi_vault` <https://github.com/ansible-collections/community.hashi_vault>
- geerlingguy.security / geerlingguy.docker — <https://github.com/geerlingguy/ansible-role-security>, <https://github.com/geerlingguy/ansible-role-docker>
- Docker bench security — <https://github.com/docker/docker-bench-security>
- Ansible lint / testing — <https://ansible.readthedocs.io/projects/lint/>, <https://docs.ansible.com/projects/ansible/latest/dev_guide/testing.html>, <https://molecule.readthedocs.io/>
