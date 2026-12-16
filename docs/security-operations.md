# 보안 롤 운영 정책과 인계

이 문서는 `roles/security`의 S05b(sudo), S07(SSH), S08/S09(방화벽·fail2ban), S10(MAC), S11(로깅), S12(auditd) 정책 결정과 Raw Provisioning Path 한계를 정리한다. 옵션 분류·기본값은 `docs/baseline-options.md`, 통제 매핑은 `docs/controls/security.yml`, Spec ID는 `docs/spec/security.md`가 출처다.

## 1. sudo 정책 (S05b)

- 기본 정책은 관리자 계정 비밀번호 재인증이다. `baseline_security_sudo_require_password` 기본값은 `true`이고, `COMMON-014`는 `baseline_security_sudo_nopasswd_accounts`에 명시한 자동화 계정만 `NOPASSWD:ALL`을 받는다. 목록 기본값은 빈 목록이다.
- `SEC-014`는 `/etc/sudoers.d/99-security-policy`에 `use_pty`, `passwd_tries`, `env_reset`, `secure_path`, `timestamp_timeout`, `logfile`과 정책에 따른 `log_input`/`log_output`을 렌더링한다. 모든 sudoers 조각은 `visudo -cf` 검증을 통과한 경우에만 교체되며, 검증 실패 시 기존 파일이 유지된다.
- `/etc/sudoers`와 `/etc/sudoers.d/*` 권한은 `0440`(root:root)으로 강제한다. 계정이 제거되면 `COMMON-023`/`COMMON-033`이 해당 계정의 `90-<계정>` drop-in을 지운다.
- `baseline_security_sudo_restrict_su`가 `true`이면 `/etc/pam.d/su`에 `auth required pam_wheel.so use_uid group=<그룹>`을 넣는다. 그룹은 `baseline_security_sudo_su_group`으로 정하며 비면 Debian은 `sudo`, RedHat 계열은 `wheel`이다. `/etc/pam.d/su`가 없는 호스트는 경고를 남기고 넘어가며, 콘솔 복구 계정은 `pam_rootok.so` 정책을 함께 확인한다.
- Raw 경로에서는 `SEC-027`이 같은 sudoers 정책 템플릿을 `visudo -cf` 검증 뒤 `0440`으로 배치한다. PAM `su` 제한과 sudoers 주 파일 권한 강제는 Raw 경로에 적용되지 않는다.

## 2. SSH 정책 (S07)

- `PasswordAuthentication` 기본값은 `no`다. 키/CA 로그인을 기본으로 하고 비밀번호 로그인이 꼭 필요한 호스트만 호스트 옵션으로 `yes` 예외를 둔다.
- 기본 지시어는 빈 비밀번호·keyboard-interactive 거부, `UsePAM yes`, X11/agent/TCP forwarding·tunnel·gateway ports·user environment 거부, `LoginGraceTime 60`, `MaxStartups 10:30:60`, `MaxSessions 10`, `LogLevel VERBOSE`, Banner(`baseline_common_banner_enabled`와 연동), `IgnoreRhosts no`/`HostbasedAuthentication no`다. `AllowGroups`는 비어 있지 않을 때만 제한으로 렌더링한다.
- `baseline_security_ssh_crypto_policy` 기본값 `DEFAULT:NO-SHA1`은 RedHat 계열에서 `update-crypto-policies`가 있을 때만 적용하며, 없으면 경고 없이 배포판 기본을 유지하지 않고 값이 비어 있으면 명시 정책을 적용하지 않는다. Ciphers/MACs/KexAlgorithms/HostKeyAlgorithms/PubkeyAcceptedAlgorithms는 비어 있지 않을 때만 렌더링한다.
- `/etc/ssh/sshd_config.d/*.conf`는 `baseline_security_ssh_remove_conflicting_dropins`가 `true`이면 전부 제거한다. `sshd_config`는 기본 `0600`, 개인 호스트 키는 `0600`, 공개 호스트 키는 `0644`로 강제한다.
- `sshd -t` 검증, Match Address 출발지 제한의 `sshd -T -C` lockout 가드와 롤백(`SEC-071`~`SEC-074`), CA 지시어 삽입 위치 계약은 유지한다. `SEC-155`/`SEC-156`은 `sshd -T` 유효 설정을 렌더링된 지시어 목록과 대조해 차이를 실패로 보고한다.
- Raw 경로는 같은 지시어 목록(`_baseline_security_ssh_directives`)을 `SEC-025`에 적용하지만, 전체 `sshd_config.d/*.conf` 제거·호스트 키 권한 강제·`sshd -T` 대조·crypto-policies 적용은 하지 않는다(기존 `01-permitrootlogin.conf` 제거만 수행).

## 3. 방화벽과 fail2ban (S08/S09)

- `baseline_security_firewall_prune_stale` 기본값 `true`일 때 선언에서 빠진 허용 TCP 포트·서비스·출발지·rich rule을 UFW(`SEC-165`/`SEC-166`)와 firewalld(`SEC-173`~`SEC-176`)에서 회수한다. 재적용은 양방향 reconcile 후 `changed=0`이어야 한다.
- firewalld 존 target(`DROP`/`REJECT`), denied-packet 로깅(`LogDenied`), UFW 로깅·IPv6(`/etc/default/ufw`)·기본 outgoing 정책과 outgoing 허용 포트 목록을 렌더링·검증한다. `SEC-006-MASQ`와 `SEC-018` 정책 셸 태스크는 변경 여부를 표식으로 보고하고 실패를 숨기지 않는다.
- `firewall_unmanaged` 그룹 호스트는 방화벽 입력이 바뀌어도 `SEC-051` 전체를 건너뛰어 설정이 그대로다.
- fail2ban은 `baseline_security_fail2ban_required` 기본값 `true`다. 필수 모드에서는 패키지·서비스·jail 배포 실패가 실행을 실패시킨다. `false`로 두면 기존 설치-if-available 최선 노력 동작을 유지한다. `backend`·`logpath` 옵션은 비어 있으면 배포판 `%(sshd_backend)s`/`%(sshd_log)s`를 유지한다.
- Raw 경로의 iptables는 IPv4 전용이며 `firewall_prune_stale`, firewalld target/logging, UFW/IPv6 정책을 적용하지 않는다. 실행 중 `SEC-207` 경고를 남긴다. CentOS 7 raw firewalld는 기존 규칙 계획 계약을 유지한다.

## 4. MAC(SELinux/AppArmor) (S10)

- RHEL/Rocky 계열 SELinux 기본값은 조직 정책으로 `permissive`를 유지한다. 이는 CIS 1.6.1/STIG 기대값 `enforcing`과 다른 승인 편차 `DEV-001`이며, `docs/policy-deviations.yml`과 표준 잠금표 `docs/standards.lock.yml`의 플랫폼·프로파일 절차에 따라 관리한다. `enforcing`은 호스트·역할 옵션 `baseline_security_selinux_mode=enforcing`으로 선택하며, 전환 전에 정책 위반 로그와 워크로드 호환성을 확인한다.
- SELinux 정책 기본은 `targeted`다. 컨테이너처럼 커널 서브시스템이 없는 환경은 `baseline_security_live=false`에서 모듈 실패를 숨기지 않고 제한을 기록한다.
- Debian/Ubuntu는 `baseline_security_apparmor_mode`(`enforce`/`complain`/`disabled`, 기본 `enforce`)로 AppArmor 프로필 모드를 적용·검증한다. 커널 인터페이스(`/sys/module/apparmor/parameters/enabled`)가 없는 컨테이너는 경고를 남기고 적용하지 않는다.
- MAC 거부 이벤트는 별도 감사 키를 추가하지 않는다. SELinux AVC/AppArmor DENIED 메시지는 현재 auditd/journald(syslog/auth)가 수집하는 커널 감사·저널 범위에서 호스트 로그로 확인하며, 고정 Audit Watch Key 표(`docs/spec/audit-watch-keys.md`)는 변경하지 않는다. 별도 알림이 필요하면 예외 등록부와 중앙 로그 수집 정책에서 다룬다.

## 5. 로깅 (S11)

- journald drop-in(`SEC-054`)은 `Storage`, `SystemMaxUse`(기본 `1G`), `MaxRetentionSec`(기본 `30day`), `ForwardToSyslog`(기본 `yes`)를 렌더링한다. 기존 journald→rsyslog→fail2ban 핸들러 순서와 auth 로그 기록 확인은 유지한다.
- rsyslog 원격 전송은 기본 비활성(`baseline_security_rsyslog_remote_enabled=false`)이며, 활성화 시 기본 TLS(`6514`, CA 인증서 필요)와 선택적 mTLS 클라이언트 인증서/키를 사용한다. 클라이언트 키 옵션 `baseline_security_rsyslog_remote_client_key`는 `S`(비밀)이며 ENV 또는 OpenBao secret 문서에서만 읽고, 템플릿 태스크는 `no_log: true`다. 설정은 `rsyslogd -N1`으로 검증한다.
- `SEC-194`는 `/var/log/audit`(0750)과 기존 감사 로그(0600), `/var/log/wtmp`(0664), `/var/log/btmp`(0660), `/var/log/lastlog`(0644), `/var/run/utmp`(0664) 권한을 강제한다. `utmp` 그룹이 없는 배포판은 root 그룹으로 안전하게 대체하고 없는 파일은 건너뛴다.
- `SEC-195`~`SEC-198`은 `/etc/logrotate.d/baseline-audit`를 배포하고 존재·읽기 가능 여부를 검증한다.
- Raw 경로에는 journald 보존 한도·rsyslog 원격 TLS·로그 권한 강제·logrotate가 적용되지 않는다. `SEC-206` 경고를 남긴다.

## 6. auditd (S12)

- `baseline_security_auditd_required` 기본값은 `true`다. 필수 모드에서 `SEC-200`이 `audit` 패키지를 설치하고, 패키지·`auditd.conf`·규칙 디렉터리·서비스 실패가 실행을 실패시킨다. `false`면 기존 설치-if-available 건너뛰기 동작을 유지한다.
- `auditd.conf`는 기존 `max_log_file`/`num_logs`와 함께 `space_left_action`, `admin_space_left_action`, `max_log_file_action`, `disk_full_action`, `disk_error_action`, `flush`, `freq`, `local_events`, `log_format`을 관리한다. 값 변경은 `Reload auditd`(HUP)로 반영한다.
- `baseline_security_audit_immutable=true`이면 `audit.rules.j2` 끝에 `-e 2`를 렌더링한다. 불변 모드 적용 뒤 규칙을 바꾸려면 **재부팅이 필요**하다. 기본값은 `false`며 고정 Audit Watch Key 표와 규칙 모양은 변경하지 않는다.
- 기존 Audit Watch Key 고정 표, `augenrules --load` 핸들러, 적재 규칙 드리프트 비교(`SEC-083`), `--check` 무변경 동작은 유지한다. 커널 audit을 조회할 수 없는 컨테이너는 `SEC-084`/`SEC-085` 경고로 상태를 드러낸다.
- Raw 경로는 `audit.rules.j2`와 `service auditd restart` 동작을 유지한다. `audit` 패키지가 없고 필수 모드가 켜져 있으면 `SEC-205` 경고로 한계를 드러내며 자동 설치하지 않는다.

## 7. 운영 결정과 인계

- 정책 결정이 필요한 값(원격 로그 서버·TLS/mTLS, SELinux enforcing 전환 호스트, auditd 불변 모드, fail2ban 필수 여부, firewall zone target/logging, sudo su 제한 그룹)은 OpenBao 공통/호스트 옵션에 두고 `docs/baseline-options.md` 3절과 예외 등록부에 남긴다.
- Raw 경로와 컨테이너/커널 제약은 문서화된 한계이며, 성공으로 숨기지 않는다. Molecule fast/raw 시나리오는 새 기본값(SSH 비밀번호 인증 `no`, fail2ban/auditd 필수, SELinux/AppArmor, 방화벽 reconcile)에 맞춰 prepare/verify 갱신이 필요하다.
