# 보안 롤 운영 정책과 인계

이 문서는 `roles/security`의 S05b(sudo), S07(SSH), S08/S09(방화벽·fail2ban), S10(MAC), S11(로깅), S12(auditd) 정책 결정과 Raw Provisioning Path 한계를 정리한다. 옵션 분류·기본값은 `docs/baseline-options.md`, 통제 매핑은 `docs/controls/security.yml`, Spec ID는 `docs/spec/security.md`가 출처다.

## 1. sudo 정책 (S05b)

- 기본 정책은 관리자 계정 비밀번호 재인증이다. `baseline_security_sudo_require_password` 기본값은 `true`이고, 이때 `COMMON-014`(일반 경로)와 `COMMON-030`(Raw 경로)은 `baseline_security_sudo_nopasswd_accounts`에 명시한 자동화 계정만 `NOPASSWD:ALL`을 받는다. 목록 기본값은 빈 목록이다. `baseline_security_sudo_require_password=false`이면 허용 목록과 무관하게 관리자(`sudo`/`admin`) 계정 모두가 `90-<계정>` sudoers drop-in에서 `NOPASSWD:ALL`을 받는다(일반 경로와 Raw 경로 동일).
- `SEC-014`는 `/etc/sudoers.d/99-security-policy`에 `use_pty`, `passwd_tries`, `env_reset`, `secure_path`, `timestamp_timeout`, `logfile`과 정책에 따른 `log_input`/`log_output`을 렌더링한다. 모든 sudoers 조각은 `visudo -cf` 검증을 통과한 경우에만 교체되며, 검증 실패 시 기존 파일이 유지된다.
- `/etc/sudoers`와 `/etc/sudoers.d/*` 권한은 `0440`(root:root)으로 강제한다. 계정이 제거되면 `COMMON-023`/`COMMON-033`이 해당 계정의 `90-<계정>` drop-in을 지운다.
- `baseline_security_sudo_restrict_su`가 `true`이면 `/etc/pam.d/su`에 `auth required pam_wheel.so use_uid group=<그룹>`을 넣는다. 그룹은 `baseline_security_sudo_su_group`으로 정하며 비면 Debian은 `sudo`, RedHat 계열은 `wheel`이다. `/etc/pam.d/su`가 없는 호스트는 경고를 남기고 넘어가며, 콘솔 복구 계정은 `pam_rootok.so` 정책을 함께 확인한다.
- Raw 경로에서는 `SEC-027`이 같은 sudoers 정책 템플릿을 `visudo -cf` 검증 뒤 `0440`으로 배치한다. PAM `su` 제한과 sudoers 주 파일 권한 강제는 Raw 경로에 적용되지 않는다.

## 2. SSH 정책 (S07)

- `PasswordAuthentication` 기본값은 `no`다. 키/CA 로그인을 기본으로 하고 비밀번호 로그인이 꼭 필요한 호스트만 호스트 옵션으로 `yes` 예외를 둔다.
- 기본 지시어는 빈 비밀번호·keyboard-interactive 거부, `UsePAM yes`, X11/agent/TCP forwarding·tunnel·gateway ports·user environment 거부, `LoginGraceTime 60`, `MaxStartups 10:30:60`, `MaxSessions 10`, `LogLevel VERBOSE`, Banner(`baseline_common_banner_enabled`와 연동), `IgnoreRhosts no`/`HostbasedAuthentication no`다. `AllowGroups`는 비어 있지 않을 때만 제한으로 렌더링한다.
- `baseline_security_ssh_crypto_policy` 기본값 `DEFAULT:NO-SHA1`은 RedHat 계열에서 `update-crypto-policies --show`가 값을 돌려줄 때(명령이 있을 때)만 적용한다. 명령이 없으면 정책 적용도 경고도 없고 기존 시스템 정책(배포판 기본값 또는 이미 설정된 값)이 그대로 유지되며, 값이 비어 있으면 명시 정책을 적용하지 않는다. Ciphers/MACs/KexAlgorithms/HostKeyAlgorithms/PubkeyAcceptedAlgorithms는 비어 있지 않을 때만 렌더링한다. `SEC-155`는 `sshd -T` 전역 값과 함께 관리 지시어를 뺀 설정의 호스트 기본값을 읽고, `SEC-156`은 `+`/`-`/`^` 알고리즘 표현식을 그 기본 목록에 적용한 전체 목록과 비교한다. 기본 목록을 확보하지 못한 수정자 표현식은 일치가 아니라 검증 불가 실패로 처리한다.
- `/etc/ssh/sshd_config.d/*.conf`는 `baseline_security_ssh_remove_conflicting_dropins`가 `true`이면 이 롤이 관리하는 지시어 줄만 제거하고 `AuthorizedKeysFile` 같은 사이트 지시어와 주석은 보존한다. 남는 활성 지시어가 없는 raw drop-in은 파일을 지운다. `sshd_config`는 기본 `0600`, 개인 호스트 키는 `0600`, 공개 호스트 키는 `0644`로 강제한다.
- `sshd -t` 검증, Match Address 출발지 제한의 `sshd -T -C` lockout 가드와 롤백(`SEC-071`~`SEC-074`), CA 지시어 삽입 위치 계약은 유지한다. `SEC-155`/`SEC-156`은 `sshd -T` 전역 유효 설정을 렌더링된 지시어 목록과 대조하고, `Include`로 포함된 파일까지 부모 `Match` 문맥을 유지해 검사하며, `Match` 블록에 있는 인증 지시어가 전역 정책과 다르면(공백·`=` 구분 모두) 호스트 전체 인증 정책을 검증할 수 없는 것으로 실패시킨다.
- SSH 설정 변경 전 `SEC-217`이 `sshd_config`와 `sshd_config.d`를 백업하고, 검증 실패나 lockout 가드 실패 시 `SEC-218`이 이전 파일을 복원한 뒤 실패한다. 성공하면 `SEC-219`가 백업을 지운다.
- Raw 경로는 같은 지시어 목록(`_baseline_security_ssh_directives`)을 `SEC-025`에 적용하지만, 호스트 키 권한 강제·`sshd -T` 대조·crypto-policies 적용은 하지 않는다. `SEC-022`는 `sshd_config.d/*.conf`에서 관리 지시어만 제거해 사이트 지시어를 보존한다.

## 3. 방화벽과 fail2ban (S08/S09)

- `baseline_security_firewall_prune_stale` 기본값 `true`(승인된 기본 동작)일 때 선언에서 빠진 허용 TCP 포트·서비스·출발지·rich rule과 선언에서 빠진 UFW 송신 허용 포트·목적지를 UFW(`SEC-165`/`SEC-166`)와 firewalld(`SEC-173`~`SEC-176`)에서 회수한다. UFW는 선언한 서비스 이름 규칙도 `SEC-003-SERVICES`로 생성한다. 프로토콜을 생략한 `ufw allow 53` 류 규칙은 TCP/UDP를 각각 비교하되, 선언된 단일 프로토콜 규칙이 확인된 경우에만 원래 프로토콜 생략 규칙을 삭제한다. firewalld는 라이브에서 런타임과 영구 설정의 합집합을 비교한다. 제거 전에 stale 후보를 debug로 먼저 보고한다. prune이 `true`이면 선언한 방화벽 정책의 소유자는 이 롤이며, 호스트에 따로 추가한 허용 규칙은 선언에 넣거나 `baseline_security_firewall_prune_stale=false`로 보존한다. 제거된 규칙의 자동 백업은 없으므로 롤백은 변경 기록/방화벽 백업에서 규칙을 복원하거나 옵션을 `false`로 두고 재적용한다. 재적용은 양방향 reconcile 후 `changed=0`이어야 한다.
- firewalld 존 target(`DROP`/`REJECT`), denied-packet 로깅(`LogDenied`), UFW 로깅·IPv6(`/etc/default/ufw`)·기본 outgoing 정책과 outgoing 허용 포트 목록을 렌더링·검증한다. `SEC-006-MASQ`와 `SEC-018` 정책 셸 태스크는 변경 여부를 표식으로 보고하고 실패를 숨기지 않는다. `SEC-018`은 정책 런타임 target을 `firewall-cmd --policy=docker-to-ext --list-all`의 `target:` 줄로 조회하며, 조회 실패·target 누락은 drift와 구분해 실패시킨다. 다만 영구 정책은 있는데 이전 reload 실패로 런타임 정책 자체가 없으면 target 조회를 생략하고 reload로 복구한다.
- `firewall_unmanaged` 그룹 호스트는 방화벽 입력이 바뀌어도 `SEC-051` 전체를 건너뛰어 설정이 그대로다.
- fail2ban은 `baseline_security_fail2ban_required` 기본값 `true`다. 필수 모드에서는 패키지·서비스·jail 배포 실패가 실행을 실패시킨다. `false`로 두면 기존 설치-if-available 최선 노력 동작을 유지한다. `backend`·`logpath` 옵션은 비어 있으면 배포판 `%(sshd_backend)s`/`%(sshd_log)s`를 유지한다.
- Raw 경로의 iptables는 IPv4 전용이며 `firewall_prune_stale`, firewalld target/logging, UFW/IPv6 정책을 적용하지 않는다. 실행 중 `SEC-207` 경고를 남긴다. CentOS 7 raw firewalld는 기존 규칙 계획 계약을 유지한다.

## 4. MAC(SELinux/AppArmor) (S10)

- RHEL/Rocky 계열 SELinux 기본값은 조직 정책으로 `permissive`를 유지한다. 이는 CIS 1.6.1/STIG 기대값 `enforcing`과 다른 승인 편차 `DEV-001`이며, `docs/policy-deviations.yml`과 표준 잠금표 `docs/standards.lock.yml`의 플랫폼·프로파일 절차에 따라 관리한다. `enforcing`은 호스트·역할 옵션 `baseline_security_selinux_mode=enforcing`으로 선택하며, 전환 전에 정책 위반 로그와 워크로드 호환성을 확인한다.
- SELinux 정책 기본은 `targeted`다. `SEC-011`은 모듈 결과를 보존하고, `baseline_security_live=true`이고 `--check`가 아닐 때 `SEC-216`이 실패시킨다. `baseline_security_live=false`(컨테이너 등)나 `--check`에서 모듈이 실패하면 `SEC-215`가 경고를 남겨 미적용 상태가 조용히 숨지 않게 한다. 경고가 보이면 live 모드 실행 또는 모듈 결과로 직접 확인한다.
- Debian/Ubuntu는 `baseline_security_apparmor_mode`(`enforce`/`complain`/`disabled`, 기본 `enforce`)로 AppArmor 프로필 모드를 적용·검증한다. `SEC-183`은 `apparmor`와 모드 전환 명령(`aa-enforce`/`aa-complain`)을 제공하는 `apparmor-utils`를 함께 설치한다. 커널 인터페이스(`/sys/module/apparmor/parameters/enabled`) probe는 trim한 값이 정확히 `available`일 때만 적용하고, `unavailable`인 컨테이너는 경고를 남기고 적용하지 않는다. `aa-status --complaining`/`--enforced`는 숫자 개수만 0 초과로 판단하며 조회 실패나 비숫자 출력은 실패로 처리한다.
- MAC 거부 이벤트는 별도 감사 키를 추가하지 않는다. SELinux AVC/AppArmor DENIED 메시지는 현재 auditd/journald(syslog/auth)가 수집하는 커널 감사·저널 범위에서 호스트 로그로 확인하며, 고정 Audit Watch Key 표(`docs/spec/audit-watch-keys.md`)는 변경하지 않는다. 별도 알림이 필요하면 예외 등록부와 중앙 로그 수집 정책에서 다룬다.

## 5. 로깅 (S11)

- journald drop-in(`SEC-054`)은 `Storage`, `SystemMaxUse`(기본 `1G`), `MaxRetentionSec`(기본 `30day`), `ForwardToSyslog`(기본 `yes`)를 렌더링한다. 기존 journald→rsyslog→fail2ban 핸들러 순서와 auth 로그 기록 확인은 유지한다.
- rsyslog 원격 전송은 기본 비활성(`baseline_security_rsyslog_remote_enabled=false`)이며, 활성화 시 기본 TLS(`6514`, CA 인증서 필요)와 선택적 mTLS 클라이언트 인증서/키를 사용한다. TLS를 켜면 `SEC-190` 전에 `rsyslog-gnutls` 패키지를 설치한다. 클라이언트 키 옵션 `baseline_security_rsyslog_remote_client_key`는 키 본문이 아니라 **대상 호스트에 준비한 키 파일의 경로**다(템플릿의 `$DefaultNetstreamDriverKeyFile`). 대상 호스트에 root 전용 권한(예: `0600`)으로 키 파일을 배치한 뒤 그 절대 경로를 `S`(비밀) 옵션에 넣고 ENV 또는 OpenBao secret 문서에서만 읽으며, 템플릿 태스크는 `no_log: true`다. `SEC-190`은 후보 조각을 포함한 전체 설정 사본을 임시 경로에서 `rsyslogd -N1`로 검증한 뒤에만 운영 파일을 교체한다. `SEC-190`/`SEC-191`이 설정을 바꾸면 `Restart rsyslog` 핸들러가 `live=false`에서도 `/run/baseline-security-rsyslog-restart-required` 표식을 남기고, 실제 재시작이 성공한 뒤에만 표식을 지운다. 표식이 남아 있으면 다음 실행의 `SEC-193`이 재시작을 다시 시도한다.
- `SEC-194`는 `/var/log/audit`(0750)과 기존 감사 로그(0600), `/var/log/wtmp`(0664), `/var/log/btmp`(0660), `/var/log/lastlog`(0644), `/var/run/utmp`(0664) 권한을 강제한다. `utmp` 그룹이 없는 배포판은 root 그룹으로 안전하게 대체하고 없는 파일은 건너뛴다.
- `SEC-195`~`SEC-198`은 `/etc/logrotate.d/baseline-audit`를 배포하고 존재·읽기 가능 여부를 검증한다. 이 설정은 활성 감사 로그 `/var/log/audit/audit.log`만 대상으로 하며 `copytruncate`로 auditd가 연 파일 핸들을 유지한 채 새 기록을 이어 쓰게 하고, 이미 회전된 파일은 auditd 자체 회전 정책에 맡긴다.
- Raw 경로에는 journald 보존 한도·rsyslog 원격 TLS·로그 권한 강제·logrotate가 적용되지 않는다. `SEC-206` 경고를 남긴다.

## 6. auditd (S12)

- `baseline_security_auditd_required` 기본값은 `true`다. 필수 모드에서 `SEC-200`이 Debian/Ubuntu에서는 `auditd` 패키지를, RedHat 계열에서는 `audit` 패키지를 설치하고, 패키지·`auditd.conf`·규칙 디렉터리·서비스 실패가 실행을 실패시킨다. `false`면 기존 설치-if-available 건너뛰기 동작을 유지한다.
- `auditd.conf`는 기존 `max_log_file`/`num_logs`와 함께 `space_left_action`, `admin_space_left_action`, `max_log_file_action`, `disk_full_action`, `disk_error_action`, `flush`, `freq`, `local_events`, `log_format`을 관리한다. 기본 `max_log_file_action=rotate`로 `SEC-081`의 `num_logs` 보관 상한을 적용한다. `local_events`를 제외한 값 변경은 `Reload auditd`(HUP)로 반영한다. `local_events`는 auditd 시작 시에만 읽히므로 HUP로 적용되지 않으며, 변경 시 핸들러가 auditd 재시작 또는 재부팅이 필요함을 경고한다.
- `baseline_security_audit_immutable=true`이면 `audit.rules.j2` 끝에 `-e 2`를 렌더링한다. `SEC-083`과 적재 후 핸들러는 규칙 목록 비교와 별도로 `auditctl -s`의 커널 `enabled` 상태가 `2`(잠김)인지 확인한다. 불변 모드 적용 뒤 규칙을 바꾸려면 **재부팅이 필요**하다. 옵션을 `false`로 되돌린 뒤에도 커널이 아직 `enabled=2`면 `SEC-220`이 경고하며, 재부팅 전에는 해제됐다고 간주하지 않는다. 기본값은 `false`며 고정 Audit Watch Key 표와 규칙 모양은 변경하지 않는다.
- 기존 Audit Watch Key 고정 표, `augenrules --load` 핸들러, 적재 규칙 드리프트 비교(`SEC-083`), `--check` 무변경 동작은 유지한다. 커널 audit을 조회할 수 없는 컨테이너는 `SEC-084`/`SEC-085` 경고로 상태를 드러낸다.
- Raw 경로는 `audit.rules.j2`와 `service auditd restart` 동작을 유지한다. `baseline_security_auditd_required=true`이면 `SEC-208`이 `audit` 패키지를 자동 설치하고 설치가 실패하면 플레이를 실패시킨다. 패키지가 끝내 없으면 필수 모드의 `SEC-205`는 실패한다. `false`이면 자동 설치하지 않고 패키지가 없을 때 `SEC-205` 경고만 남긴다.

## 7. 운영 결정과 인계

- 정책 결정이 필요한 값(원격 로그 서버·TLS/mTLS, SELinux enforcing 전환 호스트, auditd 불변 모드, fail2ban 필수 여부, firewall zone target/logging, sudo su 제한 그룹)은 OpenBao 공통/호스트 옵션에 두고 `docs/baseline-options.md` 3절과 예외 등록부에 남긴다.
- Raw 경로와 컨테이너/커널 제약은 문서화된 한계이며, 성공으로 숨기지 않는다. Molecule fast/raw 시나리오는 새 기본값(SSH 비밀번호 인증 `no`, fail2ban/auditd 필수, SELinux/AppArmor, 방화벽 reconcile)에 맞춰 prepare/verify 갱신이 필요하다.
