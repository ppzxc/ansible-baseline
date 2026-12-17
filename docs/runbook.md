# 베이스라인 운영 런북

## 1. 실행 전 확인

1. `uv sync`와 `uv run ansible-galaxy collection install -r collections/requirements.yml -p collections`를 실행한다.
2. OpenBao Environment `baseline`의 `VAULT_*` 값과 OpenBao AppRole 정책이 `inventory/assets`, `inventory/config/common`, `secrets/assets/<호스트>/baseline`을 읽을 수 있는지 확인한다.
3. 호스트의 OpenBao Asset 문서에 `baseline.enabled`와 `baseline.options`를 둔다. 데이터센터·역할·환경 차이는 OpenBao 공통 문서(`inventory/config/common`)와 호스트 옵션으로 관리한다.
4. 먼저 check/diff로 범위를 본다.

```sh
uv run ansible-playbook site.yml -e target_hosts=host-a --check --diff
uv run ansible-playbook site.yml -e target_hosts=host-a
```

- 두 번째 실행은 `changed=0`이어야 한다.
- 대상은 `target_hosts`/`TARGET_HOSTS`, OpenBao `baseline.enabled`, Inventory `baseline_enabled` 순으로 정한다. 넓은 실행은 기본이 check/diff이며 `baseline_apply=true`가 있어야 적용한다.
- 허용 목록(`provision_allowed`), 제외(`provision_excluded`), 상한(`provision_max_hosts`)은 Inventory가 출처다.

## 2. 옵션과 표준 정책

- 전체 옵션·분류·기본값·OpenBao 문서 위치는 `docs/baseline-options.md`에 있다.
- 해석 순위는 `ENV > OpenBao 호스트 baseline.options > OpenBao inventory/config/common > Inventory > 롤 기본값`이다.
- ENV 이름은 옵션 키의 대문자형이다. 빈 값은 무시된다. 호스트 고정 키(`H`)는 ENV를 무시한다. 비밀(`S`)은 ENV와 OpenBao secret 문서만 읽고 Inventory에 있으면 값 없이 실패한다.
- 표준 프로파일 기본은 CIS Level 1 Server다. 배포판별 벤치마크·프로파일·STIG 릴리스와 갱신 절차는 `docs/standards.lock.yml`, Spec ID 통제 매핑은 `docs/controls/`에 있다. 프로파일 선택은 `baseline_security_compliance_profile`(`cis_server_l1`, `cis_server_l2`, `stig`)로 한다.
- 정책으로 승인한 기본값 편차는 `docs/policy-deviations.yml`에 있다. SELinux 기본은 조직 정책으로 `permissive`(편차 `DEV-001`)이며 원하는 호스트는 `baseline_security_selinux_mode: enforcing`으로 선택한다.
- 저장소 메타데이터 서명 검증은 기본 `baseline_common_repo_gpgcheck: true`다. EPEL처럼 `repomd.xml.asc`를 제공하지 않는 저장소를 함께 쓰는 호스트는 그 사실을 예외로 남기고 호스트 옵션을 `false`로 두거나 EPEL을 쓰지 않는다.
- 호스트별 표준 이탈은 OpenBao 호스트 옵션 `baseline_security_exceptions`에 `control`, `reason`, `owner`, `expires`(YYYY-MM-DD)를 남긴다. 미리보기와 준수 감사 출력에 나타나고 만료된 예외는 실패로 검출된다.

## 3. 표준 준수 감사와 AIDE

- 적용과 분리된 감사 모드는 대상 선택과 함께 `-e target_hosts=host-a -e baseline_compliance_only=true`(또는 env `BASELINE_COMPLIANCE_ONLY=true`)로 실행한다. `target_hosts` 없이 OpenBao 전체를 대상으로 하려면 `baseline_apply=true`가 있어야 감사가 실행된다. 대상 선택이 없으면 preview로 분기한다. 호스트 설정을 바꾸지 않고 OpenSCAP 결과·예외·정책 편차·충족률을 컨트롤러 `baseline_security_compliance_evidence_dir`에 남긴다.
- 일반 적용에서도 `baseline_security_compliance_scan_enabled=true`이면 마지막에 감사를 실행한다.
- OpenSCAP와 ComplianceAsCode 데이터스트림(`scap-security-guide`)이 없으면 감사는 한계를 출력하고 실패한다. 조용히 성공으로 처리하지 않는다. 도구가 없는 호스트는 오프라인 감사 또는 도구 설치 호스트에서 실행한다.
- AIDE 초기 데이터베이스는 모든 베이스라인 변경 뒤 배포판의 AIDE `database_in` 경로(RHEL 계열 `/var/lib/aide/aide.db.gz`, Debian/Ubuntu `/var/lib/aide/aide.db`)에 만든다. `baseline_security_aide_enabled`로 끄고 켤 수 있으며 정기 점검은 `/etc/cron.d/baseline-aide`에 배치된다. 무결성 인벤토리(SUID/SGID, 세계 쓰기 가능 파일, capability, 패키지 무결성)는 `baseline_security_integrity_check_enabled`로 조정한다.
- Raw Provisioning Path(CentOS 6/7)에는 준수 감사·무결성·AIDE가 적용되지 않는다. 실행 중 경고가 남고 문서화된 한계로 관리한다.

## 4. 실패 대응

### SSH 잠김

- 출발지 제한은 적용 전 `sshd -T` 가드로 확인하고 문제가 있으면 블록을 되돌린다. 콘솔에서 `/etc/ssh/sshd_config`의 `# BEGIN ANSIBLE MANAGED sshd source restriction` 블록을 확인·제거하고 sshd를 다시 시작한다.
- 유효 설정 검증(`sshd -T`) 실패 시 `sshd -t` 오류 메시지에 나온 지시어를 확인한다. 충돌하는 `sshd_config.d` drop-in은 롤이 관리한다.
- 호스트 키 검증 실패는 접속을 조용히 넘기지 않는다. known_hosts 항목을 갱신하거나 `ssh_ca` 정책을 쓰고, 부트스트랩 예외는 `baseline_access_security_bootstrap_allow_unverified_host_key=true`로 명시한 뒤 전환 후 제거한다. `docs/access-policy.md`를 본다.

### 방화벽 차단

- 콘솔에서 허용 포트·서비스를 확인하고 OpenBao 호스트 옵션 `baseline_security_firewall_allowed_tcp_ports`·`allowed_services`·`ingress_rules`를 맞춘다.
- 선언에서 뺀 규칙은 `baseline_security_firewall_prune_stale=true`일 때 회수된다. 방화벽을 관리하지 않을 호스트는 Inventory `firewall_unmanaged` 그룹에 둔다(fail2ban·SSH는 별도).

### sudo 실패

- 관리자 sudo는 기본 비밀번호 재인증이다. 자동화 계정만 `baseline_security_sudo_nopasswd_accounts`에 명시한다. 일반 경로와 raw 경로 모두 적용 전 가드가 현재 접속 계정의 sudoers가 비밀번호 재인증으로 바뀌는데 승격 비밀번호가 비어 있으면 중단한다. 현재 접속 계정을 `baseline_security_sudo_nopasswd_accounts`에 넣거나 OpenBao 승격 Credential에 비밀번호를 설정한다.
- `su` 승격을 쓰는 호스트는 root 비밀번호를 잠그면(`baseline_common_lock_root_account=true`) 다음 승격이 실패한다. 가드가 이를 막으므로 sudo 승격으로 바꾸거나 승인된 예외로 `baseline_common_lock_root_account=false`를 둔다.
- sudoers 조각은 `visudo -cf`로 검증된 뒤에만 교체된다. 실패하면 기존 파일이 유지된다. `/etc/sudoers.d/90-<계정>`과 `/etc/sudoers.d/99-security-policy`를 확인한다.
- `su` 제한과 sudoers 하드닝 옵션은 `docs/baseline-options.md` S05b를 본다.

### 계정·인증·PAM

- Automation Identity 접속과 sudo가 유지되는지 확인한다. PAM·비밀번호 정책 변경은 검증 뒤 적용되며 실패하면 이전 파일을 보존한다.
- root·시스템 계정 잠금은 콘솔 복구 수단과 함께 운영한다. 예외가 필요하면 사유·소유자·만료일을 예외 등록부에 남긴다.

### 로깅·감사

- 원격 rsyslog TLS/mTLS가 켜져 있는데 서버·CA·클라이언트 인증서가 없으면 설정 검증이 실패한다. 클라이언트 개인키는 OpenBao secret 또는 ENV로만 넣는다.
- auditd는 기본 필수다. 패키지·설정·서비스 실패가 실행을 실패시킨다. `baseline_security_audit_immutable=true`는 `-e 2`를 적용하며 규칙 변경에 재부팅이 필요하다.
- Audit Watch Key 목록은 `docs/spec/audit-watch-keys.md` 고정 표가 출처다. 새 감시 키는 표와 규칙을 같은 변경에서 갱신한다.

### Docker

- `docker` 그룹은 사실상 root 동등 권한이다. 계정 문서에 `docker: true`를 명시한 계정만 넣고, `dockermgmt`(Compose·데이터)와 분리한다. 미선언 구성원은 감사 보고 후 `baseline_docker_engine_prune_undeclared_docker_members=true`일 때만 제거한다.
- Docker socket은 `root:docker 0660`을 systemd drop-in과 socket 파일로 강제한다. `baseline_docker_engine_rootless=true`는 이 롤에서 지원하지 않고 핸드오프 문서를 안내한다.
- 이미지 서명·스캔·레지스트리 신뢰와 감사 경로 확장은 `docs/docker-handoff.md`를 본다.

### Raw Provisioning Path 한계

- CentOS 6/7 raw 경로는 `common`·`security`의 raw 태스크만 실행하고 Docker·접근 제어·무결성·AIDE·표준 감사·일부 로깅 기능은 적용하지 않는다. `--check`는 raw 변경 태스크를 건너뛰므로 변경 미리보기가 제한된다.
- 레거시 OS는 `baseline_common_allow_legacy_os` 명시 예외와 `docs/standards.lock.yml`의 이전 기한으로 관리한다. 보안 패치·자동 업데이트 정책은 별도 패치 체계와의 핸드오프를 문서화한다.

## 5. 전환·롤백

1. 정책 결정(패치 책임, 디스크 암호화·Secure Boot 강제, rsyslog TLS/mTLS, NTP/NTS, auditd 불변 모드, fail2ban 필수 여부, Docker 메트릭·userns/rootless)을 문서와 OpenBao에 반영한다.
2. 비공개 노트의 카나리 호스트에서 check/diff → 적용 → Automation Identity SSH·sudo·표준 감사·서비스 상태를 확인한다.
3. 문제가 생기면 이전 커밋의 롤로 되돌리거나 OpenBao 옵션을 이전 값으로 바꿔 다시 적용한다. SSH·방화벽·sudo는 콘솔 복구 경로를 먼저 확인한다.
4. 만료 예외와 표준 편차를 정기 감사에서 확인하고 갱신한다.
