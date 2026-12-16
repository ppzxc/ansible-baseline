# 접근 제어 운영 정책: SSH CA, 호스트 키 검증, break-glass

## 1. OpenBao SSH CA와 principals

- 호스트는 OpenBao SSH CA 공개키(`baseline_access_security_ssh_ca_public_key`)를 `/etc/ssh/trusted-user-ca-keys.pem`에 신뢰하고 `AuthorizedPrincipalsFile`로 계정별 principals를 매핑한다.
- principals는 OpenBao `inventory/operators/<account>`의 `principals`로 계정마다 최소 범위로 지정한다. 계정 값이 없을 때만 `baseline_access_security_allowed_principals`를 쓰며 기본값 `["admin"]`은 호환용이다.
- 인증서 TTL·발급 범위·허용 principal은 OpenBao 서명자 정책에서 정한다. 권장 기본은 짧은 TTL(예: 15분~1시간)과 업무 역할별 principal이며, `admin` 같은 광범위 이름을 모든 계정에 재사용하지 않는다.
- CentOS 6(OpenSSH 5.3)은 `TrustedUserCAKeys`를 지원하지 않는다. raw 경로는 CA 줄을 만들지 않고 경고만 남기며, 오프라인 break-glass 키만 허용한다. 이 호스트는 EOL 예외 등록부에 남긴다.

## 2. 자동화 SSH 호스트 키 검증

기본 정책은 `baseline_access_security_host_key_verification: known_hosts`이며 `StrictHostKeyChecking=yes`로 접속한다.

| 정책 | 동작 |
| --- | --- |
| `known_hosts` | OpenSSH 기본 known_hosts 또는 `baseline_access_security_known_hosts`에 제공한 공개 호스트 키 줄로 검증한다. 항목이 없거나 키가 다르면 접속이 실패한다 |
| `ssh_ca` | known_hosts 내용에 `@cert-authority` 줄이 있어야 하며 호스트 인증서를 CA로 검증한다 |
| `bootstrap_unverified` | 부트스트랩 중에만 쓰는 명시적 예외다. `baseline_access_security_bootstrap_allow_unverified_host_key: true`가 없으면 거부하고, 켜져 있어도 경고를 출력한다 |

- known_hosts 내용은 실행 중 컨트롤러의 임시 파일(`$TMPDIR/baseline-<호스트>.known_hosts`, 0600)에 쓰고 실행 끝에 삭제한다. 비밀 값이 아니다.
- `bootstrap_unverified`는 새 호스트의 첫 접속처럼 호스트 키를 아직 신뢰할 수 없을 때만 쓰고, 전환 뒤에는 `known_hosts` 또는 `ssh_ca`로 바꾼다. 검증 실패를 조용히 넘기지 않는다.
- 접속 해석(`baseline_connect`)과 완료 표식(Automation Identity SSH 접속) 계약은 그대로 유지한다. 임시 개인키와 알려진 호스트 파일은 정리한다.

## 3. break-glass 접근

- break-glass 키는 운영 비상용으로만 보관하고, 평상시 자동화·관리 접속에는 쓰지 않는다.
- 소유자·보관 위치·회전 주기·사용 승인 절차를 운영 비공개 노트에 둔다. 공개 저장소에는 키·호스트 이름·IP를 남기지 않는다.
- 사용 후에는 관련 계정 키 회수(`revoked_keys`), sudo·CA 발급 기록 확인, 호스트 키 검증 정책 재확인을 수행한다.

## 4. S07 SSH와의 계약

- `TrustedUserCAKeys`와 `AuthorizedPrincipalsFile`은 `security` 롤이 만드는 `Match Address` 출발지 제한 블록 앞에 삽입한다. Match 블록 안에서는 허용되지 않는다.
- `security` 롤의 sshd 유효 설정 검증(`sshd -T`)과 호스트 키·sshd_config 권한 강제 뒤에도 CA 지시어가 유지되어야 한다.
