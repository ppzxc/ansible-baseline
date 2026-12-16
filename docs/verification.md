# 검증 기록 (Spec #33 구현)

기준일: 2026-12-16

## 자동 검증

| 검사 | 결과 |
| --- | --- |
| `uv run pytest -q` | 446 passed |
| `uv run python scripts/validate_specs.py` | 명세 279개(unit 155, molecule 124), 1:1 검증 통과 |
| `uv run python scripts/check_public_repo.py` | 통과 |
| `uv run ansible-lint` | 0 failure, 0 warning (production profile) |
| `uv run molecule test -s default` | 통과(syntax, converge, idempotence) |
| `uv run molecule test -s fast` | 통과(converge, idempotence, verify, 가짜 OpenBao 설정 관문 포함) |
| `uv run molecule test -s audit` | 통과(규칙 배포·적재·드리프트 비교·check 무변경) |
| `uv run molecule test -s docker` | 통과(daemon.json 검증, ADR-0002, 그룹 분리·socket drop-in) |
| `uv run molecule test -s raw` | 통과(converge, idempotence, verify, raw `--check` 무변경) |

## 구현 확인점

- 설정 해석 관문: ENV > OpenBao 호스트 `baseline.options` > OpenBao `inventory/config/common` > Inventory > 롤 기본값. 호스트 고정·비밀·선택자·테스트 분류와 `no_log` 비밀 처리를 단위 테스트와 molecule `fast`에서 확인했다.
- 표준 추적: 표준 잠금표, Spec ID 통제 매핑, 예외 등록부, 정책 편차(`DEV-001` SELinux permissive 기본), 읽기 전용 표준 준수 감사 모드가 테스트로 검증된다.
- S01~S14 통제: `common`의 설치 기준선·저장소/패키지/시간·커널·계정/PAM·sudo, `docker_engine`의 데몬/그룹/socket/감사 경로, `security`의 SSH·방화벽/fail2ban·MAC·로깅·auditd·무결성/AIDE, `access_security`의 known_hosts/SSH CA 호스트 키 검증과 정책 문서.
- Raw Provisioning Path는 명시적 legacy 예외(`baseline_common_allow_legacy_os`), raw auditd 필수 설치, 각 범주의 미지원 항목 경고를 유지한다.
- 두 번째 실행은 각 molecule 시나리오의 idempotence 단계에서 `changed=0`을 확인했다.

## 남은 사람 작업

티켓 #51(사람 작업)은 실제 OpenBao 운영 값·호스트 예외 입력, 정책 결정 확정, 실제 호스트 check/diff 및 표준 준수 감사, 카나리 전환 확인이 필요하므로 에이전트 검증 범위 밖이다. 절차는 `docs/runbook.md`를 따른다.
