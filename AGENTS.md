# AGENTS.md

서버 초기 구성 Ansible playbook. 구조는 `README.md`의 구조 절이다.

## 규칙

- 멱등. 태스크는 두 번 실행해도 `changed=0`이다. 변경이 있으면 핸들러로 재시작한다.
- 변수 이름공간은 `baseline_<롤>_*`이다.
- 공개 저장소에는 가명만 쓴다. RFC 5737 IP, `example.com`, `host-a`. 시크릿은 환경 변수로만 두고, 시크릿 태스크는 `no_log: true`로 둔다.
- Spec ID는 `[ABC-NNN]`이다. 접두어는 롤마다 다르고(`COMMON`, `SEC`, `ACC`, `DOC`, `FUNA`) 같은 단계를 나누려면 `[SEC-001-DROPIN]`처럼 대문자 접미어를 붙인다. 태스크 이름과 `docs/spec/<롤>.md`의 롤 표 다섯 개가 1:1이고, 새 태스크는 같은 변경에서 표에 행을 더한다. `uv run python scripts/validate_specs.py`가 검증한다. 고정 표(`target-selection.md`, `completion-marker.md`, `audit-watch-keys.md`)의 ID는 이 규칙 밖이고 각 표의 테스트가 출처로 쓴다.

## 명령

```sh
uv sync
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run ansible-lint
uv run ansible-playbook site.yml
```

`site.yml`은 `target_hosts`가 없으면 OpenBao의 `baseline.enabled` 호스트 전체를 check와 diff로만 돌린다. 그 전체를 적용하려면 `baseline_apply=true`가 있어야 한다. env의 `target_hosts`가 있으면 그 호스트만 적용한다.

## 이슈

GitHub Issues `ppzxc/ansible-baseline`을 `gh`로 추적한다.
