# ansible-baseline

서버 초기 구성을 적용하는 Ansible playbook이다. Semaphore 템플릿의 플레이북 경로는 `playbooks/baseline.yml`이다.

## 실행

의존성을 설치한 뒤 플레이북을 실행한다.

```sh
uv sync
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run ansible-playbook site.yml -e target_hosts=host-a
uv run ansible-playbook site.yml -e target_hosts=host-a,host-b
uv run ansible-playbook site.yml
uv run ansible-playbook site.yml -e baseline_apply=true
```

대상 순위는 env `target_hosts`, OpenBao `baseline.enabled`, 인벤토리 `baseline_enabled`다. env에 이름을 주면 그 호스트만 적용한다. 이름을 주지 않으면 OpenBao에서 표시된 호스트 전체를 check와 diff로만 돌리고, 그 전체를 적용하려면 `baseline_apply=true`가 있어야 한다. 고른 호스트는 `provision_allowed`에 있어야 하고, `provision_excluded`가 그보다 우선한다. 한 번의 기본 상한은 5대이며 `provision_max_hosts`로 올린다. OpenBao 주소와 토큰은 `VAULT_ADDR`과 `VAULT_TOKEN`(또는 `OPENBAO_URL`과 `OPENBAO_TOKEN`)이다.

`target_removed_users`(쉼표 목록)를 주면 이번 실행에서 그 계정만 지운다. 비우면 아무 계정도 지우지 않는다.

## 구조

```
site.yml                      진입점. playbooks/baseline.yml 을 import 한다
playbooks/baseline.yml        서버 초기 구성 플레이
roles/common/                 기본 OS 롤. 태그 common, base. 변수는 baseline_common_*
docs/spec/                    명세 표. completion-marker.md 가 프로비저닝 완료 표식, audit-watch-keys.md 가 감사 감시 키다
roles/security/               보안 하드닝 롤. 태그 security, ssh, firewall, audit. 변수는 baseline_security_*
roles/access_security/       접근 제어 롤. OpenBao SSH CA 신뢰, principals, Boundary 메타데이터. 태그 access, openbao, boundary, ssh-ca. 변수는 baseline_access_security_*
scripts/firewalld-docker.sh   Docker 방화벽 CLI. test_firewalld_docker.sh 가 시험한다
molecule/                     default는 진입 흐름, fast는 Rocky 9 컨테이너(Docker)에서 common, security, access_security 롤을 돈다,
                              audit는 가짜 auditctl로 감사 규칙 배포·적재·재적재를 본다(커널 적재는 시험하지 않는다)
inventory/hosts.yml           예시 인벤토리. 가명만 둔다
inventory/group_vars          변수. 이름공간은 baseline_<롤>_* 이다
collections/requirements.yml  외부 컬렉션
collections/ansible_collections/ppzxc/baseline/   인접 컬렉션
tests/                        pytest
```

## 감사 규칙

동결 중 새 감사 규칙은 이 저장소에서만 추가하고, 같은 변경에서 `docs/spec/audit-watch-keys.md`의 표에 행을 더한다. 표에 없는 키는 `tests/test_audit_rules.py`가 막는다.
