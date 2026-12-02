# ansible-baseline

서버 초기 구성을 적용하는 Ansible playbook이다. Semaphore 템플릿의 플레이북 경로는 `playbooks/baseline.yml`이다.

## 실행

의존성을 설치한 뒤 플레이북을 실행한다.

```sh
uv sync
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run ansible-playbook playbooks/baseline.yml
uv run ansible-playbook site.yml
```

`target_hosts`가 없거나 비어 있으면 명령은 0이 아닌 코드로 끝나고, 출력에 `target_hosts`가 있다.

## 구조

```
site.yml                      진입점. playbooks/baseline.yml 을 import 한다
playbooks/baseline.yml        서버 초기 구성 플레이
inventory/hosts.yml           예시 인벤토리. 가명만 둔다
inventory/group_vars          변수. 이름공간은 baseline_<롤>_* 이다
collections/requirements.yml  외부 컬렉션
collections/ansible_collections/ppzxc/baseline/   인접 컬렉션
tests/                        pytest
```
