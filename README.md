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
playbooks/common/detect_raw_path.yml   Raw Provisioning Path 판별. 적용 플레이가 롤보다 먼저 부른다
roles/common/                 기본 OS 롤. 태그 common, base. 변수는 baseline_common_*. tasks/raw.yml 이 CentOS 6/7 raw 경로다
docs/spec/                    명세 표. completion-marker.md 가 프로비저닝 완료 표식, audit-watch-keys.md 가 감사 감시 키다
roles/docker_engine/          Docker Engine 롤. Engine, Compose 플러그인, daemon.json, dockermgmt 그룹과 디렉터리 규약. 태그 docker, containers. 변수는 baseline_docker_engine_*
roles/funa_env/               FUNA Cluster 환경 파일 롤. funa_cluster 그룹 호스트에만 /etc/funa-cluster 를 만든다. 태그 funa, env. 변수는 baseline_funa_env_*
roles/security/               보안 하드닝 롤. 태그 security, ssh, firewall, audit. 변수는 baseline_security_*. tasks/raw.yml 이 CentOS 6/7 raw 경로다
roles/access_security/       접근 제어 롤. OpenBao SSH CA 신뢰, principals, Boundary 메타데이터. 태그 access, openbao, boundary, ssh-ca. 변수는 baseline_access_security_*
scripts/firewalld-docker.sh   Docker 방화벽 CLI. test_firewalld_docker.sh 가 시험한다
molecule/                     default는 진입 흐름, docker는 Rocky 9 컨테이너 두 대(FUNA 그룹 안과 밖)에서 docker_engine, funa_env 롤을 돈다(dockerd는 띄우지 않는다), fast는 Rocky 9 컨테이너(Docker)에서 common, security, access_security 롤을 돈다,
                              audit는 가짜 auditctl로 감사 규칙 배포·적재·재적재를 본다(커널 적재는 시험하지 않는다),
                              raw는 릴리스 문자열만 CentOS 7로 준 Rocky 9 컨테이너에서 raw 경로를 돌고 --check가 raw 변경 태스크를 건너뛰는지 본다
inventory/hosts.yml           예시 인벤토리. 가명만 둔다
inventory/group_vars          변수. 이름공간은 baseline_<롤>_* 이다
collections/requirements.yml  외부 컬렉션
collections/ansible_collections/ppzxc/baseline/   인접 컬렉션
tests/                        pytest
```

## Docker와 FUNA

`docker_engine` 롤은 `common` 뒤, `funa_env` 롤은 그 바로 뒤에 돈다. `dockermgmt` 그룹이 `docker_engine`에서 생기기 때문이다. `funa_env`는 인벤토리 그룹 `funa_cluster` 소속 호스트에만 `/etc/funa-cluster/`를 만든다. 비밀이 든 `proxy.secrets.env`와 `vrrp.secrets.env`는 `0640 root:dockermgmt`다.

환경 파일의 원천은 호스트 변수 `baseline_funa_env_docs`다. 키는 실제 문서 경로(`inventory/assets/<호스트>`, `inventory/services/funa`, `secrets/services/funa/proxy`, `secrets/services/funa/vrrp`, `secrets/assets/<호스트>/credentials/cloudflare`)다. 문서나 필수 키가 빠진 호스트만 실패하고, 메시지에는 경로와 키 이름만 나온다. OpenBao를 읽어 이 변수를 채우는 연결은 이 롤 밖이다.

`baseline_docker_engine_live`를 끄면 dockerd를 시작하거나 다시 시작하지 않는다. 컨테이너 시험용이다.

## Raw Provisioning Path

CentOS 6/7 호스트는 python3가 없어 모듈과 fact 수집이 돌지 않는다. 적용 플레이는 `gather_facts: false`로 시작하고 `playbooks/common/detect_raw_path.yml`이 먼저 돈다. 인벤토리 `raw_provisioning_path`(true/false)가 있으면 그 값이 이기고, 없으면 `/etc/redhat-release`가 CentOS·RHEL 6/7일 때 raw 경로다. 결과는 fact `baseline_raw_path`다. raw 호스트는 릴리스 문자열과 경로 프로브로 OS fact를 채우고, 릴리스 문자열을 읽지 못하면 그 호스트는 실패한다. 나머지 호스트는 `setup`으로 fact를 모은다.

raw 경로는 `common`과 `security`의 `tasks/raw.yml`만 돈다. `docker_engine`, `funa_env`, `access_security`는 raw 경로에서 돌지 않는다. raw 태스크는 `ansible.builtin.raw`라 `--check`에서 모두 건너뛴다. 그래서 raw 호스트의 check 대조는 판별과 읽기 부분만 비교한다. 전환에서는 raw 경로 카나리를 따로 둔다(이슈 10). 현대 경로의 sshd 출발지 제한(`baseline_security_ssh_source_allowed`)은 raw 경로가 지원하지 않아 raw 호스트에는 적용하지 않고 경고만 남긴다.

## 감사 규칙

동결 중 새 감사 규칙은 이 저장소에서만 추가하고, 같은 변경에서 `docs/spec/audit-watch-keys.md`의 표에 행을 더한다. 표에 없는 키는 `tests/test_audit_rules.py`가 막는다.
