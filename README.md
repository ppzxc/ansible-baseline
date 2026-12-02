# ansible-baseline

서버 초기 구성(baseline)을 적용하는 Ansible playbook이다. 롤은 `common`, `docker_engine`, `funa_env`, `security`, `access_security` 순서로 돈다. 용어는 `GLOSSARY.md`, 명세는 `docs/spec/`다.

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

`site.yml`은 `playbooks/baseline.yml`을 import 하는 한 줄이다.

## Semaphore 템플릿 등록

| 항목 | 값 |
| --- | --- |
| 플레이북 경로 | `playbooks/baseline.yml` |
| 인벤토리 | 대상 호스트와 아래 그룹을 가진 인벤토리 |
| SSH 키 | None. 접속 정보는 실행 중 OpenBao에서 풀어 쓴다 |
| Environment 이름 | `provision` |
| 설문 | `target_hosts`(필수), `target_removed_users`(선택) |
| 스케줄 | 없음. 사람이 실행한다 |

Environment `provision`에는 OpenBao AppRole 값만 둔다.

| 변수 | 뜻 |
| --- | --- |
| `VAULT_ADDR` | OpenBao 주소 |
| `VAULT_ROLE_ID` | AppRole 역할 ID |
| `VAULT_SECRET_ID` | AppRole 비밀 ID |
| `VAULT_CACERT` | 선택. 사설 CA 파일 |
| `VAULT_SKIP_VERIFY` | 선택. 인증서 검증 끔 |

현재 이 저장소의 대상 선택 코드(`baseline_select`)가 OpenBao 목록을 읽을 때는 토큰(`VAULT_TOKEN`, 또는 `OPENBAO_URL`과 `OPENBAO_TOKEN`)을 쓴다. AppRole 로그인으로 그 토큰을 얻는 연결은 아직 이 저장소에 없고 사람이 하는 전환 작업(이슈 10)에서 맞춘다. 호스트 이름, IP, 관리 번호는 이 저장소에 쓰지 않는다.

## 실행 변수

| 변수 | env | 뜻 |
| --- | --- | --- |
| `target_hosts` | `TARGET_HOSTS` | 이번 실행의 호스트 이름. 하나이거나 쉼표 목록이다. 주면 그 호스트만 적용한다. 그룹 이름, 패턴(`:` `!` `&` `*`), 공백, 빈 항목은 호스트에 닿기 전에 거부한다 |
| `baseline_apply` | `BASELINE_APPLY` | `target_hosts` 없이 OpenBao `baseline.enabled` 호스트 전체를 실제로 적용할 때 `true`. 없으면 그 실행은 check와 diff만 한다 |
| `provision_max_hosts` | | 한 번에 고를 수 있는 호스트 상한. 기본 5 |
| `target_removed_users` | `TARGET_REMOVED_USERS` | 이번 실행에서 지울 계정(쉼표 목록). 비우면 아무 계정도 지우지 않는다 |

대상 순위는 env `target_hosts`, OpenBao Asset 문서의 `baseline.enabled`, 인벤토리 변수 `baseline_enabled`다. 규칙의 고정 표는 `docs/spec/target-selection.md`다. 대상이 없는 실행은 `baseline preview`를 출력하고 적용하지 않는다.

## 인벤토리 그룹

| 그룹 | 뜻 |
| --- | --- |
| `provision_allowed` | 적용을 허용하는 호스트. 비어 있으면 전부 거부한다 |
| `provision_excluded` | 적용을 막는 호스트. `provision_allowed`보다 우선한다 |
| `funa_cluster` | FUNA Cluster 소속. 이 호스트에만 `/etc/funa-cluster/`를 만든다 |
| `firewall_unmanaged` | 방화벽을 관리하지 않는 호스트. 방화벽 태스크를 모두 건너뛰어 입력이 바뀌어도 설정이 그대로다 |
| `servers`, `loadbalancers` 같은 역할 그룹 | 노드 역할(`NODE_ROLE`)은 호스트가 속한 그룹 중 `all`과 선택·관리용 그룹(`provision_*`, `firewall_*`, `funa_cluster`, `setup_*`, `host_agents_*`, `host_audit_*`, `agents_only`)을 뺀 첫 그룹 이름이다. 기본 역할 그룹은 두지 않고, 없으면 `server`다 |

호스트 변수 `raw_provisioning_path`(true/false)는 CentOS 6/7 raw 경로를 강제하거나 끈다. 없으면 `/etc/redhat-release`로 판별한다. 아래 Raw Provisioning Path 절을 본다.

## 새 호스트 순서

1. OpenBao에 호스트의 Asset 문서(접속 정보가 있는 `access` 절)를 만들고 인벤토리에 호스트를 넣는다. 허용 그룹에 넣는다.
2. `target_hosts=<호스트>`로 서버 초기 구성을 적용한다. 완료 표식은 Automation Identity로 관리 계정 SSH 접속이 되는 것이다(`docs/spec/completion-marker.md`).
3. 그 다음에 `ansible-provisioning` 저장소로 에이전트를 설치한다. 서버 초기 구성이 먼저다.

## 실패 대응

- **SSH가 잠겼다.** 출발지 제한은 적용 전에 `sshd -T`로 가드를 확인하고, 막힐 것 같으면 블록을 되돌린다(SEC-070~074). 그래도 접속이 안 되면 콘솔로 들어가 `/etc/ssh/sshd_config`의 `# BEGIN ANSIBLE MANAGED sshd source restriction` 블록을 지우고 sshd를 다시 시작한다. 새 출발지는 `baseline_security_ssh_source_allowed`에 더해 다시 적용한다.
- **방화벽이 막았다.** 콘솔에서 방화벽 규칙을 확인하고 필요한 포트를 `baseline_security_firewall_allowed_tcp_ports`에 더한다. 방화벽을 건드리지 않아야 하는 호스트는 `firewall_unmanaged` 그룹에 넣는다.
- **sudo가 실패했다.** 관리 계정의 sudoers 조각은 `/etc/sudoers.d/90-<계정>`이고 `visudo -cf`로 검증한 뒤에만 옮긴다. 검증이 실패하면 기존 파일이 그대로다. 계정의 `tier`와 `sudo` 값을 확인하고 다시 적용한다.
- **FUNA 비밀이 빠졌다.** 그 호스트만 환경 파일을 만들기 전에 실패하고, 메시지에는 문서 경로와 키 이름만 나온다. OpenBao 문서를 채운 뒤 `--tags funa,env`로 다시 적용한다. 비밀 env 파일은 `0640 root:dockermgmt`다. 소유나 권한이 다르면 같은 태그로 다시 적용한다.
- **시크릿 파일 권한이 틀렸다.** 호스트에서 `stat -c '%a %U:%G' /etc/funa-cluster/*.secrets.env`로 `640 root:dockermgmt`인지 본다. 다르면 손으로 고치지 말고 `--tags funa,env`로 다시 적용한다. 그룹 `dockermgmt`가 없으면 `docker_engine`이 먼저 돌아야 한다(`--tags docker,funa,env`). 시크릿 태스크는 `no_log`라 출력에 값이 없다.
- **관리 계정으로 접속이 안 된다.** 서버 초기 구성이 끝났다는 표식은 Automation Identity로 관리 계정 SSH 접속이 되는 것이다. 접속이 안 되면 그 호스트는 아직 끝나지 않은 것이고, 접속 해석은 최초 접속 계정(`bootstrap_credential`)을 쓴다. 계정과 키는 `common` 롤(`--tags common`)이 만든다. 접속 정보가 없는 Asset 문서는 `[ACCESS-MISSING]`으로 실패한다.

## 명세와 검증

- `docs/spec/<롤>.md`는 롤의 모든 태스크 ID와 이름을 가진 명세 표다. `uv run python scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 표, 태스크 이름, 검증 경로가 1:1인지 본다. 새 태스크는 같은 변경에서 표에 행을 더한다.
- 고정 표 세 개는 각각 테스트의 출처다. `docs/spec/target-selection.md`(대상 선택), `docs/spec/completion-marker.md`(프로비저닝 완료 표식), `docs/spec/audit-watch-keys.md`(감사 감시 키)다. 표를 고치면 테스트가 코드와 맞는지 본다.

## 구조

```
site.yml                      진입점. playbooks/baseline.yml 을 import 한다
playbooks/baseline.yml        서버 초기 구성 플레이
playbooks/common/detect_raw_path.yml   Raw Provisioning Path 판별. 적용 플레이가 롤보다 먼저 부른다
roles/common/                 기본 OS 롤. 태그 common, base. 변수는 baseline_common_*. tasks/raw.yml 이 CentOS 6/7 raw 경로다
docs/spec/                    명세 표. 롤마다 한 파일이고, 고정 표 target-selection.md, completion-marker.md, audit-watch-keys.md 가 있다
scripts/validate_specs.py     명세 ID 검증기. 표, 태스크 이름, 검증 경로가 1:1인지 본다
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
