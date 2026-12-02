# ansible-baseline 구현 계획

이 저장소는 서버 초기 구성을 `ppzxc/infra-automation`에서 가져온다. pr-01은 브랜치 `ppzxc/baseline-pr-01`에 있다. 다음 PR은 이 순서를 따른다.

랜딩 순서: `pr-01`, `pr-02`, `pr-03`, 그 다음 `pr-04`와 `pr-06`과 `pr-07`은 각각 `pr-03`에서 갈라진다. `pr-05`는 `pr-04` 뒤다. `pr-08`은 `pr-04`와 `pr-05` 뒤다. `pr-09`는 `pr-05`, `pr-06`, `pr-07`, `pr-08` 뒤다. `pr-10`은 `pr-09` 뒤의 사람 작업이다.

```
pr-01 → pr-02 → pr-03 → pr-04 → pr-05 → pr-08 → pr-09 → pr-10
                     ├→ pr-06 ---------------→ pr-09
                     └→ pr-07 ---------------→ pr-09
```

`pr-01`만 트렁크에서 시작한다. 나머지 코드 PR은 화살표가 가리키는 PR의 머지 커밋에서 분기한다.

리뷰 전에 멈추는 PR은 `pr-02`, `pr-03`, `pr-04`, `pr-05`, `pr-06`, `pr-07`, `pr-08`, `pr-09`다. 접속, 계정, sshd, 방화벽, 감사, CA, Docker, raw 경로, 실행 방법을 바꾸기 때문이다. `pr-10`은 에이전트가 머지하지 않는다.

아직 증명하지 않는 것.

- 실제 Semaphore 실행, 실제 OpenBao, 실제 호스트 카나리.
- CentOS 6/7 raw 태스크의 `--check` 결과. 그 태스크는 check 모드에서 건너뛴다.
- `infra-automation`에서 롤 다섯 개를 지우는 일. 이슈 1의 차단 조건 네 가지가 남아 있다.

## 공통 결정

구조는 `/home/ppzxc/projects/ansible-provisioning`의 트리를 따른다. 컬렉션은 `ppzxc.baseline` 0.1.0, 라이선스 GPL-3.0-or-later, Galaxy에 올리지 않는다. 변수 접두어는 `baseline_<롤>_*`이다. `ansible-core==2.21.4`, Python 3.14, ansible-lint 프로파일 `production`, `offline: true`. 컬렉션 요구는 `ansible.posix` 2.1.0과 `community.general` 14.0.1이다. `var-naming[no-role-prefix]`는 이 접두어 때문에 건너뛴다.

진입은 `site.yml`이 `playbooks/baseline.yml`을 import 하는 한 줄이다. Semaphore 템플릿의 플레이북 경로는 `playbooks/baseline.yml`이다. 대상 순위는 env `target_hosts`, OpenBao Asset 문서의 `baseline.enabled`, 인벤토리 `baseline_enabled`다. env에 호스트를 하나 또는 여러 개 주면 그 호스트만 적용한다. env에 대상이 없으면 OpenBao에 표시된 호스트 전체이고, 그 실행은 check와 diff만 한다. 전체를 적용하려면 env `baseline_apply=true`가 있어야 한다. `servers:loadbalancers` 기본값은 두지 않는다. 템플릿의 SSH 키는 None, Environment 이름은 `provision`, 설문은 필수 `target_hosts`와 선택 `target_removed_users`, 스케줄은 없다. 호스트 이름, IP, 관리 번호는 이 저장소에 쓰지 않는다.

설정 해석은 한 함수다. 순위는 환경 변수, OpenBao, 인벤토리, 롤 기본값이다. 빈 문자열은 없는 값이다. 호스트에 묶인 키는 환경 변수를 읽지 않는다. 비밀은 환경 변수와 OpenBao만 본다. 인벤토리에 비밀 키가 있으면 값을 출력하지 않고 실패한다. 필수 OpenBao 문서가 없으면 경로, 상태, 키 이름만 남기고 실패한다.

OpenBao는 네임스페이스 `infra`, KV v2 마운트 `inventory/`와 `secrets/`다. AppRole 값 `VAULT_ADDR`, `VAULT_ROLE_ID`, `VAULT_SECRET_ID`만 환경에서 온다. `VAULT_CACERT`와 `VAULT_SKIP_VERIFY`는 선택이다. 리더는 `ansible-log-review`처럼 컬렉션 `plugins/module_utils`에 줄여 복사한다. `ppzxc.infra_common`은 없다. 2026-12-02에 `gh repo view ppzxc/infra_common`는 저장소 없음을 반환했다. ADR-0018은 첫 분리에서 리더를 복사하고, 공유 컬렉션은 두 번째 분리까지 미룬다. 이슈 2의 선행 조건 문장은 구현을 시작할 때 고쳤다.

이미 읽는 문서.

- `inventory/assets/<host>`, `inventory/assets/<host>/endpoints`
- `secrets/assets/<host>/credentials/<name>`, `secrets/automation/ssh`
- `inventory/operators/<account>`
- FUNA 그룹만 `inventory/services/funa`, `secrets/services/funa/proxy`, `secrets/services/funa/vrrp`, credential `cloudflare`

그룹 공통 운영 값은 `inventory/config/common`이다. `inventory-base` 정책이 이 경로를 이미 허용하고, 현재 롤은 읽지 않는다. 새 마운트는 만들지 않는다. 호스트 문서는 그 공통 문서보다 우선한다. 대상 선택, 허용 그룹, 제외 그룹, raw 덮어쓰기, `firewall_unmanaged`, `funa_cluster` 소속은 인벤토리와 extra var에 남긴다. Git의 롤 기본값에는 운영 방화벽, SSH 상세, IP, 포트를 넣지 않는다. 테스트는 가짜 값만 쓴다.

롤 순서는 `common`, `docker_engine`, `funa_env`, `security`, `access_security`다. 태그는 지금과 같다. `validate`, `resolve`, `cleanup`은 `always`다. `provision_excluded`는 `provision_allowed`보다 세다. 허용 목록이 비면 전부 거부한다. 기본 최대 대수는 5다. `raw_provisioning_path`가 있으면 `/etc/redhat-release` 판별보다 우선한다. raw 변경 태스크는 `--check`에서 건너뛴다.

각 PR의 성능 상자는 같다. 부모 커밋에서 그 PR의 live 명령을 `time -p`로 재고, `real` 초를 PR 검증 기록에 적는다. 이 PR의 같은 명령이 부모 `real`의 2배를 넘으면 실패다. 부모에 그 명령이 없으면 측정만 기록하고, 비교 실패 값은 두지 않는다.

## pr-01 뼈대

- [ ] 의존. 없음. `main`에서 분기한다.
- [ ] 파일. `pyproject.toml`, `requirements.txt`, `.python-version`, `ansible.cfg`, `.ansible-lint`, `site.yml`, `playbooks/baseline.yml`, `collections/requirements.yml`, `collections/ansible_collections/ppzxc/baseline/galaxy.yml`, `meta/runtime.yml`, `inventory/hosts.yml`, `inventory/group_vars/all.yml`, `AGENTS.md`, `GLOSSARY.md`, `README.md`, `.github/workflows/ci.yml`.
- [ ] 변경 하나. 빈 컬렉션과, 대상을 env, OpenBao, 인벤토리 순으로 고르는 진입 플레이.
- [ ] 보이는 결과. `target_hosts`가 있으면 그 호스트만 적용 플레이로 간다. 없으면 OpenBao 전체는 preview 플레이로 가고 출력에 `baseline preview`와 `baseline_apply=true`가 있다.
- [ ] 단위. `pytest`가 대상 순위와 check 여부를 본다.
- [ ] 라이브. `uv run ansible-playbook site.yml -e target_hosts=localhost`는 적용 플레이로 끝난다. 인자 없이 실행하면 OpenBao를 읽고, 대상이 있으면 check와 diff인 preview로 끝난다. 자격 증명이 없으면 0이 아닌 코드로 끝나고 출력에 `target_hosts`가 있다.
- [ ] 성능. 위 live 명령을 측정한다. 부모 `main`에는 플레이북이 없으므로 비교 실패 값은 없다.

## pr-02 대상 검증과 접속 해석

이슈 2. `ppzxc.infra_common`을 기다리지 않는다.

- [ ] 의존. `pr-01` 머지 커밋.
- [ ] 파일. `plugins/module_utils/openbao.py`, `plugins/lookup/openbao_doc.py`, `plugins/lookup/openbao_host_connection.py`, `playbooks/baseline.yml`, `playbooks/common/resolve_connection.yml`, `playbooks/common/cleanup_connection.yml`, `playbooks/common/detect_raw_path.yml`, `tests/test_select_hosts.py`, `tests/test_resolve_settings.py`, `molecule/default/`.
- [ ] 변경 하나. 대상 선택 순수 함수와 설정 해석 함수, 그리고 가짜 OpenBao로 접속 사실을 만드는 플레이.
- [ ] 보이는 결과. 허용 목록 안의 호스트 하나만 남고, access 절이 없는 호스트는 `[ACCESS-MISSING]`으로 실패한다. 출력에 비밀 값은 없다.
- [ ] 단위. 빈 값, 그룹 이름, 패턴, 미등록 호스트, 제외 우선, 허용 밖, 최대 대수. 해석 순위는 환경 변수, OpenBao, 인벤토리, 기본값. 호스트 키는 환경 변수를 무시한다. 인벤토리의 비밀 키는 실패한다.
- [ ] 라이브. molecule 인벤토리 3대와 가짜 OpenBao. 호스트 `ok`는 access와 endpoint가 있어 `ansible_user`가 정해진다. 호스트 `noaccess`는 실패한다. 호스트 `excluded`는 선택 단계에서 거부된다. `--tags never-used`여도 검증, 접속 해석, 정리가 실행된다. 통과는 그 세 태스크가 실행 기록에 있고, `noaccess` 출력에 credential 값이 없는 것이다. 두 번째 converge는 임시 키 파일을 남기지 않는다.
- [ ] 성능. molecule converge를 부모 대비 2배 규칙으로 잰다. 부모에는 converge가 없으므로 이번 PR은 측정만 기록한다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-03 기본 OS와 완료 표식

이슈 3.

- [ ] 의존. `pr-02` 머지 커밋.
- [ ] 파일. `roles/common/`, `tests/test_common_render.py`, `docs/spec/completion-marker.md`, molecule default의 converge와 verify.
- [ ] 변경 하나. 현대 경로의 기본 OS. 타임존, 패키지, 계정, sudo, 키, 시간 동기는 `inventory/config/common`과 호스트 문서에서 해석한 값으로 렌더한다.
- [ ] 보이는 결과. molecule verify가 관리 계정, sudo, 키 파일, 타임존, chrony 설정을 가짜 기대값과 비교해 통과한다.
- [ ] 단위. 노드 환경 필터와 chrony, 환경 파일, 별칭 렌더 golden.
- [ ] 라이브. molecule에서 첫 converge 뒤 verify가 통과한다. 두 번째 converge는 `changed=0`이다. `target_removed_users`에 적은 계정만 지워지고, 빈 값이면 삭제 태스크의 대상이 0이다. 관리 계정 생성 뒤 다음 접속 해석은 Automation Identity를 고른다. 완료 표식 문서에 `ansible-provisioning`이 이 표를 출처로 쓴다는 문장이 있다.
- [ ] 성능. 두 번째 converge의 `real`이 부모 `pr-02` 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-04 보안 하드닝

이슈 4. auditd 규칙 본문은 넣지 않는다.

- [ ] 의존. `pr-03` 머지 커밋.
- [ ] 파일. `roles/security/`에서 auditd 규칙 태스크를 제외한 파일, `tests/test_security_render.py`, molecule fast scenario.
- [ ] 변경 하나. sshd, 방화벽, fail2ban, journald, SELinux를 해석된 설정으로 적용한다.
- [ ] 보이는 결과. fast scenario verify가 Automation Identity 접속과 sudo를 통과한다.
- [ ] 단위. sshd 조각, fail2ban, journald golden. 값은 테스트 픽스처에만 있다.
- [ ] 라이브. `firewall_unmanaged` 호스트의 방화벽 입력을 바꾼 뒤 재적용하면 방화벽 파일이 그대로다. 두 번째 적용은 `changed=0`이다. journald 핸들러 테스트가 통과한다.
- [ ] 성능. fast scenario의 `real`이 부모 `pr-03` 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-05 auditd와 감시 키

이슈 5.

- [ ] 의존. `pr-04` 머지 커밋.
- [ ] 파일. `roles/security/`의 auditd 태스크와 `templates/audit.rules.j2`, `docs/spec/audit-watch-keys.md`, `tests/test_audit_rules.py`, molecule audit scenario.
- [ ] 변경 하나. 감사 규칙을 고정 표의 키 집합과 같게 렌더하고 적재한다.
- [ ] 보이는 결과. 표에 없는 키를 규칙만으로 추가한 테스트가 실패한다.
- [ ] 단위. 필터 순수 함수, `audit.rules` golden, 키 집합 비교, 드리프트 테스트.
- [ ] 라이브. molecule에서 규칙이 적재된다. 규칙을 바꾼 뒤 converge는 다시 적재한다. `--check`는 규칙 파일을 바꾸지 않는다.
- [ ] 성능. audit scenario의 `real`이 부모 `pr-04` fast scenario 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-06 SSH CA와 principals

이슈 6.

- [ ] 의존. `pr-03` 머지 커밋. `pr-04`를 기다리지 않는다.
- [ ] 파일. `roles/access_security/`, `tests/test_access_security_render.py`, molecule fast scenario의 CA verify.
- [ ] 변경 하나. CA 공개키와 principals를 가짜 OpenBao 입력으로 렌더한다.
- [ ] 보이는 결과. 렌더된 파일의 내용이 픽스처 공개키와 principal 목록과 같다.
- [ ] 단위. 렌더 테스트. 픽스처 키만 쓴다.
- [ ] 라이브. 이 저장소 CI에서 molecule fast scenario가 통과한다. 두 번째 적용은 `changed=0`이다. CentOS 6 분기 조건에서는 `TrustedUserCAKeys` 줄을 만들지 않는다.
- [ ] 성능. fast scenario의 `real`이 부모 `pr-03` 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-07 Docker Engine과 FUNA

이슈 7.

- [ ] 의존. `pr-03` 머지 커밋. `pr-04`와 `pr-06`을 기다리지 않는다.
- [ ] 파일. `roles/docker_engine/`, `roles/funa_env/`, `tests/test_docker_engine.py`, `tests/test_funa_env.py`, molecule slow scenario의 해당 부분.
- [ ] 변경 하나. Docker Engine과, `funa_cluster` 소속 호스트의 FUNA 환경 파일.
- [ ] 보이는 결과. `funa_cluster` 밖 호스트에는 `/etc/funa-cluster/`가 없다. 비밀 파일 모드는 `0640`, 소유는 `root:dockermgmt`다.
- [ ] 단위. `daemon.json` 렌더, 설치 가드, FUNA 필터. 필수 비밀이 없으면 그 호스트만 실패하고 출력에 값이 없다.
- [ ] 라이브. molecule slow의 Docker와 FUNA 부분이 CI에서 통과한다. `dockermgmt`가 없으면 check 모드 밖에서 FUNA가 실패한다. 두 번째 적용은 `changed=0`이다.
- [ ] 성능. slow scenario의 `real`이 부모 `pr-03` 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-08 Raw Provisioning Path

이슈 8.

- [ ] 의존. `pr-04`와 `pr-05`의 머지 커밋.
- [ ] 파일. `playbooks/common/detect_raw_path.yml`, raw 분기 태스크, `tests/test_raw_path.py`. Docker와 FUNA 롤은 조건만 추가한다.
- [ ] 변경 하나. CentOS 6/7 raw 경로. 판별과 기존 롤의 raw 분기.
- [ ] 보이는 결과. `raw_provisioning_path: true`인 호스트는 Docker와 FUNA 태스크를 건너뛴다. `--check` 실행 기록에 raw 변경 태스크가 없다.
- [ ] 단위. 헬퍼, sentinel, 명시값 우선, 릴리스 문자열에 따른 분기. raw 감사 규칙의 키 집합은 `docs/spec/audit-watch-keys.md`와 같다.
- [ ] 라이브. molecule에서 raw sentinel 호스트의 `--check` 태스크 목록에 raw 변경이 0건이다. 현대 호스트의 기존 verify는 그대로 통과한다.
- [ ] 성능. 이 check 실행의 `real`이 부모 `pr-05` audit scenario 측정의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-09 문서

이슈 9.

- [ ] 의존. `pr-05`, `pr-06`, `pr-07`, `pr-08` 머지 커밋.
- [ ] 파일. `docs/spec/`의 명세 표, 고정 표 세 개, `README.md`. 고정 표는 대상 선택, 완료 표식, 감시 키다.
- [ ] 변경 하나. 명세 ID와 태스크, 테스트의 1:1 연결, 그리고 README 런북.
- [ ] 보이는 결과. README만 보고 템플릿 플레이북 경로, Environment 이름, SSH 키 None, 설문 변수, 인벤토리 그룹을 알 수 있다. README에 호스트 이름, IP, 관리 번호는 없다.
- [ ] 단위. 명세 ID 검증 테스트가 태스크 이름과 테스트 이름에 없는 ID에서 실패한다. 고정 표 세 개가 각 테스트의 출처다.
- [ ] 라이브. `ansible-lint`가 문서에서 걸리는 위반 0으로 끝난다. 명령은 `uv run ansible-lint`다.
- [ ] 성능. `uv run ansible-lint`의 `real`이 부모에서 같은 명령을 잰 값의 2배를 넘으면 실패다.
- [ ] 리뷰. 머지 전에 운영자 확인.

## pr-10 사람 컷오버

이슈 10. 코드 PR이 아니다.

- [ ] 의존. `pr-09` 머지.
- [ ] 파일. 없음. Semaphore, OpenBao, 비공개 노트만 바꾼다.
- [ ] 변경 하나. AppRole, 템플릿, check 대조, 카나리 2대, 템플릿 교체.
- [ ] 보이는 결과. 운영 절차가 새 템플릿을 가리키고, 기존 템플릿은 사용 중지로 표시된다.
- [ ] 단위. 해당 없음. 에이전트 테스트로 대체하지 않는다.
- [ ] 라이브. 새 AppRole이 `provision` 계열 이상의 경로를 읽지 못한다. check 대조에서 두 템플릿의 차이가 설명되고 원인이 해소된다. 카나리 현대 1대와 raw 1대에서 접속, sudo, Security Regression이 통과한다. 카나리 이름과 결과 상세는 비공개 노트에만 둔다.
- [ ] 성능. 해당 없음. 운영 호스트 적용 시간을 성공 기준으로 삼지 않는다.

## 범위 밖

- `ppzxc.infra_common` 추출.
- `infra-automation`의 롤 삭제. Configuration Drift, OpenObserve 감사 알림, Host Agents 설치 전 확인, `host_audit` AppRole 이유, 이 네 가지가 풀리기 전이다.
- 하드닝 정책 값을 새로 설계하는 일. 값은 OpenBao로 옮기고, 의미는 유지한다.
- `.env` 복사. 메인 클론의 미추적 `.env`는 커밋하지 않는다.
