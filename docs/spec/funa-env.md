# 명세: FUNA Cluster 환경 파일 롤(`roles/funa_env`)

태그 `funa`, `env`. 변수는 `baseline_funa_env_*`. `funa_cluster` 그룹 호스트에만 적용하고 raw 경로에서는 돌지 않는다.

표의 모든 행은 같은 ID의 태스크 이름과 글자까지 같아야 한다. 표에 없는 ID를 태스크에 쓰거나, 태스크에 없는 ID를 표에 두면 `scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 실패한다.

검증 열은 그 태스크를 어떻게 확인하는지다.

- `unit`: `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다. 검증기가 그 참조를 확인한다.
- `molecule:<시나리오>`: 그 시나리오가 verify를 갖고 이 태스크 파일을 converge로 돌린다. 검증기는 구조만 확인한다. 두 번째 실행 `changed=0`(idempotence)과 시나리오 verify가 결과를 본다.

새 태스크는 같은 변경에서 이 표에 행을 더한다.

| Spec ID | 태스크 이름 | 검증 |
| --- | --- | --- |
| [FUNA-001] | Look up the dockermgmt group | molecule:docker |
| [FUNA-002] | Assert the dockermgmt group exists (docker_engine runs first) | molecule:docker |
| [FUNA-002-FACT] | Record whether the dockermgmt group exists | molecule:docker |
| [FUNA-003] | Assert every declared OpenBao document was provided | molecule:docker |
| [FUNA-004] | Index the provided documents by the declared pattern | unit |
| [FUNA-005] | Build the environment files from the OpenBao documents | unit |
| [FUNA-006] | Assert the OpenBao values are complete and valid | molecule:docker |
| [FUNA-007] | Ensure the environment directory exists | molecule:docker |
| [FUNA-008] | Render the non-secret environment file (cluster.env) | molecule:docker |
| [FUNA-009] | Render the consumer secret environment files (proxy, vrrp) | unit |
| [FUNA-010] | Deploy the login shell loader (profile.d) | molecule:docker |
| [FUNA-011] | Look up the keepalived config directory | molecule:docker |
| [FUNA-012] | Keep the keepalived config directory root-only (script security) | molecule:docker |
| [FUNA-013] | Find the keepalived scripts and config files | molecule:docker |
| [FUNA-014] | Keep the keepalived scripts and config files root-owned and not writable | molecule:docker |
| [FUNA-015] | Deploy the unit that starts the keepalived container after boot | molecule:docker |
| [FUNA-016] | Enable the keepalived start-after-boot unit | unit |
| [FUNA-017] | Assert every declared document holds its required keys | unit |
