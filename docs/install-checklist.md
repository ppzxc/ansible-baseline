# 설치 시점 기준선 체크리스트 (S01)

이 체크리스트는 `roles/common/tasks/preflight.yml`의 읽기 전용 검증 태스크와 같은 기준을 나열한다.
검증은 이미 설치된 호스트의 파티션·암호화·부팅 구성을 바꾸지 않는다. 설치 이미지/파이프라인에서
보장할 항목은 설치 단계에 넘기고, 여기서는 사실과 활성 마운트/파일 권한만 대조한다.

## 검증 항목과 옵션

| 항목 | 옵션(기본값) | 태스크(Spec ID) | 실패 조건 |
| --- | --- | --- | --- |
| OS 매트릭스·EOL | `baseline_common_os_support_matrix` (RedHat 9/10, Rocky 9/10, Ubuntu 22.04/24.04, Debian 12/13), `baseline_common_allow_legacy_os` (`false`) | `[COMMON-060]` | 지원 밖 배포판/버전. CentOS/RHEL 6·7은 호스트 옵션 `baseline_common_allow_legacy_os: true`가 있는 raw 경로만 경고로 허용 |
| 루트 디스크 암호화 | `baseline_common_require_encrypted_root` (`true`) | `[COMMON-061]` | `/`가 블록 장치가 아니거나 `lsblk`/dm uuid에서 `crypt`/LUKS가 확인되지 않음. 장치 이름에 `luks`가 들어간 것만으로는 통과하지 않음 |
| UEFI Secure Boot | `baseline_common_require_secure_boot` (`true`) | `[COMMON-062]` | 레거시 BIOS, Secure Boot 비활성, efivar를 읽을 수 없음 |
| 별도 파티션 | `baseline_common_required_partitions` (`/`, `/var`, `/var/log`, `/var/log/audit`, `/home`) | `[COMMON-063]` | 필수 마운트 지점이 `findmnt`에 없음 |
| 마운트 옵션 | `baseline_common_mount_options` (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`) | `[COMMON-064]` | 마운트 지점이 없거나 `nodev/nosuid/noexec` 중 빠진 옵션이 있음 |
| 부트로더 설정 권한 | `baseline_common_bootloader_require_config_mode` (`"0400"`) | `[COMMON-065]` | `grub.cfg`가 없거나 요구 모드와 다름 |

`baseline_common_install_checks_strict`가 `true`(기본)이면 위 실패 조건이 태스크 실패다.
`false`이면 같은 항목을 경고 메시지로 낮춘다. 경고 모드에서도 검사 태스크는 아무것도 바꾸지 않는다.

## 설치 파이프라인 핸드오프

사후 재구성하지 않는 항목은 이미지/설치 파이프라인에서 만든다.

- RHEL/Rocky: `redhat.rhel_system_roles`(업스트림 `fedora.linux_system_roles`)의 `storage`·`bootloader`·`nbde_client`로 파티션, 부트로더, LUKS/TPM을 구성한다.
- 공통 LUKS 도구가 필요하면 `community.crypto.luks_device`를 설치 이미지 단계에서만 쓴다.
- 설치 후 OpenSCAP/ComplianceAsCode 사전 점검으로 같은 기준을 교차 확인한다.

## 검증 한계 (컨테이너·커널·펌웨어)

- 컨테이너 테스트(`baseline_common_live: false`)와 container fact 호스트는 `/`, 마운트, Secure Boot, 부트로더가 컨테이너 런타임 것이므로 OS 검사만 수행하고 나머지 검사는 건너뛴다.
- Secure Boot efivar와 `/sys/firmware/efi`는 가상 머신/커널·펌웨어에 따라 없을 수 있다. 없는 경우는 위반으로 본다(정책을 끄려면 옵션을 `false`로 둔다).
- 디스크 암호화는 루트가 실제 블록 장치일 때만 확인할 수 있고 TPM-only 해제 정책 자체는 검증하지 않는다.
- 부트로더 권한 검사는 일반적인 `/boot/grub2/grub.cfg`, `/boot/grub/grub.cfg`, `/boot/efi/EFI/*/grub.cfg` 경로만 본다. 다른 경로를 쓰는 호스트는 설치 파이프라인에서 같은 정책을 확인해야 한다.
- 단위 시험은 가짜 fact와 명령 출력으로 각 실패/경고 분기를 검증한다(`tests/test_common_hardening.py`).

## S02/S03 패치 정책 책임

- `baseline_common_security_updates_enabled: true`이면 이 저장소가 RedHat `dnf-automatic` 또는 Debian/Ubuntu `unattended-upgrades`를 설정한다.
- `false`이면 자동 업데이트 설정을 하지 않고 외부 패치·재부팅 체계에 넘긴다. 이 경우 패치 적용과 재부팅 증적은 외부 체계가 책임진다.
- `baseline_common_repo_gpgcheck: true`는 `repomd.xml.asc`를 제공하는 저장소를 전제로 한다. EPEL처럼 메타데이터 서명 파일이 없는 저장소를 함께 쓰면 예외 등록부에 남기고 호스트 옵션을 `false`로 두거나 해당 저장소를 제거한다. 패키지 서명 `gpgcheck=1`은 계속 강제한다.
- 자동 재부팅은 `baseline_common_automatic_reboot`(기본 `false`)로 켜며 Debian/Ubuntu 재부팅 시각은 `baseline_common_automatic_reboot_time`을 쓴다.
- Raw 경로(CentOS 6/7)는 저장소 GPG 정책·자동 업데이트·cron/at 제한을 지원하지 않는다. `roles/common/tasks/raw.yml`의 범위 주석을 따른다.
