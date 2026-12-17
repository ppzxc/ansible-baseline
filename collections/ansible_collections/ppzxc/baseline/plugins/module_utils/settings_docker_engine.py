"""docker_engine 롤 옵션 분류. E 일반, H 호스트 고정, S 비밀, I 선택자/구조, D 기본값, T 테스트."""

OPTIONS = {
    "baseline_docker_engine_log_driver": "E",
    "baseline_docker_engine_log_max_size": "E",
    "baseline_docker_engine_log_max_file": "E",
    "baseline_docker_engine_log_labels": "E",
    "baseline_docker_engine_live_restore": "E",
    "baseline_docker_engine_metrics_enabled": "E",
    "baseline_docker_engine_metrics_address": "H",
    "baseline_docker_engine_userland_proxy": "E",
    "baseline_docker_engine_iptables": "E",
    "baseline_docker_engine_experimental": "E",
    "baseline_docker_engine_icc": "E",
    "baseline_docker_engine_no_new_privileges": "E",
    "baseline_docker_engine_userns_remap": "H",
    "baseline_docker_engine_selinux_enabled": "E",
    "baseline_docker_engine_seccomp_profile": "E",
    "baseline_docker_engine_storage_driver": "E",
    "baseline_docker_engine_default_ulimits": "E",
    "baseline_docker_engine_gpg_fingerprint": "E",
    "baseline_docker_engine_package_version": "E",
    "baseline_docker_engine_rootless": "E",
    "baseline_docker_engine_daemon_json_extra": "E",
    "baseline_docker_engine_require_explicit_docker_access": "E",
    "baseline_docker_engine_socket_mode": "E",
    "baseline_docker_engine_socket_group": "D",
    "baseline_docker_engine_audit_group_members": "E",
    "baseline_docker_engine_prune_undeclared_docker_members": "E",
    "baseline_docker_engine_dockersvc_in_docker_group": "E",
    "baseline_docker_engine_live": "T",
    "baseline_docker_engine_mgmt_group": "D",
    "baseline_docker_engine_mgmt_gid": "D",
    "baseline_docker_engine_svc_user": "D",
    "baseline_docker_engine_svc_uid": "D",
    "baseline_docker_engine_fhs_directories": "E",
}

# ENV로 받을 때 JSON 문자열을 해석할 구조형 옵션의 타입.
STRUCTURED = {
    "baseline_docker_engine_daemon_json_extra": "dict",
    "baseline_docker_engine_default_ulimits": "list",
    "baseline_docker_engine_fhs_directories": "list",
}
