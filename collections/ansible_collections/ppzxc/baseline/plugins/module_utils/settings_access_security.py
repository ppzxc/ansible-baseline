"""access_security 롤 옵션 분류. E 일반, H 호스트 고정, S 비밀, I 선택자/구조, D 기본값, T 테스트."""

OPTIONS = {
    "baseline_access_security_host_key_verification": "H",
    "baseline_access_security_known_hosts": "H",
    "baseline_access_security_bootstrap_allow_unverified_host_key": "H",
    "baseline_access_security_enabled": "E",
    "baseline_access_security_ssh_ca_enabled": "E",
    "baseline_access_security_ssh_ca_public_key": "E",
    "baseline_access_security_ssh_ca_path": "E",
    "baseline_access_security_principals_dir": "E",
    "baseline_access_security_allowed_principals": "E",
    "baseline_access_security_boundary_enabled": "E",
    "baseline_access_security_boundary_metadata_path": "E",
    "baseline_access_security_boundary_target_type": "E",
    "baseline_access_security_boundary_target_port": "H",
    "baseline_access_security_boundary_worker_tags": "H",
}

# ENV로 받을 때 JSON 문자열을 해석할 구조형 옵션의 타입.
STRUCTURED = {
    "baseline_access_security_allowed_principals": "list",
    "baseline_access_security_boundary_worker_tags": "list",
}
