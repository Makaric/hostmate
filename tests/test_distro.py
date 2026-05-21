from hostmate.distro import distro_from_mapping, parse_os_release


def test_parse_os_release() -> None:
    parsed = parse_os_release('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
    assert parsed["ID"] == "ubuntu"
    assert parsed["VERSION_ID"] == "24.04"


def test_supported_ubuntu_detection() -> None:
    distro = distro_from_mapping({"ID": "ubuntu", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04 LTS"})
    assert distro.supported is True
    assert distro.family == "debian"


def test_unsupported_distribution_is_observe_only() -> None:
    distro = distro_from_mapping({"ID": "fedora", "VERSION_ID": "42", "PRETTY_NAME": "Fedora"})
    assert distro.supported is False

