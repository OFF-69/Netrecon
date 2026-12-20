import pytest
from utils.helpers import expand_targets, parse_port_range, is_valid_ip


def test_expand_single_ip():
    assert expand_targets("10.0.0.5") == ["10.0.0.5"]


def test_expand_comma_list_and_dedupe():
    assert expand_targets("10.0.0.1, 10.0.0.2,10.0.0.1") == ["10.0.0.1", "10.0.0.2"]


def test_expand_cidr_excludes_network_and_broadcast():
    assert expand_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_expand_mixed():
    assert expand_targets("10.0.0.9,192.168.1.0/30") == ["10.0.0.9", "192.168.1.1", "192.168.1.2"]


@pytest.mark.parametrize("bad", ["not-an-ip", "300.1.1.1", "10.0.0.0/99"])
def test_expand_invalid_raises(bad):
    with pytest.raises(ValueError):
        expand_targets(bad)


def test_parse_port_range_mixed():
    assert parse_port_range("22,80,100-102") == [22, 80, 100, 101, 102]


@pytest.mark.parametrize("bad", ["0", "70000", "1-70000"])
def test_parse_port_range_bounds(bad):
    with pytest.raises(ValueError):
        parse_port_range(bad)


def test_is_valid_ip():
    assert is_valid_ip("127.0.0.1") and not is_valid_ip("999.0.0.1")


def test_expand_targets_rejects_empty_scope():
    with pytest.raises(ValueError):
        expand_targets("  ")


def test_expand_targets_caps_large_cidr_before_expansion():
    with pytest.raises(ValueError, match="safety limit"):
        expand_targets("10.0.0.0/8")


def test_expand_targets_rejects_empty_comma_item():
    with pytest.raises(ValueError, match="empty item"):
        expand_targets("10.0.0.1,")


def test_validate_port_spec_allows_normal_ports_and_ranges():
    from utils.helpers import validate_port_spec
    assert validate_port_spec("022,80,443,8000-8100") == "22,80,443,8000-8100"


@pytest.mark.parametrize("bad", ["80,,443", "1-0", "80-79", "80 --script vuln", "0", "65536"])
def test_validate_port_spec_rejects_invalid_or_extra_nmap_arguments(bad):
    from utils.helpers import validate_port_spec
    with pytest.raises(ValueError):
        validate_port_spec(bad)
