"""Validation shared by the rule API and forwarding runtime."""
import ipaddress


def target_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if (address.is_unspecified or address.is_multicast or address.is_loopback
            or address.is_link_local or address.is_reserved or address.packed[0] == 0):
        raise ValueError("Invalid IPv4 destination")
    return address

def allowed_target(value):
    try:
        target_ipv4(value)
    except (ValueError, TypeError):
        return False
    return True
