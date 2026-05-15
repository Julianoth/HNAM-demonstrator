# Library that provides functions that help with determining the connection parameters of packets
import ipaddress
from ipaddress import IPv4Network, IPv4Address, IPv6Address
from pyshark.packet.packet import Packet
import Configuration


def is_internal_ip(ip_address_str: str) -> bool:
    ip_address = ipaddress.ip_address(ip_address_str)
    return is_internal_ipv4(ip_address) if isinstance(ip_address, IPv4Address) else is_internal_ipv6(ip_address)


def is_internal_ipv4(ipv4_address: IPv4Address) -> bool:
    """
    Checks if given ip address is an internal address based on the internal network address specified in the
    config file or is the special address 0.0.0.0
    """
    internal_nw_address = IPv4Network(Configuration.get("internal_network_address"), True)
    return ipv4_address in internal_nw_address or ipv4_address == IPv4Address("0.0.0.0")


def is_internal_ipv6(ipv6_address: IPv6Address) -> bool:
    return (
        ipv6_address.is_private or ipv6_address.is_loopback or ipv6_address.is_site_local or ipv6_address.is_link_local
    )


def get_packet_info(packet: Packet) -> tuple:
    ip_src, ip_dst = None, None
    if "IP" in packet:
        if hasattr(packet.ip, "src") or hasattr(packet.ip, "dst"):
            ip_src = packet.ip.src
            ip_dst = packet.ip.dst
    protocol = get_connection_layer_name(packet)
    src_port, dst_port = get_ports(packet)

    return protocol, ip_src, ip_dst, src_port, dst_port


def get_connection_layer_name(packet: Packet) -> str | None:
    protocol = None
    layers = set(get_protocol_names(packet))
    intersection = layers & {"tcp", "udp"}
    if intersection is not None and len(intersection) > 0:
        protocol = intersection.pop()

    return protocol


def get_ports(packet: Packet) -> tuple:
    protocol = get_connection_layer_name(packet)
    ports = (None, None)
    try:
        ports = packet[protocol].srcport, packet[protocol].dstport
    except:
        pass
    return ports


def get_all_connections_in_packet_list(packets: list[Packet]) -> dict:
    from router.ConnectionRouter import ConnectionRouter

    connections = ConnectionRouter()
    for packet in packets:
        connections.insert_packet(packet)

    return connections.connections


def get_protocol_names(packet: Packet) -> list[str]:
    return list(map(lambda layer: layer.layer_name.casefold(), packet.layers))
