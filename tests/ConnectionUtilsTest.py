import unittest

from pyshark import FileCapture
from pyshark.packet.packet import Packet

import Configuration
from QueueHandler import QueueHandler
from utils import connection_utils


class ConnectionUtilsTest(unittest.TestCase):

    def __init__(self, methodName: str = "runTest") -> None:
        Configuration.update_configuration({"internal_network_address": "127.0.0.0/8"})
        super().__init__(methodName)

    def setUp(self):

        self.queue_handler_test0 = QueueHandler()
        self.queue_handler_test1 = QueueHandler()
        self.queue_handler_test2 = QueueHandler()
        self.queue_handler_test3 = QueueHandler()

        capture0 = FileCapture(input_file="./tests/test_data/Test0_1s_1e_1con_tcp_20pkts.pcap")
        capture1 = FileCapture(input_file="./tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap")
        capture2 = FileCapture(input_file="./tests/test_data/Test2_1s_2e_2con_tcp_40pkts.pcap")
        capture3 = FileCapture(input_file="./tests/test_data/Test3_2s_2e_4con_tcp_80pkts.pcap")

        capture0.apply_on_packets(lambda p: self.queue_handler_test0.handle_packet(p))
        capture1.apply_on_packets(lambda p: self.queue_handler_test1.handle_packet(p))
        capture2.apply_on_packets(lambda p: self.queue_handler_test2.handle_packet(p))
        capture3.apply_on_packets(lambda p: self.queue_handler_test3.handle_packet(p))

        return super().setUp()

    def test_get_connection_layer_name(self):

        packet: Packet = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue()[0]
        layer_name = connection_utils.get_connection_layer_name(packet)
        self.assertEqual("tcp", layer_name)

    def test_get_ports(self):

        packet: Packet = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue()[0]
        src_port, dst_port = connection_utils.get_ports(packet)

        self.assertEqual(src_port, "10000")
        self.assertEqual(dst_port, "20000")

    def test_get_protocol_names(self):
        packet: Packet = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue()[0]

        protocols = connection_utils.get_protocol_names(packet)
        expected_protocols = ["eth", "ip", "tcp"]
        self.assertListEqual(protocols, expected_protocols)

    def test_get_packet_info(self):

        packet: Packet = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue()[0]
        protocol, ip_src, ip_dst, src_port, dst_port = connection_utils.get_packet_info(packet)

        self.assertEqual(protocol, "tcp")
        self.assertEqual(ip_src, "192.168.1.1")
        self.assertEqual(ip_dst, "10.0.0.1")
        self.assertEqual(src_port, "10000")
        self.assertEqual(dst_port, "20000")

    def test_get_all_connections(self):
        connection_queue_handler = QueueHandler()

        FileCapture(input_file="./tests/test_data/connection_rebuild_test.pcap").apply_on_packets(
            lambda p: connection_queue_handler.handle_packet(p)
        )
        packet_block: list[Packet] = connection_queue_handler.router_dict["universal"].get_queue().pop_next_window()
        self.assertEqual(len(packet_block), 45)

        connections = connection_utils.get_all_connections_in_packet_list(packet_block)
        self.assertEqual(len(list(connections.keys())), 5)

        tcp_connections = len([1 for conn_tuple in connections.keys() if conn_tuple[0] == "tcp"])
        udp_connections = len([1 for conn_tuple in connections.keys() if conn_tuple[0] == "udp"])

        self.assertEqual(tcp_connections, 3)
        self.assertEqual(udp_connections, 2)

        for connection_queue in connections.values():
            self.assertEqual(connection_queue.get_queue_size(), 5)

        protocols = {conn_tuple[0] for conn_tuple in connections}
        expected_protocols = {"tcp", "udp"}
        self.assertSetEqual(protocols, expected_protocols)

        src_addresses = {conn_tuple[1] for conn_tuple in connections}
        dst_addresses = {conn_tuple[2] for conn_tuple in connections}

        expected_src_addresses = {"1.2.3.4", "127.0.1.1", "127.0.0.1"}
        expected_dst_addresses = {"127.0.1.1", "127.0.0.1"}

        self.assertSetEqual(src_addresses, expected_src_addresses)
        self.assertSetEqual(dst_addresses, expected_dst_addresses)

        src_ports = {conn_tuple[3] for conn_tuple in connections}
        dst_ports = {conn_tuple[4] for conn_tuple in connections}

        expected_src_ports = {"27907", "53", "13044", "80"}
        expected_dst_ports = {"40125", "13044", "80"}

        self.assertSetEqual(src_ports, expected_src_ports)
        self.assertSetEqual(dst_ports, expected_dst_ports)
