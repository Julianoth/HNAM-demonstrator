import unittest

from pyshark import FileCapture
from pyshark.packet.packet import Packet

import Configuration
from QueueHandler import QueueHandler


class QueueHandlerTest(unittest.TestCase):

    def __init__(self, methodName: str = "runTest") -> None:
        Configuration.update_configuration({"internal_network_address": "192.168.1.0/24"})
        super().__init__(methodName)

    def setUp(self) -> None:
        self.packet_threshold = Configuration.get("min_packet_count")
        self.internal_ip_range = Configuration.get("internal_network_address")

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

    def test_handle_packets(self):

        test0_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp"]
        test1_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp", "192.168.1.2"]
        test2_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp"]
        test3_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp", "192.168.1.2"]

        router_dicts_0 = list(self.queue_handler_test0.router_dict.keys())
        router_dicts_1 = list(self.queue_handler_test1.router_dict.keys())
        router_dicts_2 = list(self.queue_handler_test2.router_dict.keys())
        router_dicts_3 = list(self.queue_handler_test3.router_dict.keys())

        self.assertListEqual(router_dicts_0, test0_router_dict_keys)
        self.assertListEqual(router_dicts_1, test1_router_dict_keys)
        self.assertListEqual(router_dicts_2, test2_router_dict_keys)
        self.assertListEqual(router_dicts_3, test3_router_dict_keys)

        packet_count_to_router_dicts = {
            "20": self.queue_handler_test0.router_dict,
            "40": self.queue_handler_test1.router_dict,
            "40": self.queue_handler_test2.router_dict,
        }

        for packet_count, router_dict in packet_count_to_router_dicts.items():
            for router in router_dict.values():
                self.assertEqual(router.get_queue().get_queue_size(), int(packet_count))

        # Spezialfall Test 3: In Protokoll-Routers sind 80 Pakete enthalten, in Host-Routern 40
        test3_protocol_router_identifiers = ["universal", "eth", "ip", "tcp"]
        test3_host_router_identifiers = ["192.168.1.1", "192.168.1.2"]

        for p_id in test3_protocol_router_identifiers:
            self.assertEqual(self.queue_handler_test3.router_dict[p_id].get_queue().get_queue_size(), 80)

        for h_id in test3_host_router_identifiers:
            self.assertEqual(self.queue_handler_test3.router_dict[h_id].get_queue().get_queue_size(), 40)

    def test_find_routers(self):

        tcp_packet: Packet = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue()[0]

        found_routers = self.queue_handler_test1._find_routers(tcp_packet)
        found_routers_identfiers = list(map(lambda r: r.identifier, found_routers))

        expected_router_identifiers = ["universal", "192.168.1.1", "eth", "ip", "tcp"]
        self.assertListEqual(found_routers_identfiers, expected_router_identifiers)

    def test_remove_router(self):

        test0_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp"]
        self.assertEqual(list(self.queue_handler_test0.router_dict.keys()), test0_router_dict_keys)

        # universal darf nicht entfernt werden
        self.queue_handler_test0.remove_router("universal")
        self.assertEqual(list(self.queue_handler_test0.router_dict.keys()), test0_router_dict_keys)

        self.queue_handler_test0.remove_router("eth")
        self.assertEqual(list(self.queue_handler_test0.router_dict.keys()), ["universal", "192.168.1.1", "ip", "tcp"])

    def test_remove_router_list(self):

        test0_router_dict_keys = ["universal", "192.168.1.1", "eth", "ip", "tcp"]
        self.assertListEqual(list(self.queue_handler_test0.router_dict.keys()), test0_router_dict_keys)

        self.queue_handler_test0.remove_router_list(["universal", "192.168.1.1", "eth", "ip", "tcp"])
        self.assertListEqual(list(self.queue_handler_test0.router_dict.keys()), ["universal"])

    def test_is_internal_ip(self):
        self.assertEqual("192.168.1.0/24", self.internal_ip_range)

        test_ip1 = "192.168.1.117"
        test_ip2 = "192.168.1.255"
        test_ip3 = "192.168.1.1"
        test_ip4 = "1.2.3.4"
        test_ip5 = "172.16.23.24"

        self.assertTrue(self.queue_handler_test0._is_internal_ip(test_ip1))
        self.assertTrue(self.queue_handler_test0._is_internal_ip(test_ip2))
        self.assertTrue(self.queue_handler_test0._is_internal_ip(test_ip3))
        self.assertFalse(self.queue_handler_test0._is_internal_ip(test_ip4))
        self.assertFalse(self.queue_handler_test0._is_internal_ip(test_ip5))
