import unittest

from pyshark import FileCapture

import Configuration
from Prioritizer import Prioritizer
from QueueHandler import QueueHandler
from Router.HostRouter import HostRouter
from Router.PacketQueue import PacketQueue
from Router.ProtocolRouter import ProtocolRouter


class PrioritizerTest(unittest.TestCase):

    def __init__(self, methodName: str = "runTest") -> None:
        Configuration.update_configuration({"internal_network_address": "192.168.1.0/24"})
        super().__init__(methodName)

    def setUp(self) -> None:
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

        self.prioritizer_0 = Prioritizer(self.queue_handler_test0)
        self.prioritizer_1 = Prioritizer(self.queue_handler_test1)
        self.prioritizer_2 = Prioritizer(self.queue_handler_test2)
        self.prioritizer_3 = Prioritizer(self.queue_handler_test3)

        return super().setUp()

    def test_queue_size_sum(self):
        validate_sum_0 = 5 * 20  # 20 Pakete in 5 Queues (universal + 3 Prot + 1 Host)
        validate_sum_1 = 4 * 40 + 2 * 20  # 20 Pakete in 2 Host, 40 Pakete in  3 Prot & universal
        validate_sum_2 = 5 * 40  # 40 Pakete in 5 Queues
        validate_sum_3 = 4 * 80 + 2 * 40  # 40 Pakete in 2 Host, 80 Pakete in 3 Prot & universal

        self.assertEqual(self.prioritizer_0._get_queue_size_sum(), validate_sum_0)
        self.assertEqual(self.prioritizer_1._get_queue_size_sum(), validate_sum_1)
        self.assertEqual(self.prioritizer_2._get_queue_size_sum(), validate_sum_2)
        self.assertEqual(self.prioritizer_3._get_queue_size_sum(), validate_sum_3)

    def test_calculate_priority(self):
        queue_size_sum_3 = 4 * 80 + 2 * 40  # 40 Pakete in 2 Host, 80 Pakete in 3 Prot & universal
        universal_queue: PacketQueue = self.queue_handler_test3.router_dict["universal"].get_queue()
        universal_queue_size = universal_queue.get_queue_size()

        # Ohne Age
        universal_queue.set_age(0)
        universal_priority = universal_queue_size / queue_size_sum_3
        calculated_priority = self.prioritizer_3._calculate_priority(self.queue_handler_test3.router_dict["universal"])
        self.assertEqual(universal_priority, calculated_priority)

        # Mit Age
        self.queue_handler_test3.router_dict["universal"].get_queue().set_age(7)
        universal_priority_age = (universal_queue_size / queue_size_sum_3) * (1.1**7)
        calculated_priority_age = self.prioritizer_3._calculate_priority(
            self.queue_handler_test3.router_dict["universal"]
        )
        self.assertEqual(universal_priority_age, calculated_priority_age)

    def test_set_queue_priority(self):

        self.assertEqual(Configuration.get("min_packet_count"), 10)

        ip_queue: PacketQueue = self.prioritizer_0.queue_handler.router_dict["ip"].get_queue()
        ip_queue._queue = ip_queue._queue[:5]

        host_queue: PacketQueue = self.prioritizer_0.queue_handler.router_dict["192.168.1.1"].get_queue()
        host_queue._queue = host_queue._queue[:9]

        host_router = HostRouter("192.168.1.1")
        host_router.queue = host_queue
        host_router.check_queue_conditions()

        ip_router = ProtocolRouter("ip")
        ip_router.queue = ip_queue
        ip_router.check_queue_conditions()

        self.prioritizer_0.queue_handler.router_dict["ip"] = ip_router
        self.prioritizer_0.queue_handler.router_dict["192.168.1.1"] = host_router

        for router in self.prioritizer_0.queue_handler.router_dict.values():
            self.assertEqual(router.get_queue().get_queue_priority(), 0)

        self.prioritizer_0._set_queue_priority()

        queue_size_sum = 3 * 20 + 5 + 9
        expected_priorities = {
            "universal": 20 / queue_size_sum,
            "eth": 20 / queue_size_sum,
            "tcp": 20 / queue_size_sum,
            "ip": 0,
            "192.168.1.1": 0,
        }

        for identifier, router in self.prioritizer_0.queue_handler.router_dict.items():
            self.assertEqual(expected_priorities[identifier], router.get_queue().get_queue_priority())

    def test_all_queues_empty(self):
        self.assertFalse(self.prioritizer_0._all_queues_empty())

        self.prioritizer_0.queue_handler.router_dict["eth"] = ProtocolRouter("eth")
        self.prioritizer_0.queue_handler.router_dict["ip"] = ProtocolRouter("ip")
        self.prioritizer_0.queue_handler.router_dict["tcp"] = ProtocolRouter("tcp")
        self.prioritizer_0.queue_handler.router_dict["192.168.1.1"] = HostRouter("192.168.1.1")

        self.assertFalse(self.prioritizer_0._all_queues_empty())

        self.prioritizer_0.queue_handler.router_dict["universal"] = ProtocolRouter("universal")
        self.assertTrue(self.prioritizer_0._all_queues_empty())

    def test_clear_non_selected_routers(self):
        original_queue_lens = {
            identifier: router.get_queue().get_queue_size()
            for identifier, router in self.prioritizer_0.queue_handler.router_dict.items()
        }

        # all routers are in selected_routers
        self.prioritizer_0._clear_remaining_packets_from_routers(
            [router for router in self.prioritizer_0.queue_handler.router_dict.values()]
        )

        new_queue_lens = {
            identifier: router.get_queue().get_queue_size()
            for identifier, router in self.prioritizer_0.queue_handler.router_dict.items()
        }

        # Queue lengths must be unchanged
        self.assertDictEqual(original_queue_lens, new_queue_lens)

        exptected_queue_lens = {"universal": 20, "eth": 20, "ip": 0, "tcp": 0, "192.168.1.1": 0}
        selected_routers = [
            self.prioritizer_0.queue_handler.router_dict["universal"],
            self.prioritizer_0.queue_handler.router_dict["eth"],
        ]

        self.prioritizer_0._clear_remaining_packets_from_routers(selected_routers)

        new_queue_lens = {
            identifier: router.get_queue().get_queue_size()
            for identifier, router in self.prioritizer_0.queue_handler.router_dict.items()
        }

        self.assertDictEqual(exptected_queue_lens, new_queue_lens)

    def test_priority_selection(self):
        self.prioritizer_0._set_queue_priority()
        router_list = list(self.prioritizer_0.queue_handler.router_dict.values())

        self.assertListEqual(
            [router.get_queue().get_queue_priority() for router in router_list], [0.2, 0.2, 0.2, 0.2, 0.2]
        )

        for router in router_list:
            if router.identifier == "eth" or router.identifier == "ip":
                router.get_queue().set_queue_priority(0)

        original_router_list = router_list.copy()
        expected_identifiers = ["universal", "tcp", "192.168.1.1"]

        selected_router1, router_list = self.prioritizer_0.priority_selection(router_list)
        self.assertIsNotNone(selected_router1)
        self.assertIn(selected_router1, expected_identifiers)
        if selected_router1 is not None:
            expected_identifiers.remove(selected_router1)

        for router in original_router_list:
            if router.identifier == selected_router1:
                original_router_list.remove(router)
                break
        self.assertListEqual(original_router_list, router_list)

        selected_router2, router_list = self.prioritizer_0.priority_selection(router_list)
        self.assertIsNotNone(selected_router2)
        self.assertIn(selected_router2, expected_identifiers)
        if selected_router2 is not None:
            expected_identifiers.remove(selected_router2)

        for router in original_router_list:
            if router.identifier == selected_router2:
                original_router_list.remove(router)
                break
        self.assertListEqual(original_router_list, router_list)

        selected_router3, router_list = self.prioritizer_0.priority_selection(router_list)
        self.assertIsNotNone(selected_router3)
        self.assertIn(selected_router3, expected_identifiers)

        for router in original_router_list:
            if router.identifier == selected_router3:
                original_router_list.remove(router)
                break
        self.assertListEqual(original_router_list, router_list)

    def test_refresh_router_attributes(self):
        self.prioritizer_0._set_queue_priority()
        router_dict = self.prioritizer_0.queue_handler.router_dict
        selected_router_identifier = "eth"

        self.prioritizer_0._refresh_router_attributes(selected_router_identifier)

        expected_ages = {"eth": 0, "ip": 1, "tcp": 1, "universal": 1, "192.168.1.1": 1}
        ages = {identifier: router.get_queue().get_age() for identifier, router in router_dict.items()}

        self.assertDictEqual(expected_ages, ages)

    def test_prepare_block_for_analysis(self):
        router_dict = self.prioritizer_0.queue_handler.router_dict
        selected_router_identifier = "192.168.1.1"

        self.prioritizer_0._prepare_block_for_analysis(selected_router_identifier)

        expected_queue_lens = {"universal": 20, "eth": 20, "ip": 20, "tcp": 20, "192.168.1.1": 0}
        queue_lens = {identifier: router.get_queue().get_queue_size() for identifier, router in router_dict.items()}

        self.assertDictEqual(queue_lens, expected_queue_lens)

    def test_delete_empty_routers(self):
        empty_prot_router = ProtocolRouter("eth")
        empty_host_router = HostRouter("192.168.1.1")

        self.prioritizer_0.queue_handler.router_dict["eth"] = empty_prot_router
        self.prioritizer_0.queue_handler.router_dict["192.168.1.1"] = empty_host_router

        self.prioritizer_0._delete_empty_routers()

        expected_router_identifiers = ["universal", "ip", "tcp"]
        router_identifiers = list(self.prioritizer_0.queue_handler.router_dict.keys())

        self.assertListEqual(expected_router_identifiers, router_identifiers)
