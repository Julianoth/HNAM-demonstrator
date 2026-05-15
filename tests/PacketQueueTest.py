import unittest

from pyshark import FileCapture

import Configuration
from QueueHandler import QueueHandler
from Router.PacketQueue import PacketQueue


class PacketQueueTest(unittest.TestCase):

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

        self.min_packet_count = Configuration.get("min_packet_count")
        return super().setUp()

    def test_queue_size(self):
        queue_size_0 = self.queue_handler_test0.router_dict["universal"].get_queue().get_queue_size()
        queue_size_1 = self.queue_handler_test1.router_dict["universal"].get_queue().get_queue_size()
        queue_size_2 = self.queue_handler_test2.router_dict["universal"].get_queue().get_queue_size()
        queue_size_3 = self.queue_handler_test3.router_dict["universal"].get_queue().get_queue_size()

        self.assertEqual(queue_size_0, 20)
        self.assertEqual(queue_size_1, 40)
        self.assertEqual(queue_size_2, 40)
        self.assertEqual(queue_size_3, 80)

    def test_threshold(self):
        self.queue_handler_test0.router_dict["universal"].check_queue_conditions()
        self.queue_handler_test1.router_dict["universal"].check_queue_conditions()
        self.queue_handler_test2.router_dict["universal"].check_queue_conditions()
        self.queue_handler_test3.router_dict["universal"].check_queue_conditions()

        threshold_0 = self.queue_handler_test0.router_dict["universal"].get_queue().over_packet_threshold
        threshold_1 = self.queue_handler_test1.router_dict["universal"].get_queue().over_packet_threshold
        threshold_2 = self.queue_handler_test2.router_dict["universal"].get_queue().over_packet_threshold
        threshold_3 = self.queue_handler_test3.router_dict["universal"].get_queue().over_packet_threshold

        self.assertTrue(threshold_0)
        self.assertTrue(threshold_1)
        self.assertTrue(threshold_2)
        self.assertTrue(threshold_3)

    def test_pop_next_window(self):
        universal_queue_0: PacketQueue = self.queue_handler_test0.router_dict["universal"].get_queue()
        universal_queue_1: PacketQueue = self.queue_handler_test1.router_dict["universal"].get_queue()
        universal_queue_2: PacketQueue = self.queue_handler_test2.router_dict["universal"].get_queue()
        universal_queue_3: PacketQueue = self.queue_handler_test3.router_dict["universal"].get_queue()

        block_0 = universal_queue_0.pop_next_window()
        block_1 = universal_queue_1.pop_next_window()
        block_2 = universal_queue_2.pop_next_window()
        block_3 = universal_queue_3.pop_next_window()

        self.assertListEqual([], universal_queue_0.get_queue())
        self.assertListEqual([], universal_queue_1.get_queue())
        self.assertListEqual([], universal_queue_2.get_queue())
        self.assertListEqual([], universal_queue_3.get_queue())

        self.assertEqual(len(block_0), 20)
        self.assertEqual(len(block_1), 40)
        self.assertEqual(len(block_2), 40)
        self.assertEqual(len(block_3), 80)

    def test_add_item(self):
        packet_queue: PacketQueue = self.queue_handler_test0.router_dict["universal"].get_queue()
        packet_queue._queue = packet_queue._queue[: (self.min_packet_count - 1)]

        packet_queue.check_conditions()
        self.assertFalse(packet_queue.over_packet_threshold)

        packet = packet_queue._queue[0]
        packet_queue.add_item(packet)

        self.assertEqual(packet_queue.get_queue_size(), self.min_packet_count)
        self.assertTrue(packet_queue.over_packet_threshold)

    def test_binary_search(self):
        test0_first_timestamp = float("1718091317.807425000")
        test0_seventh_timestamp = float("1718091317.808392000")
        test0_last_timestamp = float("1718091317.810306000")

        packet_queue = self.queue_handler_test0.router_dict["universal"].get_queue()

        first_index = PacketQueue._binary_search_timestamp(
            test0_first_timestamp, packet_queue.get_queue(), 0, len(packet_queue.get_queue())
        )

        seventh_index = PacketQueue._binary_search_timestamp(
            test0_seventh_timestamp, packet_queue.get_queue(), 0, len(packet_queue.get_queue())
        )

        last_index = PacketQueue._binary_search_timestamp(
            test0_last_timestamp, packet_queue.get_queue(), 0, len(packet_queue.get_queue())
        )

        self.assertEqual(first_index, 0)
        self.assertEqual(seventh_index, 6)
        self.assertEqual(last_index, 19)

    def test_get_pkt_idx_of_timestamp(self):
        test1_timestamp_at_idx_20 = "1718091373.397103000"
        self.assertEqual(
            self.queue_handler_test1.router_dict["universal"]
            .get_queue()
            .get_pkt_idx_of_timestamp(test1_timestamp_at_idx_20),
            20,
        )
