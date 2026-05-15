import os

os.chdir("..")
import unittest
from unittest.mock import MagicMock
from pyshark.packet.packet import Packet
from router.PacketQueue import PacketQueue
import Configuration


class TestPacketQueue(unittest.TestCase):

    def setUp(self):
        # Mocking Configuration.get to return predefined values
        Configuration.get = MagicMock(
            side_effect=lambda key: {
                "total_window_in_seconds": 10,
                "analysis_window_shift_in_seconds": 2,
                "analysis_window_in_seconds": 4,
                "min_packet_count": 1,
            }[key]
        )

        self.packet_queue = PacketQueue()

    def create_mock_packet(self, sniff_timestamp):
        packet = MagicMock(spec=Packet)
        packet.sniff_timestamp = sniff_timestamp
        return packet

    def test_search_last_packet_in_empty_queue(self):
        self.packet_queue._queue = []
        result = self.packet_queue._search_last_packet_in_window(1000)
        self.assertIsNone(result)

    def test_search_last_packet_above_window(self):
        self.packet_queue._queue = [self.create_mock_packet("1001.12345")]
        result = self.packet_queue._search_last_packet_in_window(1000)
        self.assertEqual(result, 0)

    def test_search_last_packet_within_window(self):
        self.packet_queue._queue = [
            self.create_mock_packet("1000.12345"),
            self.create_mock_packet("1001.12345"),
            self.create_mock_packet("1002.12345"),
        ]
        result = self.packet_queue._search_last_packet_in_window(1001)
        self.assertEqual(result, 0)

    def test_search_last_packet_edge_case(self):
        self.packet_queue._queue = [self.create_mock_packet("1000.12345"), self.create_mock_packet("1001.12345")]
        result = self.packet_queue._search_last_packet_in_window(1000.12345)
        self.assertEqual(result, 0)

    def test_search_last_packet_at_end_of_window(self):
        self.packet_queue._queue = [self.create_mock_packet("1000.12345"), self.create_mock_packet("1001.12345")]
        result = self.packet_queue._search_last_packet_in_window(1001.12345)
        self.assertEqual(result, 1)

    def test_search_last_packet_just_below_next_packet(self):
        self.packet_queue._queue = [
            self.create_mock_packet("1000.12345"),
            self.create_mock_packet("1001.12345"),
            self.create_mock_packet("1002.12345"),
        ]
        result = self.packet_queue._search_last_packet_in_window(1001.12344)
        self.assertEqual(result, 0)

    def test_search_last_packet_last_index(self):
        self.packet_queue._queue = [
            self.create_mock_packet("1000.12345"),
            self.create_mock_packet("1001.12345"),
            self.create_mock_packet("1002.12345"),
        ]
        result = self.packet_queue._search_last_packet_in_window(1003.0)
        self.assertEqual(result, 2)

    def test_search_last_packet_first_packet_after_window(self):
        self.packet_queue._queue = [self.create_mock_packet("1000.12345"), self.create_mock_packet("1003.12345")]
        result = self.packet_queue._search_last_packet_in_window(1003.0)
        self.assertEqual(result, 0)


if __name__ == "__main__":
    unittest.main()
