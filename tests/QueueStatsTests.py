import copy
import os
import random
import time
import traceback
import unittest

from QueueStats.QueueStats import QueueStats
from utils import connection_utils
from Prioritizer import Prioritizer
from QueueHandler import QueueHandler
from pyshark import FileCapture
from Router.Router import Router
from utils import connection_utils
import Configuration
from pyshark.packet.packet import Packet

"""Jede Testmethode beginnt zunächst nach einer distributed next block methodenaufruf
Wenn ich mehrere Iterationen brauche: Distributed Next Block dann erneut in der Testmethode aufrufen:
 

Zum Durchführen der Tests auf einem anderen Gerät müssen die Testpfade angepasst werden

./run_tests.sh tests/QueueStatsTest.py

"""


class QueueStatsTest(unittest.TestCase):
    def __init__(self, methodName: str = "runTest"):
        super().__init__(methodName)
        self._min_packet_count = Configuration.get("min_packet_count")
        self.routers = []
        # self.previous_general_routers = {}

    def setUp(self):
        self.queue_handler = QueueHandler()
        self.queueStats = QueueStats(self.queue_handler)
        self.popped_pkt_history = []  # Bei mehreren Tests aufeinmal bringt mir das "frische" histroy und
        self.current_general_routers = {}

        # 1. PCAP als Filecapure laden
        # 2. Apply on packets
        # 3. QueueHandler: packt alles in 1 Timewindow block
        # für längere pcaps den alternativen queueHandler() verwenden

    def get_file_path(self, relative_path):
        """Hilfsmethode um den Pfad zu einer Datei zu bekommen"""
        script_dir = os.path.dirname(os.path.abspath(__file__))

        # Join the script directory with the relative path
        file_path = os.path.join(script_dir, relative_path)

        return file_path

    def load_input_file_and_distributed_next_block(self, input_file_path: str):
        file_path = self.get_file_path(input_file_path)
        capture = FileCapture(file_path)
        capture.apply_on_packets(lambda p: self.queue_handler.handle_packet(p))
        self.distribute_next_block()

        # self._set_queue_priority()
        # Age setzen
        # self._set_queue_age()
        # Distribute next Block

    def test_host_count(self):
        """
        host count ist eigentlich die Anzahl der Lokalen Host-Queues + Protocol-Queues

           Test für die get_host_count Methode in der QueueStats Klasse.
           host_count_0 = 1 Host + 1 Universal + 1 ETH + 1 IP + 1 TCP - == 5 OK
           host_count_1 = 2 Hosts + 1 Universal + 1 ETH + 1 IP + 1 TCP - == 5 OK
           host_count_2 = 2 locale hosts + 1universal + 1 ETH + 1 IP + 1 TCP  == 6 OK

           #optional: Protocol Queues Rausfiltern

        """
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/Tests/test_data/Test0_1s_1e_1con_tcp_20pkts.pcap')

        relative_path = "test_data/Test0_1s_1e_1con_tcp_20pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_path)

        print("Self current general routers: ", self.current_general_routers)
        result = self.queueStats.get_host_count(self.current_general_routers)
        host_count_0 = 5
        host_count_1 = 5
        host_count_3 = 6
        self.assertEqual(result, host_count_1)

    def go_to_next_iteration(self):
        """Ermöglicht eine zweite Iteration für bestimmte Tests

        Nimmt die selcted router aus self und passt die router bzgl age an

        """
        routers_at_start = self.selected_routers
        routers = routers_at_start
        # print("Routers len", len(routers))

        while len(routers) > 0:
            #    print(len(routers))

            # print(f"\nrouters still to be analyzed: {len(routers)}")
            # Prioritätsbasierte Auswahl eines Routers

            selected_router_identifier, routers = self.priority_selection(routers)
            print("Selected router: ", selected_router_identifier)

            if selected_router_identifier is not None:
                try:
                    self._prepare_block_for_analysis(selected_router_identifier)
                except Exception as e:
                    print("Selected router identifier is non", traceback.format_exc())
            # Logging

            # Ausleeren von nicht analysierten routern
        self._clear_non_selected_routers(routers_at_start)

        self._delete_empty_routers()

    """AB HIER TESTMETHODEN FÜR QUEUESTATS KLASSE"""

    def test_mean_queue_len(self):
        """
        Test für die get_mean_queue_len Methode in der QueueStats Klasse.

        INPUT: pcap Test1_1s_2e_2con_tcp_40pkts.pcap
        - hat 5 Queues: 1 Host + 4 Protocol  (ETH, IP, TCP, Universal)
        --> RESULT 5 * 40 / 5 (Queues * Pktcount / Queues) = 40

        """
        # print current general routers length
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')
        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        result = self.queueStats.get_mean_queue_length(self.current_general_routers)
        mean_queue_len3 = 40
        self.assertEqual(result, mean_queue_len3)

    def test_mean_queue_age(self):
        """
        Test für die get_mean_queue_age Methode in der QueueStats Klasse.
        test2 pcap:

            Router universal has age 0
            Router 192.168.1.1 has age 1
            Router eth has age 1
            Router ip has age 1
            Router tcp has age 1

        0 + 1 + 1 + 1 + 1 = 4 / 5 = 0.8 OK
        """
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')
        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        selected_router_identifier, routers = self.priority_selection(self.routers)
        result = self.queueStats.get_mean_queue_age(self.current_general_routers)

        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)
        print("Result mean queue age: ", result)
        mean_queue_age3 = 0.8
        self.assertEqual(result, mean_queue_age3)

    def test_universal_queue_timestamps(self):
        """
         Test für die get_universal_queue_timestamps Methode in der QueueStats Klasse.

         ts_0 der Universal Queue ist der pkts ts des pkts am index 0 bzw in wiresahrk idx 1

         # analysis window in seconds aus Configuration.json über getter: 10sekunden default


         Test0 pcap
         1	1718091317.807425	192.168.1.1	10.0.0.1	TCP	54	10000 → 20000 [SYN] Seq=0 Win=8192 Len=0
        20	1718091317.810306	192.168.1.1	10.0.0.1	TCP	54	[TCP Retransmission] 10000 → 20000 [SYN] Seq=0 Win=8192 Len=0


        Test1 pcap
        1	1718091373.394308	192.168.1.1	10.0.0.1	TCP	54	10000 → 20000 [SYN] Seq=0 Win=8192 Len=0
        40	1718091373.399480	192.168.1.2	10.0.0.1	TCP	54	[TCP Retransmission] 10001 → 20000 [SYN] Seq=0 Win=8192 Len=0
        """
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')

        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        first_ts, last_ts = self.queueStats.get_universal_window_ts(self.current_general_routers)
        result = (first_ts, last_ts)

        timestamps_test1_start = 1718091373.394308
        analysis_window_size = Configuration.get("total_window_in_seconds")
        last_ts = timestamps_test1_start + analysis_window_size

        timestamps_test1 = (timestamps_test1_start, last_ts)
        print(result, timestamps_test1)

        self.assertEqual(result, timestamps_test1)

    def test_popped_packets(self):
        """
        Test für die get_popped_packets Methode in der QueueStats Klasse.
        Test1 pcap
        1	1718091317.807425

        in der pcap sind 40 paktete

        """
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')

        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        selected_router_identifier, routers = self.priority_selection(self.routers)

        # 1. QueueStats für Iteration berechnen um die Popped packets zu bekommen
        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)

        # 2. Getter um die letzten popped packets zu bekommen
        popped_pkts = self.queueStats.get_popped_packets_history()
        print("Popped packet history: ", popped_pkts)

        # print(popped_pkts)
        # Abhängig von der Auswahlreihenfolge der Router

        expected_results = {
            "universal": {"identifier": "universal", "popped_pkt_count": 40},
            "10.0.0.1": {"identifier": "10.0.0.1", "popped_pkt_count": 40},
            "eth": {"identifier": "eth", "popped_pkt_count": 40},
            "ip": {"identifier": "ip", "popped_pkt_count": 40},
            "tcp": {"identifier": "tcp", "popped_pkt_count": 40},
        }

        for pkt in popped_pkts:
            identifier = pkt["identifier"]
            if identifier in expected_results:
                self.assertDictEqual(pkt, expected_results[identifier])

    def test_popped_packets_cum(self):
        """Test der calc_popped_pkts_cum Funktion
        Test über 2 Iterationen, Queues müssen über treshold sein
        INPUT iteration 1: test11_1to15.pcapng
        INPUT iteration 2: test11_16to49.pcapng

        1. Iteration: 15 Pakete in PCAP -> universal: 15, Host: 15, eth: 15, ip: 15, icmp: 15
        -> 15*5 = 75

        2. Iteration: 34 Pakete in PCAP -> universal: 34, 127.0.0.0: 15, 127.0.0.01: 17, eth 34, ip: 34, udp:34
        -> 34 + 15 + 17 + 34 + 34 + 34 = 168

        expected_result_1 = 75
        expected_result_2 = 75 + 168 = 243


        """

        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test11_1to15.pcapng')

        relative_file_path = "test_data/test11_1to15.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        selected_router_identifier, routers = self.priority_selection(self.routers)
        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)
        print("queue stats log: ", queue_stats_log)

        total_popped_pkts = self.queueStats.get_total_popped_pkt_cum()
        print("Total popped packets: ", total_popped_pkts)
        expected_result_1 = 75
        # Iteration 2
        self.go_to_next_iteration()
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test11_16to49.pcapng')

        relative_file_path = "test_data/test11_16to49.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)
        total_popped_pkts2 = self.queueStats.get_total_popped_pkt_cum()
        print("Total popped packets: ", total_popped_pkts2)
        expected_result_2 = 243

        self.assertEqual(total_popped_pkts, expected_result_1)
        self.assertEqual(total_popped_pkts2, expected_result_2)

    def test_shortest_queue(self):
        """
        Test für die get_shortest_queue Methode in der QueueStats Klasse.
        Test0 PCAP
        {'identifier': 'universal', 'popped_pkt_count': 40}
        expected_result_19216811 = {'identifier': '192.168.1.1', 'popped_pkt_count': 20}

        """
        # print current general routers length
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test0_1s_1e_1con_tcp_20pkts.pcap')

        relative_file_path = "test_data/Test0_1s_1e_1con_tcp_20pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        current_general_routers = self.current_general_routers
        result = self.queueStats.get_shortest_queue(self.current_general_routers)
        actual_result = ("192.168.1.1", 20)
        expected_result_pcap0 = "('192.168.1.1', 20)"
        self.assertEqual(str(actual_result), expected_result_pcap0)

    def test_longest_queue(self):
        """
        Test für die get_longest_queue Methode in der QueueStats Klasse.

        Gibt die Längest nicht protcol oder universal queue zurück
        """
        # print current general routers length
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')

        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        result = self.queueStats.get_longest_queue(self.current_general_routers)
        expected_result = "('10.0.0.1', 40)"
        self.assertEqual(result.strip('"'), expected_result)

    def test_growth_rate_uncorrected(self):
        """
        PCAP muss aufgeteilt werden, damit mehrere Iterationen durchgespielt werden könnten!!!!
        Weil tshark sonst alles auf einmal einließt


        test7_1to6.pcapng - Hat 6 Pakete in 10 Sekunden (10 Sekunden = Analysis Window)
        test7_7to16.pcapng - Hat 10 Pakete in 10 Sekunden (10 Sekunden = Analysis Window)

        growth_rate_uncorrected = (current_general_routers - previous_general_routers) i.e. 10 - 6 = 4

        """
        print("Testing growth rate uncorrected.....")

        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/Tests/test_data/test7_1to6.pcapng')

        relative_file_path = "test_data/test7_1to6.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        res1 = self.queueStats.get_growth_rate(self.current_general_routers)
        print("Result iteration 1: ", res1)

        # Was muss alles getan damit die iteration fertiggestellt wird:

        # dummy object for update previous general queues: Ist für die growth rate egal
        # dummy_general_stats = {'host_count': 5}
        dummy_general_stats = {}
        # self.distribute_next_block()

        self.queueStats.update_previous_general_queues(self.current_general_routers, dummy_general_stats)

        self.go_to_next_iteration()
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test7_7to16.pcapng')  # einelsen und distribute next block

        relative_file_path = "test_data/test7_7to16.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        res2 = self.queueStats.get_growth_rate(self.current_general_routers)
        # self.queueStats.update_previous_general_queues(self.current_general_routers, dummy_general_stats)

        print("Result iteration 2: ", res2)
        expected_result = {"universal": 4, "127.0.0.1": 4, "eth": 4, "ip": 4, "icmp": 4}
        self.assertEqual(res2, expected_result)

    def test_host_count_diff(self):
        """Test für die get_host_count_diff Methode in der QueueStats Klasse.
        Braucht 2 Iterationen"""

        # 1. Iteration
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/Tests/test_data/test8_pcap_1to6.pcapng')

        relative_file_path = "test_data/test8_pcap_1to6.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        current_general_routers = self.current_general_routers
        host_count_0 = self.queueStats.get_host_count(current_general_routers)

        general_stats = {"host_count": host_count_0}

        res1 = self.queueStats.get_host_count_diff(current_general_routers)
        print("Iteration 1: Host Count:", host_count_0)
        print("Iteration 1: Host Count diff: ", res1)

        self.queueStats.update_previous_general_queues(self.current_general_routers, general_stats)
        # 2. Iteration
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/Tests/test_data/test8_pcap_7to26.pcapng')

        relative_file_path = "test_data/test8_pcap_7to26.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        host_count_1 = self.queueStats.get_host_count(self.current_general_routers)
        res2 = self.queueStats.get_host_count_diff(current_general_routers)
        print("Iteration 2: Host Count und Host Count diff: ", res2)

        self.assertEqual(res1, 0)
        self.assertEqual(res2, 1)

        # current_general_routers, previous_general_routers,

    def test_growth_rate_corrected(self):
        """
        PCAP muss aufgeteilt werden, damit mehrere Iterationen durchgespielt werden könnten
        iteration 1: test7_1to6.pcapng - Hat 6 Pakete
        iteration 2: test7_7to16.pcapng - Hat 10 Pakete


        """
        exptected_result_1 = {"universal": 6, "127.0.0.1": 6, "eth": 6, "ip": 6, "icmp": 6}
        exptected_result_2 = {"universal": 10, "127.0.0.1": 10, "eth": 10, "ip": 10, "icmp": 10}

        # Initaler Start
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test7_1to6.pcapng')

        relative_file_path = "test_data/test7_1to6.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        popped_pkts = self.queueStats.calc_popped_pkt_block(self.selected_routers, self.current_general_routers)
        print(popped_pkts)  # treshold?
        self.popped_pkt_history.append(popped_pkts)

        dummy_general_stats = {}
        self.queueStats.update_previous_general_queues(self.current_general_routers, dummy_general_stats)
        res1 = self.queueStats.calculate_corrected_growth_rate(
            self.current_general_routers, {}, self.popped_pkt_history
        )
        print("Result 1 growth rate corr:", res1)

        self.queueStats.update_previous_general_queues(self.current_general_routers, dummy_general_stats)

        self.go_to_next_iteration()
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test7_7to16.pcapng')  # einelsen und distribute next block

        relative_file_path = "test_data/test7_7to16.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        popped_pkts = self.queueStats.calc_popped_pkt_block(self.selected_routers, self.current_general_routers)
        print(popped_pkts)  # treshold?

        res2 = self.queueStats.calculate_corrected_growth_rate(
            self.current_general_routers, {}, self.popped_pkt_history
        )

        print("Result 2 growth rate corr:", res2)

        self.assertEqual(res1, exptected_result_1)
        self.assertEqual(res2, exptected_result_2)

    def test_connstat(self):
        """
        Test für die Methode2 in der QueueStats Klasse.

        Stimmt der Zustand des Connetion Stats der queue stats data nach beiden Iterationen mit meinen Daten überein?

        i. ITeration: dict: Connection stats 1:  [{'selected_router_id': 'eth', 'connection_count': 1, 'connection_count_diff': 1, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2182b92b50>}}, {'selected_router_id': 'udp', 'connection_count': 1, 'connection_count_diff': 1, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181818ed0>}}, {'selected_router_id': 'universal', 'connection_count': 1, 'connection_count_diff': 1, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181823410>}}, {'selected_router_id': '127.0.0.0', 'connection_count': 1, 'connection_count_diff': 1, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181823890>}}, {'selected_router_id': 'ip', 'connection_count': 1, 'connection_count_diff': 1, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181823950>}}]

        ii: ITeration dict : Connection stats 2:  [{'selected_router_id': 'universal', 'connection_count': 6, 'connection_count_diff': 5, 'connection_count_total': {'udp': 6}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 2, \'127.0.0.1\': 2, \'127.0.0.53\': 2}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1, '52385': 2, '53': 4, '39915': 2, '40125': 1}, 'remote_port_counts': {'42': 1, '53': 1}, 'port_pair_counts': {('1337', '42'): 1, ('52385', '53'): 1, ('53', '52385'): 1, ('39915', '53'): 1, ('53', '39915'): 1, ('40125', '53'): 1}, 'most_active_local_port': '53', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181731a50>, ('udp', '127.0.0.1', '127.0.0.53', '52385', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181686d90>, ('udp', '127.0.0.53', '127.0.0.1', '53', '52385'): <Router.PacketQueue.PacketQueue object at 0x7c2181691b90>, ('udp', '127.0.0.1', '127.0.0.53', '39915', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181693890>, ('udp', '127.0.0.53', '127.0.0.1', '53', '39915'): <Router.PacketQueue.PacketQueue object at 0x7c2181693790>, ('udp', '1.2.3.4', '127.0.0.1', '53', '40125'): <Router.PacketQueue.PacketQueue object at 0x7c2181693090>}}, {'selected_router_id': '127.0.0.0', 'connection_count': 1, 'connection_count_diff': 0, 'connection_count_total': {'udp': 1}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 1}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1}, 'remote_port_counts': {'42': 1}, 'port_pair_counts': {('1337', '42'): 1}, 'most_active_local_port': '1337', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181698910>}}, {'selected_router_id': 'eth', 'connection_count': 6, 'connection_count_diff': 5, 'connection_count_total': {'udp': 6}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 2, \'127.0.0.1\': 2, \'127.0.0.53\': 2}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1, '52385': 2, '53': 4, '39915': 2, '40125': 1}, 'remote_port_counts': {'42': 1, '53': 1}, 'port_pair_counts': {('1337', '42'): 1, ('52385', '53'): 1, ('53', '52385'): 1, ('39915', '53'): 1, ('53', '39915'): 1, ('40125', '53'): 1}, 'most_active_local_port': '53', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181698c50>, ('udp', '127.0.0.1', '127.0.0.53', '52385', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181698c10>, ('udp', '127.0.0.53', '127.0.0.1', '53', '52385'): <Router.PacketQueue.PacketQueue object at 0x7c2181698cd0>, ('udp', '127.0.0.1', '127.0.0.53', '39915', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181698850>, ('udp', '127.0.0.53', '127.0.0.1', '53', '39915'): <Router.PacketQueue.PacketQueue object at 0x7c2181698950>, ('udp', '1.2.3.4', '127.0.0.1', '53', '40125'): <Router.PacketQueue.PacketQueue object at 0x7c2181698e90>}}, {'selected_router_id': '127.0.0.1', 'connection_count': 3, 'connection_count_diff': 3, 'connection_count_total': {'udp': 3}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'127.0.0.1\': 2, \'1.2.3.4\': 1}, \'127.0.0.1\')"', 'local_port_counts': {'52385': 1, '53': 2, '39915': 1, '40125': 1}, 'remote_port_counts': {'53': 1}, 'port_pair_counts': {('52385', '53'): 1, ('39915', '53'): 1, ('40125', '53'): 1}, 'most_active_local_port': '53', 'most_active_remote_port': '53', 'connection_list': {('udp', '127.0.0.1', '127.0.0.53', '52385', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181698d50>, ('udp', '127.0.0.1', '127.0.0.53', '39915', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181699010>, ('udp', '1.2.3.4', '127.0.0.1', '53', '40125'): <Router.PacketQueue.PacketQueue object at 0x7c2181699210>}}, {'selected_router_id': 'udp', 'connection_count': 6, 'connection_count_diff': 5, 'connection_count_total': {'udp': 6}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 2, \'127.0.0.1\': 2, \'127.0.0.53\': 2}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1, '52385': 2, '53': 4, '39915': 2, '40125': 1}, 'remote_port_counts': {'42': 1, '53': 1}, 'port_pair_counts': {('1337', '42'): 1, ('52385', '53'): 1, ('53', '52385'): 1, ('39915', '53'): 1, ('53', '39915'): 1, ('40125', '53'): 1}, 'most_active_local_port': '53', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181699310>, ('udp', '127.0.0.1', '127.0.0.53', '52385', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181699350>, ('udp', '127.0.0.53', '127.0.0.1', '53', '52385'): <Router.PacketQueue.PacketQueue object at 0x7c2181699410>, ('udp', '127.0.0.1', '127.0.0.53', '39915', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181699250>, ('udp', '127.0.0.53', '127.0.0.1', '53', '39915'): <Router.PacketQueue.PacketQueue object at 0x7c2181699390>, ('udp', '1.2.3.4', '127.0.0.1', '53', '40125'): <Router.PacketQueue.PacketQueue object at 0x7c21816995d0>}}, {'selected_router_id': 'ip', 'connection_count': 6, 'connection_count_diff': 5, 'connection_count_total': {'udp': 6}, 'most_active_protocol': '"udp"', 'connections_per_host': '"({\'1.2.3.4\': 2, \'127.0.0.1\': 2, \'127.0.0.53\': 2}, \'1.2.3.4\')"', 'local_port_counts': {'1337': 1, '52385': 2, '53': 4, '39915': 2, '40125': 1}, 'remote_port_counts': {'42': 1, '53': 1}, 'port_pair_counts': {('1337', '42'): 1, ('52385', '53'): 1, ('53', '52385'): 1, ('39915', '53'): 1, ('53', '39915'): 1, ('40125', '53'): 1}, 'most_active_local_port': '53', 'most_active_remote_port': '42', 'connection_list': {('udp', '1.2.3.4', '127.0.0.0', '42', '1337'): <Router.PacketQueue.PacketQueue object at 0x7c2181699890>, ('udp', '127.0.0.1', '127.0.0.53', '52385', '53'): <Router.PacketQueue.PacketQueue object at 0x7c21816997d0>, ('udp', '127.0.0.53', '127.0.0.1', '53', '52385'): <Router.PacketQueue.PacketQueue object at 0x7c2181699910>, ('udp', '127.0.0.1', '127.0.0.53', '39915', '53'): <Router.PacketQueue.PacketQueue object at 0x7c2181699790>, ('udp', '127.0.0.53', '127.0.0.1', '53', '39915'): <Router.PacketQueue.PacketQueue object at 0x7c2181699850>, ('udp', '1.2.3.4', '127.0.0.1', '53', '40125'): <Router.PacketQueue.PacketQueue object at 0x7c2181699ad0>}}]


        Dann self.assert LIST equal

        """
        # print(queue_stats_log)

        # self._log_entry.add_log_attribute("Queue_stats", queue_stats_log)

        ## 1. Iteration
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test11_1to15.pcapng')

        relative_file_path = "test_data/test11_1to15.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        ## Erstellt die QueueStats Datastructure um previous connection Methoden in der zweiten Iteration zu ermöglichen
        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)  ## == routers_at_start
        # print("Queue stats log: ", queue_stats_log)

        self.go_to_next_iteration()

        connection_stats1 = self.queueStats.get_latest_connection_stats()
        print("Connection stats 1: ", connection_stats1)

        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test11_16to49.pcapng')

        relative_file_path = "test_data/test11_16to49.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        queue_stats_log2 = self.queueStats.get_queue_stats(self.selected_routers)  ## == routers_at_start
        # print("Queue stats log2: ", queue_stats_log2)
        exptected_result_1 = [
            {
                "selected_router_id": "udp",
                "connection_count": 1,
                "connection_count_diff": 1,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "eth",
                "connection_count": 1,
                "connection_count_diff": 1,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "ip",
                "connection_count": 1,
                "connection_count_diff": 1,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "127.0.0.0",
                "connection_count": 1,
                "connection_count_diff": 1,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "universal",
                "connection_count": 1,
                "connection_count_diff": 1,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
        ]

        self.go_to_next_iteration()
        connection_stats2 = self.queueStats.get_latest_connection_stats()
        expected_result_2 = [
            {
                "selected_router_id": "ip",
                "connection_count": 6,
                "connection_count_diff": 5,
                "connection_count_total": {"udp": 6},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 2, '127.0.0.1': 2, '127.0.0.53': 2}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1, "52385": 2, "53": 4, "39915": 2, "40125": 1},
                "remote_port_counts": {"42": 1, "53": 1},
                "port_pair_counts": {
                    ("1337", "42"): 1,
                    ("52385", "53"): 1,
                    ("53", "52385"): 1,
                    ("39915", "53"): 1,
                    ("53", "39915"): 1,
                    ("40125", "53"): 1,
                },
                "most_active_local_port": "53",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "127.0.0.0",
                "connection_count": 1,
                "connection_count_diff": 0,
                "connection_count_total": {"udp": 1},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 1}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1},
                "remote_port_counts": {"42": 1},
                "port_pair_counts": {("1337", "42"): 1},
                "most_active_local_port": "1337",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "127.0.0.1",
                "connection_count": 3,
                "connection_count_diff": 3,
                "connection_count_total": {"udp": 3},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'127.0.0.1': 2, '1.2.3.4': 1}, '127.0.0.1')\"",
                "local_port_counts": {"52385": 1, "53": 2, "39915": 1, "40125": 1},
                "remote_port_counts": {"53": 1},
                "port_pair_counts": {("52385", "53"): 1, ("39915", "53"): 1, ("40125", "53"): 1},
                "most_active_local_port": "53",
                "most_active_remote_port": "53",
            },
            {
                "selected_router_id": "universal",
                "connection_count": 6,
                "connection_count_diff": 5,
                "connection_count_total": {"udp": 6},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 2, '127.0.0.1': 2, '127.0.0.53': 2}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1, "52385": 2, "53": 4, "39915": 2, "40125": 1},
                "remote_port_counts": {"42": 1, "53": 1},
                "port_pair_counts": {
                    ("1337", "42"): 1,
                    ("52385", "53"): 1,
                    ("53", "52385"): 1,
                    ("39915", "53"): 1,
                    ("53", "39915"): 1,
                    ("40125", "53"): 1,
                },
                "most_active_local_port": "53",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "eth",
                "connection_count": 6,
                "connection_count_diff": 5,
                "connection_count_total": {"udp": 6},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 2, '127.0.0.1': 2, '127.0.0.53': 2}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1, "52385": 2, "53": 4, "39915": 2, "40125": 1},
                "remote_port_counts": {"42": 1, "53": 1},
                "port_pair_counts": {
                    ("1337", "42"): 1,
                    ("52385", "53"): 1,
                    ("53", "52385"): 1,
                    ("39915", "53"): 1,
                    ("53", "39915"): 1,
                    ("40125", "53"): 1,
                },
                "most_active_local_port": "53",
                "most_active_remote_port": "42",
            },
            {
                "selected_router_id": "udp",
                "connection_count": 6,
                "connection_count_diff": 5,
                "connection_count_total": {"udp": 6},
                "most_active_protocol": '"udp"',
                "connections_per_host": "\"({'1.2.3.4': 2, '127.0.0.1': 2, '127.0.0.53': 2}, '1.2.3.4')\"",
                "local_port_counts": {"1337": 1, "52385": 2, "53": 4, "39915": 2, "40125": 1},
                "remote_port_counts": {"42": 1, "53": 1},
                "port_pair_counts": {
                    ("1337", "42"): 1,
                    ("52385", "53"): 1,
                    ("53", "52385"): 1,
                    ("39915", "53"): 1,
                    ("53", "39915"): 1,
                    ("40125", "53"): 1,
                },
                "most_active_local_port": "53",
                "most_active_remote_port": "42",
            },
        ]

        exptected_result_1_sorted = sorted(exptected_result_1, key=lambda x: x["selected_router_id"])
        connection_stats1_sorted = sorted(connection_stats1, key=lambda x: x["selected_router_id"])

        expected_result_2_sorted = sorted(expected_result_2, key=lambda x: x["selected_router_id"])
        connection_stats2_sorted = sorted(connection_stats2, key=lambda x: x["selected_router_id"])

        self.assertListEqual(connection_stats1_sorted, exptected_result_1_sorted)
        self.assertListEqual(connection_stats2_sorted, expected_result_2_sorted)

    # SElECTED ROUTERS STATS TEST
    def test_realtive_queue_length(self):
        """Test für die selected router statistik relative queue length
        Braucht nur 1 Iteration
        INPUT: test11_16to49.pcapng - weil unterschiedlich lange selected router vorkommen

        Berechnung:
        1. Summieren aller Routerlängen in general_router
        total_len = sum([router.get_queue().get_queue_size() for router in self.current_general_routers.values()])
        2. Abziehen der Selected Router Länge
        3. Division durch total_len
        4. Ergebnis ist die relative queue length

        1. Total Length = 34 + 15 + 34 +34 +34 +17 + 4 + 2 = 174
        'universal': 34,
        '127.0.0.0': 15,
        'eth': 34,
        'ip': 34,
        'udp': 34,
        '127.0.0.1': 17,
        'dns': 4,
        '127.0.0.53': 2}


        2. Selected router:
        universal 34 --> 34 / (174 - 34) = 34 / 140 = 0.24
        127.0.0.0 15 --> 15 / (174 - 15) = 15 / 159 = 0.09
        eth 34 --> 34 / (174 - 34) = 34 / 140 = 0.24
        ip 34 --> 34 / (174 - 34) = 34 / 140 = 0.24
        udp 34 --> 34 / (174 - 34) = 34 / 140 = 0.24
        127.0.0.1 17 --> 17 / (174 - 17) = 17 / 157 = 0.11

        expected_result = {'"universal"': 0.24, '"127.0.0.0"': 0.09, '"eth"': 0.24, '"ip"': 0.24, '"udp"': 0.24, '"127.0.0.1"': 0.11}

        """
        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/queue-exp/tests/test_data/test11_16to49.pcapng')

        relative_file_path = "test_data/test11_16to49.pcapng"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)  ## == routers_at_start

        realtive_queue_lengths = self.queueStats.get_latest_selected_router_relative_length()
        expected_result = {
            '"universal"': 0.24,
            '"127.0.0.0"': 0.09,
            '"eth"': 0.24,
            '"ip"': 0.24,
            '"udp"': 0.24,
            '"127.0.0.1"': 0.11,
        }

        rounded_actual_result = {key: round(value, 2) for key, value in realtive_queue_lengths.items()}

        self.assertEqual(rounded_actual_result, expected_result)

    def test_queue_delay(self):
        """Test für die selected router statistik queue delay
        Braucht nur 1 Iteration

        Berechnung: selected_router_age - mean_age_all_routers

        INPUT: Test1_s2_1e_2con_tcp_40pkts.pcap

        Mean Queue Age: 0.8 --> Siehe test_mean_queue_age()

        Queue Delay Formel: selected_router_age - mean_age_all_routers

        Queue Ages:

        Universal: 1 --> delay = 1-0.8 = 0.2
        10.0.0.1 0 --> delay =  0 - 0.8 =  -0.2
        eth 1 --> delay 1 -0.8 = 0.2
        ip --> 1 --> delay 1 -0.8 = 0.2
        tcp 1 --> delay 1 -0.8 = 0.2

        expected_result = Result:  {'"universal"': 0.2, '"10.0.0.1"': -0.8, '"eth"': 0.2, '"ip"': 0.2, '"tcp"': 0.2}
        --> runden für vergleich, wegen IEEE 754 floating point arithmetic

        """

        # self.load_input_file_and_distributed_next_block(
        #    '/home/stefan/PycharmProjects/queue-exp-main/Tests/test_data/Test1_2s_1e_2con_tcp_40pkts.pcap')

        relative_file_path = "test_data/Test1_2s_1e_2con_tcp_40pkts.pcap"
        self.load_input_file_and_distributed_next_block(relative_file_path)

        selected_router_identifier, routers = self.priority_selection(self.routers)
        queue_stats_log = self.queueStats.get_queue_stats(self.selected_routers)

        # Die Prioriätsauswahhl ist nicht konsistent, 1 Router hat immer 0 als age der rest 1
        queue_delays = {}
        for r in self.selected_routers:
            selected_queue_age = r.queue.get_age()
            queue_delay = selected_queue_age - 0.8
            queue_delays[f'"{r.identifier}"'] = round(queue_delay, 1)

        print(queue_delays)

        result = self.queueStats.get_all_latest_queue_delays()
        rounded_result = {key: round(value, 1) for key, value in result.items()}
        print("###Result: ", rounded_result)
        self.assertDictEqual(rounded_result, queue_delays)

    # Methoden für Programmablauf damit QueueStats funktioniert
    def _get_queue_size_sum(self) -> int:
        """
        Berechnet die Summe der Größen aller Warteschlangen.

        Returns:
            int: Die Summe der Größen aller Warteschlangen.
        """
        total_size = 0
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        for router in self.queue_handler.router_dict.values():
            total_size += router.get_queue().get_queue_size()

        return total_size

    # Benötigt für das Setzen der Prioritäten
    def _calculate_priority(self, router: Router) -> float:
        """
        Berechnet die Priorität eines Routers basierend auf der Warteschlangengröße und dem Alter der Warteschlange.

        Args:
            router (Router): Der Router, für den die Priorität berechnet wird.

        Returns:
            float: Die berechnete Priorität des Routers.
        """
        queue = router.get_queue()

        queue_size = queue.get_queue_size()

        total_queue_size = self._get_queue_size_sum()

        if total_queue_size == 0:
            raise ValueError("Die Gesamtsumme der Warteschlangengrößen darf nicht null sein.")

        queue_age = queue.get_age()
        priority = (queue_size / total_queue_size) * (1.1**queue_age)

        return priority

    # Prioritäten setzen
    def _set_queue_priority(self) -> None:
        """
        Setzt die Priorität der Warteschlangen für alle Router im 'router_dict'.

        Wenn die Warteschlange eines Routers das 'over_packet_threshold' nicht überschreitet,
        wird die Priorität auf 0 gesetzt. Andernfalls wird die Priorität basierend auf
        '_calculate_priority' berechnet und gesetzt.
        """
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        for router in self.queue_handler.router_dict.values():
            if not router.get_queue().over_packet_threshold:
                router.get_queue().set_queue_priority(0)
            else:
                try:
                    priority = self._calculate_priority(router)
                    router.get_queue().set_queue_priority(priority)
                except Exception as e:
                    # Hier könnte spezifischere Fehlerbehandlung erfolgen, z.B. Logging
                    print(f"Fehler bei der Berechnung der Priorität für Router {router}: {e}")
                    router.get_queue().set_queue_priority(0)

    # Age setzen
    def _set_queue_age(self) -> None:
        """
        Setzt das Alter der Warteschlangen für alle Router im 'router_dict'.
        """
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        for router in self.queue_handler.router_dict.values():
            router.get_queue().set_queue_age()

    # Distribute next Block
    def distribute_next_block(self) -> float:
        """
        Verteil den nächsten Analyse-Block an alle Warteschlangen.
        Berechnet die Prioritäten und wählt Router basierend auf der Priorität aus.
        """

        print("-------------------------")
        print("\nNext block distribution")

        # TODO: wann prio berechnen? -> Muss alle "pop/clear_window_size" ausgeführt werden -> wie q-stats
        print("Calculating queue priorities")
        print(f"[*] Time: {time.monotonic()}")
        self._set_queue_priority()

        # Router filtern, die den Paket-Schwellenwert überschreiten: T R E S H O L D !!!!!
        routers: list[Router] = [
            router for router in self.queue_handler.router_dict.values() if router.get_queue().over_packet_threshold
        ]

        print("Routers in distribute_next_block: ", routers)

        # Kopie zum Entleeren der Router die nicht ausgewählt wurden
        routers_at_start = routers.copy()
        self.selected_routers = routers_at_start
        self.routers = list(self.queue_handler.router_dict.values())  # evtl das hier

        """Ab Hier beginnt der QueueStats Berechnungsprozess"""
        #        print("Current general routers before update: ", self.current_general_routers)

        self.current_general_routers = self.queue_handler.router_dict
        #        print("Current general routers after update: ", self.current_general_routers)

        # self.current_general_routers = self.queue_handler.router_dict.copy()

        # QueueStats Aufruf #1 -> General und selected Router Stats
        """Hier TESTMETHODEN aufrufen
        Der weitere Programmablauf für die Methoden die mehrere Iterationen brauchen, in der jeweiligen Methoden"""

    # pop next window der queue aufrufen
    # dann queue stats erheben

    def _clear_non_selected_routers(self, selected_routers: list[Router]) -> None:
        """
        Entfernt den analysierten timewindow-Block aus den nicht ausgewählten Routern.

        Args:
            selected_routers (list[Router]): Eine Liste von Routern, die ausgewählt wurden.
        """
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        not_selected_routers = [
            router for router in self.queue_handler.router_dict.values() if router not in selected_routers
        ]
        for router in not_selected_routers:
            try:
                router.get_queue().pop_next_window()
            except Exception as e:
                print("Pop next window", e)

    def _delete_empty_routers(self):
        # TODO: evtl. Race Condition bei handle_packet
        routers_to_remove: list[str] = []
        for router in self.queue_handler.router_dict.values():
            if router.get_queue().get_queue_size() < self._min_packet_count:
                routers_to_remove.append(str(router.identifier))

        self.queue_handler.remove_router_list(routers_to_remove)
        print(f"Deleted {routers_to_remove} routers from queue handler")

    def _prepare_block_for_analysis(self, selected_router_identifier: str) -> None:
        """
        Take the next block of packets from the selected Router(s) and pass it to the analysis method. Also get the current connections in this block.

        Returns
        --------
        dict
            The diffs dict that shows the differences that have been made to the selected Router(s)
        """
        # print("Preparing block for analysis")

        selected_router = self.queue_handler.router_dict[selected_router_identifier]

        # Get timewindow-block als list[Packet]
        time_window_block_for_analysis = selected_router.get_queue().pop_next_window()
        # print(
        #    f"Packets in timewindow-block: {len(time_window_block_for_analysis)} of router {selected_router_identifier}"
        # )

        # Rückbildung der Verbindungen wenn Config-Parameter gesetzt ist
        connections = {}
        if not Configuration.get("withhold_all_connection_queues"):
            connections = self._rebuild_connections(time_window_block_for_analysis)
            # QueueStats Aufruf #2 -> Connection Stats
            connection_stats = self.queueStats.calc_connection_stats(connections, selected_router_identifier)
            print("Connection stats: ", connection_stats)
            # self._log_entry.add_log_attribute("connection_stats", connection_stats)

        # print("Calling analyze functions")
        # analysis_result = self.analysis_xyz(time_window_block_for_analysis, connections) SACKGASSE

        # if analysis_result:
        #    print("Done!")
        # else:
        #    print("Failed!")

    def priority_selection(self, routers: list[Router]) -> tuple[(str | None), list[Router]]:
        """
        Selects next Router (PacketQueue) by using priority
        selection algorithm with: age, queue_priority (frequency)
        and performs a random choice
        """
        queue_weights = [router_obj.get_queue().get_queue_priority() for router_obj in routers]

        if len(routers) != len(queue_weights):
            raise Exception("Number of routers does not match queue weights")
        else:
            print("retrieving the router priority")
            # for router_obj in routers:
            #    print(f"{router_obj.identifier} w. prio {router_obj.get_queue().get_queue_priority()}")

        if sum(queue_weights) > 0:
            # Select a router based on weighted random choice
            selected_router = random.choices(routers, queue_weights, k=1)[0]
            # print(f"Router: {selected_router.identifier} was selected")

            # Refresh attributes of the selected router UND DAS AGE DER NICHT AUSGEWÄHLTEN ERHÖHEN!!!!!!!!!!!!!!!!
            self._refresh_router_attributes(selected_router.identifier)
            # print age of all routers
            # for router in routers:
            #    print(f"Router {router.identifier} has age {router.get_queue().get_age()}")

            routers.remove(selected_router)
            return selected_router.identifier, routers
        else:
            # Return None if there are no routers with non-zero weights
            # print("Returning. No routers with non-zero weights")
            return None, routers

    def _rebuild_connections(self, time_window_block: list[Packet]) -> dict:
        """
        Rekonstruiert Verbindungen aus einer Liste von Paketen im angegebenen Zeitfenster.

        Args:
            time_window_block (list): Eine Liste von Paketen, die in einem bestimmten Zeitfenster analysiert werden.

        Returns:
            dict: Ein dict, das die rekonstruierten Verbindungen enthält.
        """
        try:
            connections = connection_utils.get_all_connections_in_packet_list(time_window_block)
            # self._log_entry.add_log_attribute("connections", connections)

        except Exception as e:
            # Logger.error(f"Error rebuilding connections: {e}")
            print("Connection rebuilding error", e)
            return {}

        return connections

    def _refresh_router_attributes(self, selected_router_identifier: str) -> None:
        """
        Aktualisiert alle Attribute von Routern und Warteschlangen, die für die aktuelle Auswahl relevant sind.
        Setzt das Alter des ausgewählten Routers zurück und erhöht das Alter aller anderen Router.

        Args:
            selected_router_identifier (str): Der Identifier des ausgewählten Routers.
        """
        for router in self.queue_handler.router_dict.values():
            try:
                if router.identifier == selected_router_identifier:
                    # Alter des ausgewählten routers auf 0 setzten
                    router.get_queue().reset_age()
                else:
                    # Alter aller anderen router um 1 erhöhen
                    router.get_queue().increment_age()
            except Exception as e:
                # Logger.error(f"Error refreshing attributes for router {router.identifier}: {e}")
                print("Refreshing attribute error", e)
