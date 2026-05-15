import Logger
from threading import Lock
import configparser
from pyshark.packet.packet import Packet

from router.HostRouter import HostRouter
from router.ProtocolRouter import ProtocolRouter
from router.Router import Router
from utils import connection_utils


class QueueHandler:

    def __init__(self):
        self.router_dict: dict = {}
        self.router_dict_lock = Lock()
        self.router_dict["universal"] = ProtocolRouter(identifier="universal")
        self.frequency = 2 # in seconds (default)
        self.list_pkt_ts = [] # list of packet timestamps for frequency calculation
        self.packet_count = 0
        self.pcap_pkt_count = 0
        self.all_pkts_read = False

    def _create_router(self, identifier: str, protocol_queue: bool = False) -> None:
        # create protocol router
        if protocol_queue:
            router = ProtocolRouter(identifier=identifier)
        # create host router
        else:
            router = HostRouter(identifier=identifier)

        self.router_dict[identifier] = router

    def _find_routers(self, packet: Packet) -> list[Router]:
        """
        Takes a packet, separates identifieres
        and compares to current active queues.
        Returns a list of matching router
        """

        # init universal queue
        found_routers = []

        # TODO: IPv6 implementieren
        # if "IP" in packet or "IPv6" in packet:
        #    ip_src = packet.ipv6.src if "IPv6" in packet else packet.ip.src
        #    ip_dst = packet.ipv6.dst if "IPv6" in packet else packet.ip.dst

        # skip iv6 for testing
        # check if it's an ip packet and create identifier with ip-address

        # check protocol and create protocol identifier
        try:
            protocol_config = configparser.ConfigParser()
            protocol_config.read("protocol_list.conf")
            l4 = protocol_config["protocols"]["Layer4"].split(",")
            specialLayer = protocol_config["protocols"]["SpecialLayer"].split(",")
            protocols = connection_utils.get_protocol_names(packet)
            for protocol in protocols:
                # check if protocol is in list of L4 or SpecialLayer
                if protocol in l4 or protocol in specialLayer:  # or in special_layer:
                    found_routers.append(self.router_dict["universal"])
                    if "IP" in packet:
                        # check if packet has src and dst
                        if hasattr(packet.ip, "src") or hasattr(packet.ip, "dst"):

                            ip_src = packet.ip.src
                            ip_dst = packet.ip.dst

                            # Überprüfen, ob beide IPs intern sind
                            # Wenn beide intern -> in beide Router einfügen
                            if connection_utils.is_internal_ip(ip_src) and connection_utils.is_internal_ip(ip_dst):

                                if ip_src not in self.router_dict:
                                    self._create_router(ip_src, protocol_queue=False)
                                found_routers.append(self.router_dict[ip_src])

                                if ip_dst not in self.router_dict:
                                    self._create_router(ip_dst, protocol_queue=False)
                                found_routers.append(self.router_dict[ip_dst])

                            else:
                                ip = None
                                # if no intern communication -> insert into internal IP queue (default)
                                if connection_utils.is_internal_ip(ip_src):
                                    ip = ip_src
                                elif connection_utils.is_internal_ip(ip_dst):
                                    ip = ip_dst
                                elif ip_src == "127.0.0.1" or ip_dst == "127.0.0.1":
                                    pass
                                else:
                                    raise Exception(f"Neither src nor dst is internal: src: {ip_src}, dst: {ip_dst}")

                                if ip not in self.router_dict:
                                    self._create_router(ip, protocol_queue=False)
                                found_routers.append(self.router_dict[ip])  # host q
                        else:
                            Logger.info(f"No src or dst in ip packet: Descrpt. Packet.ip = {packet.ip} Packet: {packet}")

                    # print(f"Found L4 protocol: {protocol}")
                    if protocol not in self.router_dict:
                        self._create_router(protocol, protocol_queue=True)
                    found_routers.append(self.router_dict[protocol])
        except Exception as e:
            Logger.error(f"Error while matching the routers with the protocollist.conf: {e}")

        # Return a list of found routers
        return found_routers

    def calculate_frequency(self, timestamp: float) -> None:
        """
        Calculates the frequency of the packets in the last 10 packets, if the result is greater than 2 seconds
        """
        self.list_pkt_ts.append(timestamp)
        if len(self.list_pkt_ts) > 9:
            frequency = (self.list_pkt_ts[-1] - self.list_pkt_ts[0]) / len(self.list_pkt_ts)
            if frequency > 2:
                self.frequency = frequency
            self.list_pkt_ts = []


    def handle_packet(self, packet: Packet) -> None:
        """Takes a packet and calls _find_routers -> insert_packet
        End of pyshark capture call.

        Count every pkt (before filtering) for Termination Condition and check if the pkt count of the pcap is reached
        """
        # Termination Condition: Count all pkts and compare them with the count of the pcap
        self.packet_count += 1
        self.all_pkts_read = self.packet_count >= self.pcap_pkt_count
        #if self.all_pkts_read:
            #print(f"All {self.pcap_pkt_count} packets read")

        if self.packet_count % 10000 == 0:
            Logger.info(f"Packet count: {self.packet_count}")
        self.calculate_frequency(float(packet.sniff_timestamp))

        with self.router_dict_lock:
            found_routers = self._find_routers(packet)

            # insert packet and check condition
            for router in found_routers:
                router.insert_packet(packet)

                # TODO: evtl in Prioritizer auslagern (Performance)
                router.check_queue_conditions()

        # TODO Storm Control als Filter implementieren

    def get_all_routers(self) -> list[Router]:
        """
        Wird im Logging verwendet
        TODO: entfernen
        """
        router_list = []
        for _, value in self.router_dict.items():
            if not isinstance(value, dict):
                router_list.append(value)
                continue

            for _, inner_val in value.items():
                router_list.append(inner_val)

        return router_list

    def remove_router(self, router_identifier: str) -> None:
        if router_identifier in self.router_dict.keys() and router_identifier != "universal":
            del self.router_dict[router_identifier]

    def remove_router_list(self, routers_to_remove: list[str]) -> None:
        self.router_dict_lock.acquire()
        for identifier in routers_to_remove:
            self.remove_router(identifier)
        self.router_dict_lock.release()
