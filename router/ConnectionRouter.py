from pyshark.packet.packet import Packet

import Configuration
from router.PacketQueue import PacketQueue
from router.Router import Router
from utils import connection_utils


class ConnectionRouter(Router):
    def __init__(self):
        super().__init__(identifier="connections")
        self.connections = {}

    def __repr__(self):
        conn_queues_dict_repr = {key: queue.dict_repr() for key, queue in self.connections.items()}
        return "{" + f'#connection_queues: "{len(self.connections)}", connection_queues: {conn_queues_dict_repr}' + "}"

    def dict_repr(self) -> dict:
        return {
            "#connection_queues": len(self.connections),
            "connection_queues": {key: queue.dict_repr() for key, queue in self.connections.items()},
        }

    def _add_to_connection_queue(self, packet: Packet) -> None:
        """
        TODO localhost überprüfen; prüfen, ob IP-Adresse vorhanden (Sonderfall: IP-Pakete ohne Adressen abfangen)
        Parameters
        ----------
        packet

        Returns
        -------

        """
        if "IP" not in packet:
            return
        connection_tuple = connection_utils.get_packet_info(packet)

        # if layer 4 protocol is not TCP or UDP
        if connection_tuple[0] is None:
            return

        if connection_tuple not in self.connections.keys():

            # internal ip address should always be src_ip
            if connection_utils.is_internal_ip(connection_tuple[2]):
                connection_tuple = (
                    connection_tuple[0],
                    connection_tuple[2],
                    connection_tuple[1],
                    connection_tuple[4],
                    connection_tuple[3],
                )

            # reverse connection tuple is also not initialized
            if connection_tuple not in self.connections.keys():
                self.connections[connection_tuple] = PacketQueue()
        self.connections[connection_tuple].add_item(packet)

    def insert_packet(self, packet: Packet) -> None:
        self._add_to_connection_queue(packet)

    def check_queue_conditions(self) -> None:
        pass

    def get_queue(self):
        pass
