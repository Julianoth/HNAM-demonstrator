from pyshark.packet.packet import Packet

import Configuration
from router.ConnectionRouter import ConnectionRouter
from router.PacketQueue import PacketQueue
from router.Router import Router


class HostRouter(Router):

    def __init__(self, identifier: str):
        super().__init__(identifier)
        self.queue: PacketQueue = PacketQueue()
        self.connection_router = ConnectionRouter()

    def __repr__(self):
        return (
            "{"
            + f'identifier: "{self.identifier}", queue: {self.queue}, #connection_queues: {self.connection_router}'
            + "}"
        )

    def dict_repr(self) -> dict:
        dictionary = {
            "identifier": f'"{self.identifier}"',
            "queue": self.queue.dict_repr(),
        }
        return dictionary

    def insert_packet(self, packet: Packet) -> None:
        self.queue.add_item(packet)

    def check_queue_conditions(self) -> None:
        self.queue.check_conditions()

    def get_queue(self):
        return self.queue
