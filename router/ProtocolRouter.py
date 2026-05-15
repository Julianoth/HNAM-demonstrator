from pyshark.packet.packet import Packet

import Configuration
from router.PacketQueue import PacketQueue
from router.Router import Router


class ProtocolRouter(Router):

    def __init__(self, identifier: str):
        super().__init__(identifier=identifier)
        self.queue: PacketQueue = PacketQueue()

    def __repr__(self):
        return "{" + f'identifier: "{self.identifier}", queue: {self.queue}' + "}"

    def dict_repr(self) -> dict:
        return {"identifier": f'"{self.identifier}"', "queue": self.queue.dict_repr()}

    def insert_packet(self, packet: Packet) -> None:
        self.queue.add_item(packet)

    def check_queue_conditions(self) -> None:
        self.queue.check_conditions()

    def get_queue(self):
        return self.queue
