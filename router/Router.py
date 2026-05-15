from abc import ABC, abstractmethod
from pyshark.packet.packet import Packet

from router.PacketQueue import PacketQueue


class Router(ABC):
    def __init__(self, identifier: str):
        self.identifier: str = identifier

    @abstractmethod
    def __repr__(self) -> str:
        pass

    @abstractmethod
    def dict_repr(self) -> dict:
        pass

    @abstractmethod
    def insert_packet(self, packet: Packet) -> None:
        # TODO: make easier to use: Call der PacketQueue-Methode
        pass

    @abstractmethod
    def check_queue_conditions(self) -> None:
        pass

    @abstractmethod
    def get_queue(self) -> PacketQueue:
        pass
