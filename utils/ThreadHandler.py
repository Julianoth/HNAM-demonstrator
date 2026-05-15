import time
from threading import Event, Lock, Thread

from Prioritizer import Prioritizer
from PriorityCalculation import PriorityCalculation
from QueueHandler import QueueHandler
from queueStats.QueueStats import QueueStats
from s1_analysis.S1PriorityCalculator import S1PriorityCalculator

import Logger


lock = Lock()


class ThreadHandler:

    def __init__(self, queue_handler: QueueHandler):
        """
        Constructor for the ThreadHandler class.
        Initializes the PriorityCalculation, Prioritizer and QueueStats classes.

        Parameters
        ----------
        queue_handler : QueueHandler
            The QueueHandler object that is used to access the queues.

        Returns
        ----

        """
        self.queue_handler = queue_handler
        self.priority_calculation = PriorityCalculation(queue_handler=queue_handler)
        self.queuestats = QueueStats(queue_handler=self.queue_handler, priority_calculation=self.priority_calculation)
        
        self.priority_calculation.set_s1_priority_calculator(S1PriorityCalculator(self.queuestats))
        self.prioritizer = Prioritizer(
            queue_handler=self.queue_handler,
            priority_calculation=self.priority_calculation,
            queue_stats=self.queuestats,
        )

        self.start_event: Event = Event()
        self.start_event.clear()

        self.base_time: float = 0.0

    def event_call(self, timestamp: float):
        """
        Sets the base time for the time calculations and sets the start event.
        """
        # can not use timestamp of first packet because it may be filtered by the protocol filter
        # self._set_base_time()  # timestamp of the first packet in the universal queue
        self._base_time = timestamp
        self.prioritizer.set_base_time(self._base_time)
        self.queuestats.set_base_time(self._base_time)
        self.start_event.set()

    def _set_base_time(self):
        """
        Sets the timestamp that is used as a base for all following time calculations.
        The timestamp is taken from the first packet that arrives (universal queue), instead of using the system time,
        to be compatible with pcap files as well.

        Returns
        -------
        """
        # wait for the first packet in the universal queue because certain protocol pkts are filtered out i.e. arp
        if self.queue_handler.router_dict["universal"].get_queue().get_queue_size() > 1:
            first_packet = self.queue_handler.router_dict["universal"].get_queue().get_queue()[0]
            self._base_time = float(first_packet.sniff_timestamp)

        Logger.info(f"Base time set to: {self._base_time}")

    def start_prioritizer_thread(self):

        # Start of the prioritizer thread
        Logger.info("THREAD START: Prioritizer")
        prioritizer_thread = Thread(target=self.prioritizer.start_analyze_loop, args=(self.start_event,), daemon=False)
        prioritizer_thread.start()
        return prioritizer_thread

    def start_queue_stats_thread(self):
        # Start of the queue stats thread
        Logger.info("THREAD START: QueueStats")
        queuestats_thread = Thread(
            target=self.queuestats.handle_thread_queue_stats,
            args=(self.start_event,),
            daemon=False,
        )
        queuestats_thread.start()
        return queuestats_thread
