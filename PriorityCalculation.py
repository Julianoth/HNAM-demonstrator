from threading import Lock
from functools import reduce
from typing import TYPE_CHECKING, Optional

import Configuration
from QueueHandler import QueueHandler
from router import Router
from s1_analysis.S1PriorityCalculator import S1PriorityCalculator
import Logger


class PriorityCalculation:
    def __init__(self, queue_handler: QueueHandler):
        """
        Calculates priorities for all routers and builds a cache.

        Cache key = "start_timestamp-end_timestamp"
        Cache structure:
        {
            "800-810":
            {
                "universal": 0.1,
                "eth": 0.09,
                ...
                "192.168.1.118: 0,
                "icmp": 0
            },
            "810-820":
            {
                "universal": 0.28,
                "eth": 0.20,
                ...
                "192.168.1.118": 0,
                "ipv6": 0
            }

        }
        Parameters
        ----------
        queue_handler
        """
        self.queue_handler = queue_handler
        self._s1_priority_calculator = None
        self._total_window_in_seconds: int = int(Configuration.get("total_window_in_seconds"))
        self._min_packet_count: int = int(Configuration.get("min_packet_count"))
        self.priority_cache = {}
        self.got_first_entry = False  # flag to wait in termination condition in Prioritizer
        self.priority_cache_key_is_updated = {} # dict to wait till second s1 priority value for each cache key is updated, should include cache + true / false
        self.write_lock = Lock()
        self.relevant_routers = []

    def set_s1_priority_calculator(self, s1_priority_calculator: S1PriorityCalculator) -> None:
        self._s1_priority_calculator = s1_priority_calculator

    # def calculate_s1_priority(self, router: Router, cache_key: str) -> float:
    #     if self._s1_priority_calculator is None:
    #         return 0.0
    #     return self._s1_priority_calculator.get_s1_priority(router, cache_key)
    

    def _calculate_frequency_priority(self, router: Router, queue_size_sum: int, cache_key: str) -> float:
        """
        Calculates the priority of a router based on its queue size and its queue age.

        Args:
            router (Router): Router which priority should be calculated.

        Returns:
            float: Result, calculated priority.


        ToDo: Implement Feedback Mechanism for better Priority CALCULATION
        """
        queue = router.get_queue()
        start,end = cache_key.split("-")
        queue_size = queue.get_pkt_count_by_ts(float(start), float(end))

        if queue_size_sum == 0:
            raise ValueError("Die Gesamtsumme der Warteschlangengrößen darf nicht null sein.")

        
        ### Priority: Calculate the total priority by combining the priorities with certain skaling factors
        
        a1 = 1 # Frequency
        a2 = 1 # ML result score
        a3 = 1 # Previous evaluations
        a4 = 1 # Cache length

        # Frequency: Caculate how much traffic is in the queue compared to all others
        priority_of_frequence = queue_size / queue_size_sum

        # TODO ML result score for primary analysis cycle
        s1_feats = 0

        # TODO Previous evaluations from prior analysis cycles
        previous_evaluations = 0

        # TODO Cache length of the router in number of cache entries
        cache_length = 0

        # TODO Check if device queue -> else 0
        is_device_queue = 1

        # Calculate total priority
        total_priority = ((a1*priority_of_frequence) + (a2*s1_feats) + (a3*previous_evaluations) - (a4*cache_length)) * is_device_queue

        return total_priority

    def set_queue_priority(self, base_time: float) -> None:
        """
        Sets the priority of the queues for all routers in the 'router_dict'.
        If the queue of a router does not exceed the 'over_packet_threshold',
        the priority is set to 0. Otherwise, the priority is calculated and set based on
        '_calculate_priority'.

        Routers with priority are "relevant routers ('selected router') "

        Parameters
        ----------
        base_time: float
            The base time of the current window.

        Returns
        -------
        None
        """
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        start_ts = base_time
        end_ts = base_time + self._total_window_in_seconds

        with self.queue_handler.router_dict_lock:
            routers = [router for router in self.queue_handler.router_dict.values()]

        # print(f"Router: {routers}")
        len_routers = list(map(lambda r: r.get_queue().get_queue_size(), routers))

        for router in routers:
            if router.get_queue().has_packets_in_window(start_ts, end_ts, self._min_packet_count):
                self.relevant_routers.append(router)

        cache_key = f"{start_ts}-{end_ts}"
        self.priority_cache[cache_key] = {}

        # Accumulates all queue sizes to sum
        queue_size_sum = reduce(lambda sum, router: sum + (router.get_queue().get_pkt_count_by_ts(start_ts,end_ts)), self.relevant_routers, 0)

        # Calculate priority for all routers
        for router in routers:
            if router not in self.relevant_routers:
                # Non relevant routers are not included in the cache, even if they would have been deleted,
                # because they do not contain packets in the current time window
                self.priority_cache[cache_key][router.identifier] = 0
            else:
                ##########  Calculate Priority for relevant routers ##########
                frequency_priority = self._calculate_frequency_priority(router, queue_size_sum, cache_key)
                final_frequency_priority = self.get_weightening_factors()["alpha-frequency"] * frequency_priority

                # Add final frequency priority to cache
                self.priority_cache[cache_key][router.identifier] = final_frequency_priority


        # set flag to wait in termination condition in Prioritizer
        self.got_first_entry = True

        # always set this to false till s1 priority is calculated
        self.priority_cache_key_is_updated[cache_key] = False
        # to do: add feedback loop priority here



        
        Logger.info(f"Calculated Priorities - len Cache: {len(self.priority_cache.keys())}")

        return cache_key

    def delete_priority_cache_key_is_updated_entry(self, cache_key: str) -> None:
        """
        Deletes the priority cache key is updated entry for the given cache key.
        """
        if cache_key in self.priority_cache_key_is_updated.keys():
            del self.priority_cache_key_is_updated[cache_key]
            Logger.info(f"Deleted priority cache key is updated entry for {cache_key}")

    def delete_cache_entry(self, cache_key: str):

        # delete router if there is no cache entry AND if there are no packets left in the router_dict
        routers_to_delete = []

        # deleting current cache entry
        Logger.info("Current Cache Entries before deleting:")
        for key in self.priority_cache.keys():
            Logger.info(key)

        if cache_key in self.priority_cache.keys():
            self.write_lock.acquire()
            Logger.info(f"acquired lock for deleting cache entry for {cache_key}")
            try:
                del self.priority_cache[cache_key]
            finally:
                Logger.info(f"released lock after deleting cache entry for {cache_key}")
                self.write_lock.release()

        Logger.info("Current Cache Entries after deleting:")
        for key in self.priority_cache.keys():
            Logger.info(key)

        # check, which routers to delete
        if len(self.priority_cache.keys()) > 1:
            for key, cache_entry in self.priority_cache.items():
                for router_identifier, prio in self.priority_cache[key].items():

                    if router_identifier in self.queue_handler.router_dict.keys():
                        if router_identifier not in cache_entry or prio == 0:
                            if self.queue_handler.router_dict[router_identifier].get_queue().get_queue_size() == 0:
                                # print(f"IF CASE: len of {router_identifier} == 0")
                                routers_to_delete.append(router_identifier)
                                break
        else:
            for router_identifier, router in self.queue_handler.router_dict.items():
                if router.get_queue().get_queue_size() == 0:
                    # print(f"ELSE CASE: len of {router_identifier} == 0")
                    routers_to_delete.append(router_identifier)

        # print(f"Deleting routers: {routers_to_delete}")
        self.queue_handler.remove_router_list(routers_to_delete)

    def get_weightening_factors(self) -> dict:
        """
        Returns a dictionary with the weighting factors for the different priority calculations.
        """
        return {
            "alpha-frequency": 0.5,
            "alpha-s1_priority": 0.5,
        }

    def get_priorities(self, start_ts: float, end_ts: float) -> dict | None:
        cache_key = f"{start_ts}-{end_ts}"
        # print(f"Getting prios from cache for {cache_key}: {threading.get_ident()}")
        if cache_key not in self.priority_cache.keys():
            Logger.warning(f"Cache key {cache_key} not found in priority cache.")
            return None
        return self.priority_cache[cache_key]
