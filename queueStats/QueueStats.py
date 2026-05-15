import sched
import time
from logging.handlers import QueueHandler
import configparser
from threading import Event, Lock
from scipy.stats import entropy
import statistics

import Configuration
import Logger
from PriorityCalculation import PriorityCalculation
from s1_analysis.S1PriorityCalculator import S1PriorityCalculator
from QueueHandler import QueueHandler
from router.HostRouter import HostRouter
from utils import connection_utils
import ipaddress


class QueueStats:

    def __init__(self, queue_handler: QueueHandler, priority_calculation: PriorityCalculation):
        self.queue_handler: QueueHandler = queue_handler
        self._priority_calculation = priority_calculation
        self.queue_stats_data = {}
        self._base_time: float = 0.0 # start_time of current window; set_base_time() is called when the very first packet arrives
        self.last_ts_key = None  # key to the last queue_stats_data entry
        self.write_lock = Lock()

        # Load protocol lists from configuration
        config = configparser.ConfigParser()
        config.read('protocol_list.conf')

        # Combine Layer 4 and below: right now only queues for L4 are created
        # To include L3 and L2 queues, add them in the queue_handler to create corresponding queues for them
        # Note: Special Layer of protocol_conf is not included
        self.protocol_queues_layer_4 = (
                config.get('protocols', 'Layer4').split(',') +
                config.get('protocols', 'Layer3').split(',') +
                config.get('protocols', 'Layer2').split(',')
        )

        # Combine Layer 5 and above
        self.protocol_queues_layer_5_plus = (
                config.get('protocols', 'Layer5').split(',') +
                config.get('protocols', 'Layer6').split(',') +
                config.get('protocols', 'Layer7').split(',')
        )

    non_protocol_queues = ["universal"] #, "data-text-lines", "_ws.malformed","xml","json","png","None"]

    def set_base_time(self, base_time: float):
        """
        Setter for the base time.
        """
        self._base_time = base_time

    def is_valid_ip_format(self, queue_identifier: str) -> bool:
        """Helper function to check if a queue identifier has an ipv4/ipv6 format
        Used to identify host queues"""
        try:
            ipaddress.ip_address(queue_identifier)
            return True
        except ValueError:
            # print(f"XXX Router {queue_identifier} is not a valid IP address")
            return False

    def get_most_common_elements(self, dictionary):
        """Helper function for shortest and longest queue stats
        Returns the most common element(s) in a dictionary."""
        if not dictionary:
            return {}
        max_count = max(dictionary.values())
        return {key: value for key, value in dictionary.items() if value == max_count}

    def handle_thread_queue_stats(self, start_stats_event: Event) -> None:
        """
        Main method for the QueueStats thread. It waits for the first packet to arrive, then starts the analysis loop.
        The analysis loop waits for the end of the analysis window and then calculates the queue stats for the current
        block of packets. The queue stats are then saved in the queue_stats_data data structure.
        """

        scheduler = sched.scheduler()
        total_window_in_seconds: float = float(Configuration.get("total_window_in_seconds"))
        live_capture = bool(Configuration.get("live_capture"))

        # Wait until in q.py the event is set to true when the first packet arrives
        start_stats_event.wait()

        # account for some delay in packet processing by pyshark + QueueHandler
        time.sleep(5)

        while True:
            end_ts = self._base_time + total_window_in_seconds
            # wait until one packet arrived with the timestamp greater than end_ts
            start_loop_time = time.monotonic()
            while True:
                if not live_capture and self.queue_handler.all_pkts_read:
                    print("#" * 10 + " QueueStats: Termination condition (All packets read) met" + "#" * 10 + "\n")
                    return

                # check if next packet arrived
                # does not use timer, instead checks time by sniff_timestamp of last packet in universal queue
                if (
                    float(self.queue_handler.router_dict["universal"].get_queue().get_queue()[-1].sniff_timestamp)
                    >= end_ts
                ):
                    break

                # without time.sleep analysis (stop condition is not checked)
                time.sleep(0.1)

            # execute get_all_stats_of_block after execution duration of the last packet insertion
            scheduler.enter(
                delay=self.queue_handler.frequency * 2, # frequency of the last 10 pkts: frequency * 0 doesnt work, frequency * 2 and frequency * 4 does work with no difference
                priority=0,
                action=self.get_all_stats_of_block,
                # Call get_all_stats_of_block with the given parameters, to calculate the stats
                argument=(self._base_time, end_ts),
            )
            start_time_scheduler_execution = time.monotonic()

            scheduler.run()
            print(f"queue stats thread took: {time.monotonic() - start_time_scheduler_execution}s; ended on timestamp: {end_ts}")

            self._base_time += total_window_in_seconds

    def get_all_stats_of_block(self, start_ts: float, end_ts: float):
        """
        start_ts und end_ts = analysis window of the current queue stats window


        Parameters
        ----------
        start_ts
        end_ts

        Returns
        -------
        """
        # Priorizier signals when processing is finished → update which routers were deleted
        Logger.info(f"Get all (queue) stats of block for key: {start_ts}-{end_ts}\n")
        # Set the queue priority for the current time window
        st = time.monotonic()
        priority_cache_key = self._priority_calculation.set_queue_priority(self._base_time) # Should be calculated after queue stats are calculated?
        Logger.info("<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<")
        Logger.info(f"Priority_calculation without s1 prio took: {time.monotonic() - st}s")
        Logger.info(f"Keys in Cache: {self._priority_calculation.priority_cache.keys()}\n")
        Logger.info(f"Cache len {len(self._priority_calculation.priority_cache)}")
        Logger.info("<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<")

        # Get min packet count from configuration
        min_packet_count: int = int(Configuration.get("min_packet_count"))

        # Init stats dict and main loop over priority cache
        st = time.monotonic()

        # Calculate general and selected router stats for the given time window
        stats = self.calculate_stats(start_ts, end_ts, min_packet_count)
        Logger.info(f"Calculate_stats took: {time.monotonic() - st}s")

        # Calculate host and protocol diffs to last stats
        st = time.monotonic()
        stats = self.calculate_host_protocol_diff_stats(stats)
        Logger.info(f"Calculate_host_protocol_diff_stats took: {time.monotonic() - st}s")

        # Calculate growth rates
        st = time.monotonic()
        stats = self.calculate_growth_rates(stats)
        Logger.info(f"Calculate_growth_rates took: {time.monotonic() - st}s")

        # Calculate selected router stats
        st = time.monotonic()
        stats = self.calculate_selected_router_stats(stats)
        Logger.info(f"Calculate_selected_router_stats took: {time.monotonic() - st}s")

        # Append the stats to the data structure
        self.queue_stats_data[f"{start_ts}-{end_ts}"] = stats

        # Calculate S1 Priority
        if priority_cache_key:
            # Prioritizer start after s1 prio is calculated, because it checks if the priority cache key is updated with the s1 prio values; if not, it waits and checks again until it is updated
            Logger.info(f'Calculate S1 priority stats for cache key: {priority_cache_key}')
            st = time.monotonic()
            self.calculate_s1_questats(priority_cache_key)
            Logger.info(f"Calculate S1 priority took: {time.monotonic() - st}s")

        # Set last_ts_key for next queue stats iteration
        self.last_ts_key = f"{start_ts}-{end_ts}"

        # Flatten and print the stats for log entry
        st = time.monotonic()
        flattened_stats = self.flatten_stats_dict(stats)
        Logger.info(f"Flatten_stats took: {time.monotonic() - st}s")

        # QueueStats logging
        # Default: well readable json
        Logger.log_queue_stats_to_json(flattened_stats)

        # alternative for improved performance: json lines (can be parsed with jq)
        #Logger.log_queue_stats_to_json_lines(flattened_stats)

    def calculate_s1_questats(self, cache_key: str):
        """
        Calculate the S1 priority for a given router based on its queue statistics.
        If the router is not in the priority cache for the given cache_key,
        """
        # Add s1 priority to all routers of cache_key
        s1_priority = self._priority_calculation._s1_priority_calculator.get_s1_priority(cache_key)
        final_s1_priority = self._priority_calculation.get_weightening_factors()["alpha-s1_priority"] * s1_priority

        cache_entries = self._priority_calculation.priority_cache[cache_key]
        for router_id, priority in cache_entries.items():
            if priority > 0:
                Logger.info(f"Adding S1 priority {final_s1_priority} to router {router_id} with original priority {priority}")
                cache_entries[router_id] = priority + final_s1_priority
            else:
                Logger.info(f"Router {router_id} has original priority 0, not adding S1 priority {final_s1_priority}")
        
        self._priority_calculation.priority_cache_key_is_updated[cache_key] = True
        Logger.info(f"Flag dict priority_cache_key_is_updated: {self._priority_calculation.priority_cache_key_is_updated}")

       #self._priority_calculation.clear_relevant_routers()

    def calculate_host_protocol_diff_stats(self, stats: dict) -> dict:
        """
        Calculate the differences in host and protocol counts between the current and previous time windows.
        Uses self.last_ts_key to get the last stats from self.queue_stats_data.

        Parameters:
            stats (dict): The dictionary containing the calculated statistics for the current time window.

        Returns:
            dict: The updated statistics dictionary with the differences in host and protocol counts.

        Calculated General Stats:
            - 'host_count_diff': The difference in the number of hosts between the current and previous time windows.
            - 'protocol_queue_count_diff': The difference in the total number of protocol queues between the current
            and previous time windows.
            - 'protocol_queue_count_layer_4_diff': The difference in the number of Layer 4 protocol queues
            between the current and previous time windows.
            - 'protocol_queue_count_layer_5_plus_diff': The difference in the number of Layer 5+ protocol queues
            between the current and previous time windows.

        """
        if self.last_ts_key:
            last_stats = self.queue_stats_data[self.last_ts_key]
            stats["general"]["gq_host_count_diff"] = stats["general"]["gq_host_count"] - last_stats["general"].get(
                "gq_host_count", 0
            )
            stats["general"]["gq_protocol_queue_count_diff"] = stats["general"]["gq_protocol_queue_count"] - last_stats[
                "general"
            ].get("gq_protocol_queue_count", 0)
            stats["general"]["protocol_queue_count_layer_4_diff"] = stats["general"]["gq_protocol_queue_count_layer_4_below"
            ] - last_stats["general"].get("protocol_queue_count_layer_4_below", 0)
            stats["general"]["protocol_queue_count_layer_5_plus_diff"] = stats["general"]["gq_protocol_queue_count_layer_5_plus"
            ] - last_stats["general"].get("gq_protocol_queue_count_layer_5_plus", 0)
        else:
            stats["general"]["gq_host_count_diff"] = stats["general"]["gq_host_count"]
            stats["general"]["gq_protocol_queue_count_diff"] = stats["general"]["gq_protocol_queue_count"]
            stats["general"]["gq_protocol_queue_count_layer_4_below_diff"] = stats["general"][
                "gq_protocol_queue_count_layer_4_below"
            ]
            stats["general"]["gq_protocol_queue_count_layer_5_plus_diff"] = stats["general"][
                "gq_protocol_queue_count_layer_5_plus"
            ]

        return stats

    def calculate_stats(self, start_ts: float, end_ts: float, min_packet_count: int) -> dict:
        """
        Calculate general and selected router statistics for the given time window.
        General Stats ['general']:
            - 'shortest_queue' <dict>: The router with the shortest queue length. {identifier: queue_length}
            - 'longest_queue' <dict>: The router with the longest queue length. {identifier: queue_length}
            - 'mean_queue_length' <float>: The mean queue length of all routers.
            - 'median_queue_length' <float>: The median queue length of selected routers.
            - 'mean_queue_age' <float>: The mean queue age of all routers [Deactived - uncomment '###' if needed].
            - 'median_queue_age'<float>: The median queue age of selected routers. [Deactived -
            uncomment '###' if needed].
            - 'active_router_count'<int>: The number of selected routers.
            - 'popped_pkts_iteration' <int>: The total number of popped packets in the current iteration.
            - 'popped_pkts_cumulative' <int>: The total number of popped packets since the start of the analysis.
            - 'host_count' <int>: The number of host queues w. ipv4/ipv6 format.
            - 'host_queue_length_variance' <float>: The variance of the host queue lengths.
            - 'host_queue_length_entropy' <float>: The entropy of the host queue lengths.
            - 'protocol_queue_count' <int>: The total number of protocol queues.
            - 'protocol_queue_count_layer_4' <int>: The number of Layer 4 protocol queues.
            - 'protocol_queue_count_layer_5_plus' <int>: The number of Layer 5+ protocol queues.
            - protocol_queue_lengths <int>: List of all protocol queue lengths (pkt counts) for mean
            and median calculation
            - protocol_queue_variance <float>: variance of protocol queue lengths
            - protocol_queue_entropie <float>: entropy of protocol queue lengths
            - 'non_protocol_non_host_queues' <int>: The number of queues that are neither protocol nor host queues.
            - 'most_active_protocol_layer_4': Queue_identifier of most active Layer 4 protocol.
            - 'most_active_protocol_layer_5_plus': Queue_identifier of the most active Layer 5+ protocol.
            - Mean Priority: <float>
            - Median Priority: <float>
            - Highest Priority: <dict> {identifier:str, priority:float}
            - Lowest Priority: <dict> {identifier:str, priority:float}

        Selected Router Stats ['selected']:
            - 'identifier' <str>: The identifier of the router.
            - 'host_or_protocol_queue' <str>: {"host", "protocol", "None"}
            - 'queue_length'<int>: The queue length (pkt count) of the router.
            - 'priority' <float>: The priority of the router.
            - 'age'<int>: The age of the router. [Deactived - uncomment '###' if needed].
            - 'popped_pkts'<int>: The number of popped packets removed from the queue in the current iteration.
            - 'relative_priority'<float>: The priority of the router relative to the mean priority of all routers.
            - 'relative_queue_length'<float>: The queue length of the router relative to
             the mean queue length of all routers.
            - 'queue_delay'<float>: The delay of the router relative to the mean queue age of all routers.
             [Deactived - uncomment '###' if needed].
            - 'relative_age'<float>: The age of the router relative to the mean queue age of all routers.
             [Deactived - uncomment '###' if needed].
            - 'connection_count' <int>: The number of connections for the selected router.
            - 'connection_type_counts' <dict> {"protocol": count}: The count of each connection type
            for the selected router.
            - 'most_active_host_based_on_connections' <str>: Host with the most connections
            - 'connection_count_diff' <int>: The difference in the number of conns. between the current
            and last time windows.

        General Connection Stats: ['general']: gq_cq
            - 'gq_cq_connection_count_total' <int>: The total number of connections for all routers.
            - 'gq_cq_connection_count_total_diff' <int>: The difference in the total number of connections

        Parameters
        ----------
        start_ts : float
            The start timestamp of the time window.
        end_ts : float
            The end timestamp of the time window.
        min_packet_count : int
            The minimum number of packets required for a router to be considered relevant (defined in json config)

        Returns
        -------
        dict
            The dictionary containing the calculated statistics for the given time window.
            ['general']: General statistics for the time window: identifier = gs_key
            ['general']: General Connection Statistics over all routers: identifer = gs_cs_key
            ['selected']: Selected router statistics for the time window: identifier = sr_key

        """
        # Initialize the stats dictionary for the current time window
        # start-end ts + identifier

        stats = {"key": f"{start_ts}-{end_ts}", "general": {}, "selected": [], "connections": []}
        # Initialize the priority cache key for the current time window
        priority_cache_key = f"{start_ts}-{end_ts}"
        try:
            # Retrieve the priority cache dictionary for the current time window
            priority_cache_dict = self._priority_calculation.priority_cache[priority_cache_key]
            print(f"Priority Cache Key: {priority_cache_dict}")
            print(f"len of cache dict: {len(priority_cache_dict.keys())}")
        except KeyError:
            print(f"KeyError: {priority_cache_key} not found in priority cache")
            print("Available keys:")
            Logger.error(f"KeyError: {priority_cache_key} not found in priority cache")

            raise

        shortest_queues = {}
        longest_queues = {}
        shortest_queue_length = float("inf")
        longest_queue_length = float("-inf")
        excluded_queues = {"universal"}
        total_queue_length = 0
        ### total_queue_age = 0
        active_router_count = 0
        host_count = 0 # queue with an ipv4/ipv6 format (queue_identifier)
        protocol_queue_count = 0
        protocol_queue_count_layer_4_below = 0
        protocol_queue_count_layer_5_plus = 0
        most_active_protocol_layer_4_below = None
        max_protocol_count_layer_4 = 0
        most_active_protocol_layer_5_plus = None
        max_protocol_count_layer_5_plus = 0
        protocol_queue_lengths = []  # Mean, Median Queue and relative protocol queue length
        total_protocol_queue_pkts = 0  # percentage distribution of protocol queues
        protocol_queue_counts = {}  #  percentage distribution of protocol queues
        protocol_counts_l4 = {p: 0 for p in self.protocol_queues_layer_4}
        protocol_counts_l5_plus = {p: 0 for p in self.protocol_queues_layer_5_plus}
        total_packets_l4 = 0 #percentage distribution of protocol queues
        total_packets_l5_plus = 0 #percentage distribution of protocol queues
        non_protocol_non_host_queue_count = 0  # Queues that are neither protocol nor host queues - right now always universal
        host_queue_lengths = []  # Mean, Median Queue and relative host queue length
        host_packet_counts = {}  # Most active host based on pkt count
        priorities = []  #   Mean, Median Priority, Highest and Lowest Priority
        # General Connection Stats for all routers
        general_connections = [] # All host connections of a time window:  for calculating gq_cq_conn_count_total and gq_cq_conn_count_diff
        host_connections = {} # find most active hosts based on connections
        connection_pkt_counts_iteration = [] # Total connection packet count of all host connection queues  in the current iteration

        # Get the router dictionary from the queue handler
        router_dict = self.queue_handler.router_dict
        priority_cache_len = len(priority_cache_dict) #overall cache len for performance measurement
        priority_cache_active_router_count = 0 #count only selected routers


        # Iterate over the priority cache
        # Start of priority cache loop for calculating gq, gq_cq, sq, sq_cq stats
        for queue_identifier, priority in priority_cache_dict.items():
            router = router_dict.get(queue_identifier)
            if router:
                # Check if router has more than "min_packet_count" pkts in the current analysis window
                # True -> router ist a "selected router"
                if router.get_queue().has_packets_in_window(start_ts, end_ts, min_packet_count):
                    pkt_count = router.get_queue().get_pkt_count_by_ts(start_ts,
                                                                       end_ts)  # pkts of router in current window

                    priority_cache_active_router_count+=1
                    # Add the queue length to the protocol queue lengths list if it is a protocol queue
                    if (
                        queue_identifier in self.protocol_queues_layer_4
                        or queue_identifier in self.protocol_queues_layer_5_plus
                    ):
                        protocol_queue_lengths.append(pkt_count)
                        protocol_queue_counts[queue_identifier] = pkt_count
                        total_protocol_queue_pkts += pkt_count

                    # Mean, Median Queue Length for protocol queues lengths
                    # Add the host count if the queue identifier is in ipv4/ipv6 format
                    if self.is_valid_ip_format(queue_identifier):
                    #if isinstance(queue_identifier, HostRouter):
                        host_count += 1  # Increment Host Count if queue identifier is a ipv4/ipv6
                        host_queue_lengths.append(pkt_count)  # Mean, Median Queue Length for host queues lengths
                        host_packet_counts[queue_identifier] = pkt_count  # Most active host based on pkt count

                    elif queue_identifier in self.protocol_queues_layer_4:  # else check if it's in the protocol lists
                        protocol_queue_count += 1
                        protocol_queue_count_layer_4_below += 1
                        protocol_counts_l4[queue_identifier] += pkt_count
                        total_packets_l4 += pkt_count

                        if pkt_count > max_protocol_count_layer_4:
                            max_protocol_count_layer_4 = pkt_count
                            most_active_protocol_layer_4_below = queue_identifier

                    elif queue_identifier in self.protocol_queues_layer_5_plus:
                        protocol_queue_count += 1
                        protocol_queue_count_layer_5_plus += 1
                        protocol_counts_l5_plus[queue_identifier] += pkt_count
                        total_packets_l5_plus += pkt_count

                        if pkt_count > max_protocol_count_layer_5_plus:
                            max_protocol_count_layer_5_plus = pkt_count
                            most_active_protocol_layer_5_plus = queue_identifier
                    else:
                        non_protocol_non_host_queue_count += 1
                        if queue_identifier not in self.non_protocol_queues:  # find additional non protocol queues
                            Logger.info(f"{queue_identifier} isn't a valid protocol queue & not in non_protocol_queues")

                    # Calculate Priority stats
                    priorities.append((queue_identifier, priority))

                    # Check if the router has packets in the window for Mean, Median Queue Length and Age, else skip it
                    if pkt_count > min_packet_count:
                        total_queue_length += pkt_count
                        ### total_queue_age += router.get_queue().get_age()
                        # Update shortest and longest gq stats
                        if queue_identifier not in excluded_queues:
                            if pkt_count > longest_queue_length:
                                longest_queue_length = pkt_count
                                longest_queues = {queue_identifier: pkt_count}
                            elif pkt_count == longest_queue_length:
                                longest_queues[queue_identifier] = pkt_count

                            if pkt_count < shortest_queue_length:
                                shortest_queue_length = pkt_count
                                shortest_queues = {queue_identifier: pkt_count}
                            elif pkt_count == shortest_queue_length:
                                shortest_queues[queue_identifier] = pkt_count

                    if (
                        queue_identifier in priority_cache_dict
                        and priority_cache_dict[queue_identifier] > 0
                        and router.get_queue().has_packets_in_window(start_ts, end_ts, min_packet_count)
                    ):
                        # Check if the router is relevant: has priority and meets the minimum packet count threshold
                        if priority > 0 and router.get_queue().has_packets_in_window(start_ts, end_ts, min_packet_count): # wenn die prio größer 0
                            # Add selected router stats
                            selected_router_stats = {
                                "sq_identifier": queue_identifier,
                                "sq_host_or_protocol_queue": (
                                     "universal" if queue_identifier =="universal" else "host" if isinstance(router, HostRouter) else "protocol"
                                ),
                                "sq_queue_length": pkt_count,
                                "sq_priority": priority,
                               ### "sq_age": router.get_queue().get_age(),
                                "sq_popped_pkts": pkt_count,
                            }


                            # Update total queue length, age, and selected router count
                            ### total_queue_age += router.get_queue().get_age()
                            active_router_count += 1

                            # Calculate conn stats for selected router hosts (No protocol, no universal)
                            if selected_router_stats["sq_host_or_protocol_queue"] == "host":
                                total_window_block = router.get_queue().get_total_window(start_ts)
                                start_conn_time = time.monotonic()
                                connections = connection_utils.get_all_connections_in_packet_list(total_window_block)
                                end_conn_time = time.monotonic()
                                print(f"Rebuilding connections of {queue_identifier} took: {end_conn_time - start_conn_time}s")
                                connection_type_counts = {}
                                sq_cq_conn_pkt_counts = []

                                ### Start of selected router connection loop
                                for connection, packet_queue in connections.items():
                                    pkt_count = packet_queue.get_queue_size()
                                    # overall pkt count of all host connection queues in the current iteration
                                    connection_pkt_counts_iteration.append(pkt_count)
                                    # pkt count of the current selected router connection queue
                                    sq_cq_conn_pkt_counts.append(pkt_count)
                                    # Add every unique connection of this iteration to the general connections list
                                    connection_type = connection[0]
                                    connection_type_counts[connection_type] = connection_type_counts.get(
                                        connection_type, 0) + 1
                                    general_connections.append(connection)

                                    # Determine the most active hosts based on the number of connections
                                    if connection[1] == queue_identifier:
                                        host_ip = connection[1]
                                    elif connection[2] == queue_identifier:
                                        host_ip = connection[2]
                                    else:
                                        continue
                                    host_connections[host_ip] = host_connections.get(host_ip, 0) + 1

                                most_active_hosts_based_on_conns = self.get_most_common_elements(host_connections)
                                most_active_protocols = self.get_most_common_elements(connection_type_counts)
                                # Calculate the sum of connection packets for the selected router
                                sq_cq_sum_conn_pkts = sum(sq_cq_conn_pkt_counts)
                                selected_router_stats["sq_cq_connection_queues_length_sum_iteration"] = sq_cq_sum_conn_pkts
                                selected_router_stats["sq_cq_connection_queues_length_median"] = statistics.median(sq_cq_conn_pkt_counts) if sq_cq_conn_pkt_counts else 0
                                selected_router_stats["sq_cq_connection_queues_length_mean"] = statistics.mean(sq_cq_conn_pkt_counts) if sq_cq_conn_pkt_counts else 0
                                stats["general"]["gq_most_active_host_based_on_conns"] = most_active_hosts_based_on_conns
                                stats["general"]["gq_cq_connection_count_total"] = len(general_connections)

                                # Calculate connection_count_diff
                                try:
                                    if self.last_ts_key:
                                        last_stats = self.queue_stats_data.get(self.last_ts_key)
                                        if last_stats:
                                            last_general_connection_count = last_stats["general"].get(
                                                "gq_cq_connection_count_total", 0)
                                            current_general_connection_count = stats["general"]["gq_cq_connection_count_total"]
                                            stats["general"][
                                                "gq_cq_connection_count_total_diff"] = current_general_connection_count - last_general_connection_count
                                        else:
                                            # No last stats (Iteration 0): use current value as diff
                                            stats["general"]["gq_cq_connection_count_total_diff"] = stats["general"][
                                                "gq_cq_connection_count_total"]
                                    else:
                                        # No last stats (Iteration 0): use current value as diff
                                        stats["general"]["gq_cq_connection_count_total_diff"] = stats["general"][
                                            "gq_cq_connection_count_total"]
                                except KeyError as e:
                                    Logger.error(f"KeyError bei Berechnung von gq_cq_connection_count_total_diff: {str(e)}")
                                    stats["general"]["gq_cq_connection_count_total_diff"] = 0

                                selected_router_stats["sq_connection_count"] = len(connections)
                                selected_router_stats["sq_connection_type_counts"] = connection_type_counts
                                selected_router_stats["sq_most_active_protocols"] = most_active_protocols

                                # Calculate connection_count_diff
                                try:
                                    if self.last_ts_key:
                                        last_stats = self.queue_stats_data.get(self.last_ts_key)
                                        if last_stats:
                                            last_selected_router_stats = next(
                                                (r for r in last_stats["selected"] if r["sq_identifier"] == queue_identifier),
                                                None
                                            )
                                            if last_selected_router_stats:
                                                last_connection_count = last_selected_router_stats.get("sq_connection_count", 0)
                                                connection_count_diff = selected_router_stats[
                                                                            "sq_connection_count"] - last_connection_count
                                                selected_router_stats["sq_connection_count_diff"] = connection_count_diff
                                            else:
                                                selected_router_stats["sq_connection_count_diff"] = selected_router_stats[
                                                    "sq_connection_count"]
                                        else:
                                            selected_router_stats["sq_connection_count_diff"] = selected_router_stats[
                                                "sq_connection_count"]
                                    else:
                                        selected_router_stats["sq_connection_count_diff"] = selected_router_stats[
                                            "sq_connection_count"]
                                except KeyError:
                                    print(f"KeyError for Conn diff: {self.last_ts_key} not found in queue_stats_data")
                                    Logger.error(f"KeyError for Conn diff: {self.last_ts_key} not found in queue_stats_data")
                                    raise

                            # Append the selected router stats to the stats dictionary
                            stats["selected"].append(selected_router_stats)


            protocol_counts = {protocol: 0 for protocol in self.protocol_queues_layer_4 + self.protocol_queues_layer_5_plus}
            total_protocol_packets = 0


        ##### End of priority cache loop for calculating gq, gq_cq, sq, sq_cq stats
        # Calc general queue connection queue stats
        mean_conn_pkt_count = statistics.mean(
            connection_pkt_counts_iteration) if connection_pkt_counts_iteration else 0
        median_conn_pkt_count = statistics.median(
            connection_pkt_counts_iteration) if connection_pkt_counts_iteration else 0

        sum_conn_pkt_count = sum(connection_pkt_counts_iteration)
        print(f"Sum of all connection pkt counts of current iteration: {sum_conn_pkt_count}")
        for queue_identifier, count in protocol_queue_counts.items():
            if queue_identifier in protocol_counts:
                protocol_counts[queue_identifier] = count
                total_protocol_packets += count

        # Overall protocol distribution
        protocol_distribution = {}
        for protocol, count in protocol_counts.items():
            if count > 0:
                percentage = round((count / total_protocol_packets) * 100, 2)
                protocol_distribution[protocol] = percentage

        # Sort descending by percentage
        sorted_distribution = dict(sorted(protocol_distribution.items(), key=lambda item: item[1], reverse=True))

        # L4 distribution
        total_l4 = sum(protocol_counts[p] for p in self.protocol_queues_layer_4)
        l4_distribution = {}
        for p in self.protocol_queues_layer_4:
            if protocol_counts[p] > 0:
                percentage = round((protocol_counts[p] / total_l4) * 100, 2) if total_l4 > 0 else 0
                if percentage > 0:
                    l4_distribution[p] = percentage

        # L5+ distribution
        total_l5_plus = sum(protocol_counts[p] for p in self.protocol_queues_layer_5_plus)
        l5_plus_distribution = {}
        for p in self.protocol_queues_layer_5_plus:
            if protocol_counts[p] > 0:
                percentage = round((protocol_counts[p] / total_l5_plus) * 100, 2) if total_l5_plus > 0 else 0
                if percentage > 0:
                    l5_plus_distribution[p] = percentage

        stats["general"]["gq_cq_connection_queues_length_mean"] = mean_conn_pkt_count
        stats["general"]["gq_cq_connection_queues_length_median"] = median_conn_pkt_count
        stats["general"]["gq_cq_connection_queues_length_sum_iteration"] = sum_conn_pkt_count
        stats["general"]["gq_protocol_queue_distribution_overall_percent"] = sorted_distribution
        stats["general"]["gq_protocol_distribution_l4_below_percent"] = l4_distribution
        stats["general"]["gq_protocol_distribution_l5_plus_percent"] = l5_plus_distribution
        stats["general"]["gq_shortest_queue"] = shortest_queues
        stats["general"]["gq_longest_queue"] = longest_queues
        stats["general"]["gq_mean_protocol_queue_length"] = (
            statistics.mean(protocol_queue_lengths) if protocol_queue_lengths else 0)
        stats["general"]["gq_protocol_queue_length_variance"] = statistics.variance(protocol_queue_lengths) \
            if len(protocol_queue_lengths) > 1 else 0
        stats["general"]["gq_protocol_queue_length_entropy"] = entropy(protocol_queue_lengths, base=2)


        stats["general"]["gq_median_protocol_queue_length"] = (
            statistics.median(protocol_queue_lengths) if protocol_queue_lengths else 0)

        stats["general"]["gq_mean_host_queue_length"] = statistics.mean(host_queue_lengths) if host_queue_lengths else 0

        stats["general"]["gq_median_host_queue_length"] = (
            statistics.median(host_queue_lengths) if host_queue_lengths else 0
        )
        stats["general"]["gq_host_queue_length_variance"] = statistics.variance(host_queue_lengths) if\
            len(host_queue_lengths) > 1 else 0

        stats["general"]["gq_host_queue_length_entropy"] = entropy(host_queue_lengths, base=2)

        if host_packet_counts:
            most_active_host = max(host_packet_counts, key=host_packet_counts.get)
            stats["general"]["gq_most_active_host_based_on_pkts"] = {
                "host": most_active_host,
                "packet_count": host_packet_counts[most_active_host],
            }
        else:
            stats["general"]["gq_most_active_host_based_on_pkts"] = None


        stats["general"]["gq_mean_queue_length"] = total_queue_length / active_router_count if active_router_count > 0 else 0
        stats["general"]["gq_median_queue_length"] = (
            statistics.median([router["sq_queue_length"] for router in stats["selected"]]) if stats["selected"] else 0
        )
        # median and mean age
        ### stats["general"]["gq_mean_queue_age"] = total_queue_age / active_router_count if active_router_count > 0 else 0
        ### stats["general"]["gq_median_queue_age"] = (
        ###     statistics.median([router["sq_age"] for router in stats["selected"]]) if stats["selected"] else 0
        ### )
        stats["general"]["gq_active_router_count"] = active_router_count

        # Calculate popped packets stats
        total_popped_pkts_iteration = sum(router_stats["sq_popped_pkts"] for router_stats in stats["selected"])
        last_popped_pkts_cumulative = (
            self.queue_stats_data.get(self.last_ts_key, {}).get("general", {}).get("gq_popped_pkts_cumulative", 0)
            if self.last_ts_key
            else 0
        )
        total_popped_pkts_cumulative = last_popped_pkts_cumulative + total_popped_pkts_iteration
        stats["general"]["gq_popped_pkts_iteration"] = total_popped_pkts_iteration
        stats["general"]["gq_popped_pkts_cumulative"] = total_popped_pkts_cumulative
        stats["general"]["gq_total_cache_len"] = priority_cache_len  # use for performance monitoring
        stats["general"]["gq_active_router_in_cache_count"] = priority_cache_active_router_count
        stats["general"]["gq_host_count"] = host_count
        stats["general"]["gq_protocol_queue_count"] = protocol_queue_count
        stats["general"]["gq_non_protocol_non_host_queues"] = non_protocol_non_host_queue_count
        stats["general"]["gq_protocol_queue_count_layer_4_below"] = protocol_queue_count_layer_4_below
        stats["general"]["gq_protocol_queue_count_layer_5_plus"] = protocol_queue_count_layer_5_plus
        stats["general"]["gq_most_active_protocol_layer_4_below"] = most_active_protocol_layer_4_below
        stats["general"]["gq_most_active_protocol_layer_5_plus"] = most_active_protocol_layer_5_plus

        if priorities:
            priorities.sort(key=lambda x: x[1])
            stats["general"]["gq_mean_priority"] = statistics.mean([p[1] for p in priorities])
            stats["general"]["gq_median_priority"] = priorities[len(priorities) // 2][1]
            stats["general"]["gq_highest_priority"] = {priorities[-1][0]: priorities[-1][1]}
            stats["general"]["gq_lowest_priority"] = {priorities[0][0]: priorities[0][1]}
        else:
            stats["general"]["gq_mean_priority"] = 0
            stats["general"]["gq_median_priority"] = 0
            stats["general"]["gq_highest_priority"] = {"NaN": 0}
            stats["general"]["gq_lowest_priority"] = {"NaN": 0}

        return stats

    def flatten_stats_dict(self, stats: dict) -> dict:
        """
        Flattens the stats dictionary into a structure suitable for JSON logging.
        The flattened structure will have the following format:

        "TS-Start-TS-End": "General_Stats" + {General_Stats},
        "TS-Start-TS-End + Queue_Identifier": {Selected Router Stats},
        "TS-Start-TS-End + Queue_Identifier + (5-Tupel)": {Connection Stats}7

        Parameters
        ----------
        stats : dict
            The stats dictionary initialized by init_stats_dict.

        Returns
        -------
        dict
            The flattened stats dictionary.

        """
        flattened_stats = {}
        ts_key = stats["key"]

        # Add general stats
        flattened_stats[ts_key] = stats["general"]

        # Add selected router stats
        for router_stats in stats["selected"]:
            queue_identifier = router_stats["sq_identifier"]
            router_key = f"{ts_key} + {queue_identifier}"
            router_stats_copy = {key: value for key, value in router_stats.items() if key != "identifier"}
            flattened_stats[router_key] = router_stats_copy

        # Add connection stats4
        for conn_stats in stats["connections"]:
            for conn_key, conn_values in conn_stats.items():
                flattened_conn_key = f"{ts_key} + {conn_key}"
                flattened_stats[flattened_conn_key] = conn_values

        return flattened_stats

    def calculate_selected_router_stats(self, stats: dict) -> dict:
        """
        Calculate additional stats for each selected router:

        - relative_queue_length: The queue length of the router relative to the mean queue length of all routers.
        - relative_priority: The priority of the router relative to the mean priority of all routers.
        - relative_host_queue_length: The queue length of the router relative to the mean host queue length.
        - relative_protocol_queue_length: The queue length of the router relative to the mean protocol queue length.

        ### Age stats are commented out, bc in the current implementation the age is calculated in the Prioritizer
         after the qstats calculation and therefore cant be used for qstats  [26-11-2024]



        Parameters
        ----------
        stats : dict
            The stats dictionary initialized by init_stats_dict.

        Returns
        -------
        dict
            The updated stats dictionary with additional stats for each selected router.
        """

        router_dict = self.queue_handler.router_dict

        for router_stats in stats["selected"]:
            queue_identifier = router_stats["sq_identifier"]
            router = router_dict.get(queue_identifier)
            if router:
                # Calculate relative queue length
                queue_length = router_stats["sq_queue_length"]
                mean_queue_length = stats["general"]["gq_mean_queue_length"]
                relative_length = queue_length / mean_queue_length if mean_queue_length > 0 else 0
                router_stats["sq_relative_queue_length"] = relative_length

                # Calculate sq_cq stats, if the selected router is a host queue
                if router_stats["sq_host_or_protocol_queue"] == "host":
                    # 1. Calculate relative connection queue length
                    connection_queue_length = router_stats["sq_cq_connection_queues_length_sum_iteration"]
                    mean_connection_queue_length = stats["general"]["gq_cq_connection_queues_length_mean"]
                    relative_connection_length = connection_queue_length / mean_connection_queue_length \
                        if mean_connection_queue_length > 0 else 0
                    router_stats["sq_relative_connection_queue_length"] = relative_connection_length

                    # 2. Calculate relative mean connection queue length
                    sq_mean_conn_queue_length = router_stats["sq_cq_connection_queues_length_mean"]
                    relative_mean_conn_queue_length = sq_mean_conn_queue_length / mean_connection_queue_length \
                        if mean_connection_queue_length > 0 else 0
                    router_stats["sq_relative_mean_conn_queue_length"] = relative_mean_conn_queue_length

                    # 3. Calculate relative median connection queue length
                    gq_median_conn_queue_length = stats["general"]["gq_cq_connection_queues_length_mean"]
                    sq_median_conn_queue_length = router_stats["sq_cq_connection_queues_length_sum_iteration"]
                    relative_median_conn_queue_length = sq_median_conn_queue_length / gq_median_conn_queue_length\
                        if gq_median_conn_queue_length > 0 else 0
                    router_stats["sq_relative_median_conn_queue_length"] = relative_median_conn_queue_length

                    # 4. Calculate relative connection count
                    connection_count = router_stats["sq_connection_count"]
                    mean_connection_count = stats["general"]["gq_cq_connection_count_total"]
                    relative_connection_count = connection_count / mean_connection_count if mean_connection_count > 0 else 0
                    router_stats["sq_relative_connection_count"] = relative_connection_count


                # Calculate queue delay
                ### age = router_stats["sq_age"]
                ### mean_age = stats["general"]["gq_mean_queue_age"]
                ### queue_delay = age - mean_age
                ### router_stats["sq_queue_delay"] = queue_delay

                # Calculate relative priority
                router_stats["sq_relative_priority"] = (
                    router_stats["sq_priority"] / stats["general"]["gq_mean_priority"]
                    if stats["general"]["gq_mean_priority"] > 0
                    else 0
                )

                # Calculate relative queue age
                ### relative_age = age / mean_age if mean_age > 0 else 0
                ### router_stats["sq_relative_age"] = relative_age

                # if host queue: relative queue length to all host queues
                if router_stats["sq_host_or_protocol_queue"] == "host":
                    relative_host_queue_length = queue_length / stats["general"]["gq_mean_host_queue_length"]
                    router_stats["sq_relative_host_queue_length"] = relative_host_queue_length

                # if protocol queue: relative queue length to all protocol queues
                elif router_stats["sq_host_or_protocol_queue"] == "protocol":
                    relative_protocol_queue_length = queue_length / stats["general"]["gq_mean_protocol_queue_length"]
                    router_stats["sq_relative_protocol_queue_length"] = relative_protocol_queue_length

        return stats

    def print_queue_stats(self, stats: dict) -> None:
        """
        Pretty print the queue stats for the given time window.
        Can be used for debugging purposes.

        """
        print(f"QueueStats Window: {stats['key']}")
        print("\nGeneral Stats:")
        for key, value in stats["general"].items():
            print(f" {key.replace('_', ' ').title()}: {value}")

        print("\nSelected Routers Stats:")
        for router_stats in stats["selected"]:
            print(f"\nRouter Identifier: {router_stats['identifier']}")
            for key, value in router_stats.items():
                if key != "identifier":
                    if key == "connection_stats":
                        print(f" Connection Stats:")
                        for conn_key, conn_value in value.items():
                            print(f"  {conn_key.replace('_', ' ').title()}: {conn_value}")
                    else:
                        print(f" {key.replace('_', ' ').title()}: {value}")


    def calculate_growth_rates(self, stats: dict) -> dict:
        """
        Calculate the growth rates, percentage growth rates, mean growth rate, and median growth rate
        for all selected routers. Uses last_ts_key to find the previous stats for comparison in the queue_stats_data.

        Growth Rate: The difference in queue length between the current and previous time window. (current - previous)
        Percentage Growth Rate: The growth rate relative to the previous queue length. ((current - previous) / previous)
         * 100



        Parameters
        ----------
        stats : dict
            The dictionary containing the queue stats.

        Returns
        -------
        tuple
            A tuple containing:
            - growth_rates: A dictionary with the growth rates for each selected router.
            - percentage_growth_rates: A dictionary with the percentage growth rates for each selected router.
            - mean_growth_rate: The mean growth rate.
            - median_growth_rate: The median growth rate.
        """

        growth_rates = {}
        percentage_growth_rates = {}
        all_growth_rates = []

        # Check if past_stats has any entries
        if self.last_ts_key and self.last_ts_key in self.queue_stats_data:
            last_stats = self.queue_stats_data[self.last_ts_key]
            for router_stats in stats["selected"]:
                identifier = router_stats["sq_identifier"]
                current_length = router_stats["sq_queue_length"]
                # Find the corresponding router in the previous stats
                previous_router_stats = next((r for r in last_stats["selected"] if r["sq_identifier"] == identifier),
                                             None)
                if previous_router_stats:
                    previous_length = previous_router_stats["sq_queue_length"]
                    growth_rate = current_length - previous_length
                    percentage_growth_rate = (growth_rate / previous_length) * 100 if previous_length != 0 else 0
                else:
                    growth_rate = 0
                    percentage_growth_rate = 0
                growth_rates[identifier] = growth_rate
                percentage_growth_rates[identifier] = percentage_growth_rate
                all_growth_rates.append(growth_rate)
        else:
            # Initialize growth rates to 0 if no previous stats are available
            for router_stats in stats["selected"]:
                identifier = router_stats["sq_identifier"]
                growth_rates[identifier] = 0
                percentage_growth_rates[identifier] = 0
                all_growth_rates.append(0)

        mean_growth_rate = statistics.mean(all_growth_rates) if all_growth_rates else 0
        median_growth_rate = statistics.median(all_growth_rates) if all_growth_rates else 0

        stats["general"]["gq_growth_rates"] = growth_rates
        stats["general"]["gq_growth_rates_percentage"] = percentage_growth_rates
        stats["general"]["gq_mean_growth_rate"] = mean_growth_rate
        stats["general"]["gq_median_growth_rate"] = median_growth_rate

        return stats

