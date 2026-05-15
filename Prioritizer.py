import random
import time
import traceback
from threading import Event

import pandas as pd
from pyshark.packet.packet import Packet

import Configuration
import Logger
from PriorityCalculation import PriorityCalculation
from analysis import FeatureExtraction
from LogEntry import LogEntry
from QueueHandler import QueueHandler
from queueStats.QueueStats import QueueStats
from router.HostRouter import HostRouter

from router.Router import Router
from utils import connection_utils


class Prioritizer:
    _first_call: bool = True  # class variable to track if it is the first call of distribute_next_block, to wait for the first window to be filled before starting the prioritization
    _config_updated: bool = False  # class variable to track config updates

    # ToDo: Implementation of improved priority calculation through:
    # - Dynamic weighting based on current network load
    # - Using AI for automatic priority calculation
    # - Integration of Quality of Service (QoS) into priority calculation
    # - Feedback mechanism: monitor and adjust effectiveness of priority calculation / monitoring of latency and throughput etc.
    # - Prioritization by packet type using protocol queues
    # - Time-based prioritization: prioritizing packets based on the time they were received

    # Proposal: Dynamic weighting based on current network load
    # weight_age = self.base_weight_age * (1 + current_network_load)
    # weight_size = self.base_weight_size * (1 - current_network_load)
    # weight_queue_length = self.base_weight_queue_length * (1 + current_network_load)

    def __init__(
        self,
        queue_handler: QueueHandler,
        priority_calculation: PriorityCalculation,
        queue_stats: QueueStats,
    ):
        self.queue_handler: QueueHandler = queue_handler
        self._priority_calculation = priority_calculation
        self.queue_stats: QueueStats = queue_stats
        self._log_entry: LogEntry = LogEntry()
        self._live_capture = Configuration.get("live_capture")
        self._min_packet_count = Configuration.get("min_packet_count")
        self._ts_capture = Configuration.get("ts_capture")
        self._total_window_in_seconds = int(Configuration.get("total_window_in_seconds"))
        self._no_packets_in_two_iterations: tuple[bool, bool] = (False, False)
        self.stop_flag = False
        self._base_time: float = 0.0
        self.list_queue_stats_df = []
        self._priority_threshold = 0.0

    def set_base_time(self, base_time: float):
        self._base_time = base_time

    def start_analyze_loop(self, start_analyze_loop_event: Event) -> None:
        """
        Start the loop for packet analysis and prioritization until termination conditions are met.

        Parameters
        ----------
        start_analyze_loop_event : Event
            An event object used to signal the start of the analyze loop. It will be set when the first packet arrives
            in the QueueHandler.
        """
        start_analyze_loop_event.wait()

        while True:
            # Termination condition: Priority cache is empty and all queues (except universal) are deleted and FileCapture
            # and Cache had at least one entry 
            # and termination condition only for pcap files cuz of live capture flag
            if (
                not self._live_capture
                and self.queue_handler.all_pkts_read  # all packets are read from the pcap
                and len(self._priority_calculation.priority_cache.keys()) == 0  # no more cache entries
                and len(self.queue_handler.router_dict.keys()) == 1  # all routers but universal are deleted
                and self._priority_calculation.got_first_entry  # flag is set when first entry in cache is present
            ):
                Logger.info("#" * 10)
                Logger.info("Prioritizer Thread finished")
                Logger.info(f"Termination condition met: live_caprture: {self._live_capture}, len of priority_cache: {len(self._priority_calculation.priority_cache.keys())}")
                Logger.info("#" * 10)
                Logger.close_log_file()
                return

            try:
                
                if self._first_call:
                    Logger.info("First call of Prioritizer - waiting for first time window to be filled.")
                    time.sleep(self._total_window_in_seconds + 10)  # wait for first window to be filled
                    self._first_call = False

                # Start processing next blocks after QueueStats and PriorityCalculation have filled their caches
                start_time = time.monotonic()
                finish_time = self.distribute_next_block()

                # Update base_time for next iteration
                self.set_base_time(self._base_time + self._total_window_in_seconds)
                time_delta = finish_time - start_time  # Time delta only for logging purposes
                Logger.info(f"Processing distribute_next_block took: {round(time_delta, 2)} seconds\n\n")
                Logger.info(f"Number of overall routers: {len(self.queue_handler.router_dict.keys())}")
                if self.stop_flag:
                    Logger.info("#" * 10)
                    Logger.info("Prioritizer exits now. No new cache entries. Stop_flag is set.")
                    Logger.info("#" * 10)
                    Logger.close_log_file()
                    return

            except Exception:
                Logger.error(f"An error occurred during packet analysis: {traceback.format_exc()}")
                break

    def set_priority_threshold(self, routers: list[str], priorities: dict[str, float], cache_key: str) -> None:
        """
        Sets the priority threshold based on the 25% quantile of the priorities of the given routers.

        Parameters
        ----------
        routers: list of router identifiers
        priorities: dict with router identifiers as keys and their corresponding priorities as values
        cache_key: the cache key for which the priority threshold is being set
        """ 

        self._priority_threshold = pd.Series(
            [priorities[router_identifier] for router_identifier in routers]
        ).quantile(0.25)
        Logger.info(f"Set priority threshold to: {self._priority_threshold} for cache_key: {cache_key}")
 

    def distribute_next_block(self) -> float:
        """
        Distributes the next block of data for analysis based on calculated priorities
        and methods of data preparation. The method ensures that priorities are available
        in the cache before processing and handles exceptions during block preparation.

        Returns
        -------
        float
            The time taken for the entire processing loop in seconds. This is the absolute
            time difference between the start and finish of the loop in case the stop
            condition is met.

        """

        # Update config once at the start
        if not self._config_updated:
            Logger.info("Updating Prioritizer configuration parameters...")
            self._live_capture = Configuration.get("live_capture")
            self._min_packet_count = Configuration.get("min_packet_count")
            self._ts_capture = Configuration.get("ts_capture")
            self._total_window_in_seconds = int(Configuration.get("total_window_in_seconds"))
            self._config_updated = True
        
        

        Logger.info(f"----------------------------------------------")
        Logger.info(f"--------Running Distribute next Block---------")
        Logger.info(f"-----with base time: {self._base_time}--------")
        Logger.info(f"----------------------------------------------")


        start_ts = self._base_time
        end_ts = self._base_time + self._total_window_in_seconds
        cache_key = f"{start_ts}-{end_ts}"
        start_loop_time = time.monotonic()

        # wait for priorities are calculated and set in the priority cache
        while True:
            if (
                cache_key in self._priority_calculation.priority_cache.keys()
                and cache_key in self.queue_stats.queue_stats_data.keys()
                and self._priority_calculation.priority_cache_key_is_updated[cache_key] 
            ):
                break
            else:
                if self.queue_handler.all_pkts_read: # alwways true for live capture
                    Logger.info(f"Delaying 5 seconds before checking priority computation results in cache for time window: {start_ts}-{end_ts}...")                    # time.sleep(self._total_window_in_seconds) old
                    time.sleep(5)

                    if not self._live_capture:  # only for pcap files, termination condition
                        if not (
                                cache_key in self._priority_calculation.priority_cache.keys()
                                and cache_key in self.queue_stats.queue_stats_data.keys()
                        ):
                            self.stop_flag = True
                            break
                        else:
                            Logger.info(f"Cache entry for {cache_key} is still in the cache")

                # time.sleep(self._total_window_in_seconds) old
                time.sleep(1)

        if self.stop_flag:  # and cache_key not in self._priority_calculation.priority_cache.keys():
            Logger.info("Stop flag is set. Exiting distribute_next_block.")
            return abs(time.monotonic() - start_loop_time)


        ######################
        # Identify relevant and irrelevant routers
        ######################

        # routers that have priority greater than 0
        routers = [
            router_identifier
            for router_identifier, prio in self._priority_calculation.priority_cache[cache_key].items()
            if prio > 0 # << Adjust priority threshold here or optionally incorporate it into the priority calculation
        ]
        irrelevant_routers = [
            router_identifier
            for router_identifier, prio in self._priority_calculation.priority_cache[cache_key].items()
            if prio == 0
        ]

        Logger.info(f"Relevant Routers: {routers}")
        Logger.info(f"Irrelevant Routers: {irrelevant_routers}")

        # Set priority threshold based on 25% quantile of priorities, once for each cache key
        self.set_priority_threshold(routers, self._priority_calculation.priority_cache[cache_key], cache_key)

        still_routers_above_threshold = True # Flag to indicate if there are still routers above the threshold
        while len(routers) > 0 and still_routers_above_threshold:

            # Select next router based on priority selection algorithm (max weight above threshold)
            selected_router_identifier, routers, still_routers_above_threshold = self.priority_selection(
                routers, self._priority_calculation.priority_cache[cache_key]
            )

            # Prepare block for either ts analysis or pqts without ts features or both
            if selected_router_identifier is not None:
                try:
                    start = time.monotonic()
                    Logger.info(f"Preparing block for analysis for router: {selected_router_identifier}")

                    # ---------------------------------------------------------------------
                    # Option 1: Directly prepare block for analysis -> Rebuild Connections, Save TS Features to JSON AND without TS feature extraction prepare for PQTS
                    # Option 2: Prepare block only for PQTS without TS feature extraction
                    if self._ts_capture:
                        self._prepare_block_for_analysis(selected_router_identifier)
                        self._prepare_block_for_pqts(selected_router_identifier)
                    else: 
                        self._prepare_block_for_pqts(selected_router_identifier)
                    # ---------------------------------------------------------------------

                    end = time.monotonic()
                    Logger.info(f"Block analysis took: {end - start}")
                except Exception:
                    Logger.error(
                        f"Error preparing block for analysis for router {selected_router_identifier}: "
                        f"{traceback.format_exc()}"
                    )

        # clear remaining packets from routers that were not selected for analysis in this iteration and had priority 0, so that they are not analyzed in the next iteration if they are still present in the router dict
        self._clear_remaining_packets_from_routers(routers + irrelevant_routers)

        # self._delete_empty_routers()

        # Priority-Cache-Eintrag entfernen, wenn Analyse fertig ist
        self._priority_calculation.delete_cache_entry(cache_key)
 
        self._delete_queue_stats_data()

        # delete priority_cache_key_is_updated entry
        self._priority_calculation.delete_priority_cache_key_is_updated_entry(cache_key)

        finish_time = time.monotonic()
        return finish_time

    def priority_selection(self, routers: list[str], priorities: dict) -> tuple[(str | None), list[str]]:
        """
        Selects next Router (PacketQueue) by using priority
        selection algorithm with: age, queue_priority (frequency)
        and performs a random choice

        Parameters
        ----------
        routers: a list of router to choose from
        priorities: a dict with corresponding priorities for the routers

        Returns
        -------
        The selected router identifier and the remaining routers list or None if no router had a non-zero priority

        """
        priority_values = [priorities[router_identifier] for router_identifier in routers]

        if len(routers) != len(priority_values):
            Logger.error("Number of routers does not match priority values")
            raise Exception("Number of routers does not match priority values")
        
        selected_router = None
        still_routers_above_threshold = True

        if sum(priority_values) > 0:
            # old - weighted random choice
            #selected_router = random.choices(routers, queue_weights, k=1)[0]

            # new - select the router with the highest weight and only for routers above threshold
            # threshold is 25% quantile of all weights
            if max(priority_values) >= self._priority_threshold:
                selected_router = routers[priority_values.index(max(priority_values))]
                self._refresh_router_attributes(selected_router) # some age increment, can be removed
                routers.remove(selected_router)
                Logger.info(f"Selecting router above threshold: {selected_router} with weight: {priorities[selected_router]}")
                return (selected_router, routers, still_routers_above_threshold)
            else:
                Logger.info(f"No router above threshold. Not selecting routers: {routers}")
                still_routers_above_threshold = False
                return (None, routers, still_routers_above_threshold)
    
        else:
            # Return None if there are no routers with non-zero weights
            Logger.info("Returning. Return if there are no routers with non-zero weights")
            return (
                None,
                routers,
            )

    def _clear_remaining_packets_from_routers(self, routers: list[str]) -> None:
        """
        Removes the current time window block from queues that had priority 0 and were not analyzed in this iteration.

        Parameters
        ----------
        routers: all non-selected routers

        Returns
        -------

        """
        if not hasattr(self, "queue_handler") or not hasattr(self.queue_handler, "router_dict"):
            raise AttributeError("Der 'queue_handler' oder 'router_dict' ist nicht definiert.")

        for router_identifier in routers:
            try:
                if router_identifier in self.queue_handler.router_dict.keys():
                    Logger.info(f"Clearing remaining packets from main router dict: {router_identifier}")
                    self.queue_handler.router_dict[router_identifier].get_queue().clear_one_block(self._base_time)
            except Exception as e:
                Logger.error(f"Error popping next window for router {router_identifier}: {e}")


    def _refresh_router_attributes(self, selected_router_identifier: str) -> None:
        """
        Refreshes the age of all routers. Resets the age of the selected router and increments all other ages.
        Parameters
        ----------
        selected_router_identifier

        Returns
        -------

        """

        for router in self.queue_handler.router_dict.values():
            try:
                if router.identifier == selected_router_identifier:
                    # age reset for selected router
                    router.get_queue().reset_age()
                else:
                    # age increment for non-selected routers
                    router.get_queue().increment_age()
            except Exception as e:
                Logger.error(f"Error refreshing attributes for router {router.identifier}: {e}")

    def _rebuild_connections(self, time_window_block: list[Packet]) -> dict:
        """
        Rebuilds the connections in the passed block.
        Parameters
        ----------
        time_window_block: list of packets whose connections should be rebuilt

        Returns
        -------
        dict
            A dict that contains all connections with the connection tuple as key and the corresponding list of packets as value.

        """
        try:
            connections = connection_utils.get_all_connections_in_packet_list(time_window_block)

        except Exception as e:
            Logger.error(f"Error rebuilding connections: {e}")
            return {}

        return connections

    def _prepare_block_for_pqts(self, selected_router_identifier: str) -> None:

        Logger.info("Preparing block for PQTs without TS feature extraction.")

    
   
   
    def _prepare_block_for_analysis(self, selected_router_identifier: str) -> bool:
        """
        Gets all analysis windows in one total window of the selected router, rebuilds the connections (if it is a
        HostRouter), calculates the appropriate time series features for each analysis window and builds a DataFrame.
        In this DataFrame one line represents the features of one connection and maps the host features to each
        connection.
        In case of a ProtocolRouter and the universal router only the protocol and universal features are calculated.
        These are also appended to the resulting DataFrame.
        At the end the DataFrame is logged to the Timeseries-pkt-features.json file.

        Parameters
        ----------
        selected_router_identifier: The identifier of the router whose packets will be analyzed.

        Returns
        -------

        """


        selected_router: Router = self.queue_handler.router_dict[selected_router_identifier]

        window_time_key = f"{self._base_time}-{self._base_time+self._total_window_in_seconds}"

        # Get timewindow-block as dict[str, list[Packet]]: key = time key of one analysis window, value = packets of
        # the analysis window
        time_window_blocks_for_analysis = selected_router.get_queue().pop_all_windows(self._base_time)


        # flat_queue_stats = self.queue_stats.flatten_stats_dict(self.queue_stats.queue_stats_data[window_time_key])
        # queue_stats_df = FeatureExtraction.extract_queue_stats_to_df(flat_queue_stats, window_time_key)
        # self.list_queue_stats_df.append(queue_stats_df)

        # Prepare the columns of the DataFrame so that it has consistent dimensions
        ts_features_df = pd.DataFrame(columns=FeatureExtraction.get_dataframe_columns())

        # time_key = analysis window key, window_time_key = total window key
        for (
            time_key,
            time_window_block,
        ) in time_window_blocks_for_analysis.items():

            connection_feature_list = []
            if isinstance(selected_router, HostRouter):
                host_features = FeatureExtraction.get_host_features(time_window_block)

                # dict: key = connection tuple, value = PacketQueue containing the corresponding packets
                rebuilt_connections = self._rebuild_connections(time_window_block)


                # append the DataFrame of features for one analysis window to the connection feature list
                connection_feature_list.append(
                    # build a DataFrame from a list of dicts
                    pd.DataFrame.from_records(
                        # build a list of dicts
                        # one dict is built from one entry in the rebuilt connections
                        [
                            # extract each feature of the host features and connection features with ** operator and
                            # use them as entries for the dict
                            {
                                "window_time_key": window_time_key,
                                "analysis_time_key": time_key,
                                "selected_queue": selected_router_identifier,
                                **host_features,
                                **(FeatureExtraction.get_connection_features(queue.get_queue(), conn_tuple, time_key)),
                            }
                            for conn_tuple, queue in rebuilt_connections.items()
                        ]
                    )
                )
            else:
                if selected_router_identifier == "universal":
                    queue_features = FeatureExtraction.get_universal_features(time_window_block)
                else:
                    queue_features = FeatureExtraction.get_protocol_features(time_window_block)
                connection_feature_list.append(
                    pd.DataFrame.from_records(
                        [
                            {
                                "window_time_key": window_time_key,
                                "analysis_time_key": time_key,
                                "selected_queue": selected_router_identifier,
                                **queue_features,
                            }
                        ]
                    )
                )

            # concatenate all entries of the connection feature list to the main DataFrame
            # in case of protocol routers and universal routers connection feature list will contain 1 element per
            # analysis window
            ts_features_df = pd.concat([ts_features_df, *connection_feature_list])

        if len(ts_features_df.index) > 0:
            # Feed to ML
            Logger.log_timeseries_features_to_json_append(ts_features_df)

    def _delete_queue_stats_data(self):
        """
        delete queue_stats dictionary entry with index n-2 because last entry is needed for growth rate diff etc.

        Parameters
        ----------
        cache_key

        Returns
        -------

        """
        if len(self.queue_stats.queue_stats_data) >= 3:
            self.queue_stats.write_lock.acquire()
            try:
                cache_key = list(self.queue_stats.queue_stats_data.keys())[0]
                Logger.info(f"Deleting QueueStats entry for cache_key: {cache_key}")
                del self.queue_stats.queue_stats_data[cache_key]
            finally:
                self.queue_stats.write_lock.release()

    def _delete_empty_routers(self):
        """
        Deletes all routers that have no packets in their PacketQueue from the router dict.
        Routers whose last packet is in the current window are also deleted as they are not relevant for the next
        iteration.

        Returns
        -------

        """
        end_ts = self._base_time + self._total_window_in_seconds
        routers_to_remove: list[str] = []
        for router in self.queue_handler.router_dict.values():
            if (
                router.get_queue().get_queue_size() < 1
                or float(router.get_queue().get_queue()[-1].sniff_timestamp) < end_ts
            ):
                routers_to_remove.append(str(router.identifier))

        Logger.info("**************************************")
        Logger.info(f"Deleting empty routers: {routers_to_remove}")
        Logger.info("**************************************")
        self.queue_handler.remove_router_list(routers_to_remove)
