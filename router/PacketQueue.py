from threading import Lock

from pyshark.packet.packet import Packet

import Configuration


class PacketQueue:
    """queue queuestructure"""

    def __init__(self):
        self._total_window_in_seconds: int = int(Configuration.get("total_window_in_seconds"))
        self._analysis_window_shift_in_seconds: int = int(Configuration.get("analysis_window_shift_in_seconds"))
        self._analysis_window_in_seconds: int = int(Configuration.get("analysis_window_in_seconds"))
        self._min_packet_count = int(Configuration.get("min_packet_count"))
        self._queue: list = []
        # self._priority = 0
        self._age = 0
        self.over_packet_threshold = False
        self.the_chosen_one: int = 0

        self.write_lock = Lock()
        # no shift if total_window_in_seconds == analysis_window_in_seconds
        self.number_of_slides: int = (
            self._total_window_in_seconds - self._analysis_window_in_seconds
        ) // self._analysis_window_shift_in_seconds

    def dict_repr(self):
        return {
            "len": self.get_queue_size(),
            # "priority": self._priority,
            "age": self._age,
            "the_chosen_one": self.the_chosen_one,
            "popped_pkt_count": (
                self._get_packet_idx_of_timestamp(float(self._queue[0].sniff_timestamp) + self._total_window_in_seconds)
                + 1
                if self.get_queue_size() > 0
                else 0
            ),
            "analysis_window_first_ts": self._queue[0].sniff_timestamp if self.get_queue_size() > 0 else 0,
            "analysis_window_last_ts": (
                (float(self._queue[0].sniff_timestamp) + self._total_window_in_seconds)
                if self.get_queue_size() > 0
                else 0
            ),
        }

    def add_item(self, packet):
        """
        Adds a packet to the queue and checks the queue's conditions.

        Parameters
        ----------
        packet : Packet
            The packet to be added to the queue.
        """
        self._queue.append(packet)
        self.check_conditions()

    def get_queue_size(self):
        return len(self._queue)

    def get_queue(self):
        return self._queue

    def pop_next_window(self, start_timestamp: float) -> list[Packet]:
        """
        Retrieves and removes the next analysis window from the queue based on the passed start_timestamp.

        Parameters
        ----------
        start_timestamp : float
            The start timestamp of the analysis window.

        Returns
        -------
        list
            A list of packets within the specified analysis window.

        TODO Optimize:
            - Overhead when getting packets of queue: Overlap between next windows
            - Work on queue itself (with indices) instead of copies
        """
        timestamp_window_size = start_timestamp + self._analysis_window_in_seconds
        timestamp_window_size_idx = self._get_packet_idx_of_timestamp(
            timestamp_window_size, (start_timestamp, timestamp_window_size)
        )
        # print(f"Window timestamps: {start_timestamp} - {timestamp_window_size}")
        if self.get_queue_size() == 0:
            return []

        # index is None when the returned index is not in the specified time window
        if timestamp_window_size_idx is None:
            return []

        packets = self._queue[: (timestamp_window_size_idx + 1)] if timestamp_window_size_idx is not None else []

        if len(packets) > 0:
            clear_timestamp = start_timestamp + self._analysis_window_shift_in_seconds
            clear_timestamp_idx = self._get_packet_idx_of_timestamp(clear_timestamp, (start_timestamp, clear_timestamp))
            if clear_timestamp_idx is not None and clear_timestamp_idx is not False:
                self.write_lock.acquire()
                try:
                    # increased by 1, because the index is 0 based and we want to clear all packets up to the last non-belonging packet
                    del self._queue[: clear_timestamp_idx + 1]
                finally:
                    self.write_lock.release()

        self.check_conditions()
        self.the_chosen_one += 1
        return packets

    def pop_all_windows(self, start_timestamp: float) -> dict[str, list[Packet]]:
        """
        Retrieves and removes all analysis windows within a specified block starting at the passed start_timestamp.

        Parameters
        ----------
        start_timestamp : float
            The starting timestamp for the block of analysis windows.

        Returns
        -------
        dict
            A dictionary of analysis windows containing a list of packets with the time frame as key.
            {
                "0-10" : [Packet, Packet, ...],
                "2-12" : [Packet, Packet, ...],
            }
        """

        # timestamp for clearing the remaining packets after pop_next_window
        next_timestamp = start_timestamp + self._total_window_in_seconds

        analysis_windows = {}
        for _ in range(self.number_of_slides + 1):
            window = self.pop_next_window(start_timestamp)
            time_key = f"{start_timestamp}-{start_timestamp+self._analysis_window_in_seconds}"
            start_timestamp += self._analysis_window_shift_in_seconds
            analysis_windows[time_key] = window

        # clear the rest of the remaining packets in the total window
        clear_idx = self._get_packet_idx_of_timestamp(next_timestamp)
        if clear_idx is not None and clear_idx is not False:
            self.write_lock.acquire()
            try:
                # increase by 1, because the index is 0 based and we want to clear all packets up to the last non-belonging packet
                del self._queue[: clear_idx + 1]
            finally:
                self.write_lock.release()

        return analysis_windows

    def get_total_window(self, start_timestamp: float) -> list[Packet]:
        """
        Retrieves all packets within a complete time window starting at the passed start_timestamp without removing them.

        Parameters
        ----------
        start_timestamp

        Returns
        -------
        All packets in one total window
        """
        end_timestamp = start_timestamp + self._total_window_in_seconds
        start_index = self._get_packet_idx_of_timestamp(start_timestamp)
        end_index = self._get_packet_idx_of_timestamp(end_timestamp)
        if start_index is not None and end_index is not None:
            return self._queue[start_index : end_index + 1]
        else:
            return []

    def clear_one_block(self, start_timestamp: float):
        """
        Clears one block (total_window_in_seconds) from the queue.

        Parameters
        ----------
        start_timestamp : float
            The starting timestamp for the block to clear.
        """
        end_timestamp = start_timestamp + self._total_window_in_seconds
        end_index = self._get_packet_idx_of_timestamp(end_timestamp, (start_timestamp, end_timestamp))
        if end_index is not None:
            self.write_lock.acquire()
            try:
                del self._queue[: (end_index + 1)]  # +1 because the index is 0 based and we want to clear all packets up to the last non-belonging packet
            finally:
                self.write_lock.release()
            self.check_conditions()

    def check_conditions(self):
        """
        Checks and updates over_packet_threshold if the queue has reached its minimum packet threshold specified in
        configuration.json.
        """
        self.over_packet_threshold = self.get_queue_size() >= self._min_packet_count

    #    def get_queue_priority(self):
    #        return self._priority
    #
    #    def set_queue_priority(self, priority: float):
    #        self._priority = priority

    def get_age(self):
        return self._age

    def set_age(self, age: int):
        self._age = age

    def increment_age(self):
        self._age += 1

    def reset_age(self):
        self.set_age(0)

    def has_packets_in_window(self, start_timestamp: float, end_timestamp: float, amount: int = 0) -> bool:
        # TODO: Pass amount as packet threshold, start_endtimestamp as cache key
        # Return: True/False -> True: The queue is relevant at this time

        """
        Checks if the queue contains packets whose sniff_timestamp is between start_timestamp and end_timestamp.
        If an amount is passed, it will be checked if at least as many packets are between the timestamp.

        Parameters
        ----------
        start_timestamp
        end_timestamp
        amount: optional amount of packets that should be between the timestamps

        Returns
        -------
        True if the timestamp of at least one/amount packet(s) is/are between the two given timestamps.
        False otherwise.

        TODO fix performance: check over_threshold parameter instead of searching each time
        """
        start_idx = self._get_packet_idx_of_timestamp(start_timestamp)  # , (start_timestamp, end_timestamp))
        end_idx = self._get_packet_idx_of_timestamp(end_timestamp)  # , (start_timestamp, end_timestamp))
        if start_idx is None or end_idx is None:
            return False
        check_amount = amount if amount > 0 else 1
        contained_amount = len(self._queue[start_idx : end_idx + 1])
        return contained_amount >= check_amount

    def get_pkt_count_by_ts(self, start_timestamp: float, end_timestamp: float) -> int or None:
        # print(f"Getting pkt count for window {start_timestamp} - {end_timestamp}")
        """
        Calculate the packet count between two timstamps for a given queue identifier.
        E.g. Get the amount of pkts for a given priority cache time window (start_ts, end_ts) - used for length based
        Queue Stats

        Parameters
        ----------
        start_ts : float
            The start timestamp.
        end_ts : float
            The end timestamp.

        Returns
        -------
        int
            The count of packets between the start and end timestamps.

        """
        start_idx = self._get_packet_idx_of_timestamp(start_timestamp)
        end_idx = self._get_packet_idx_of_timestamp(end_timestamp)
        if start_idx is None or end_idx is None:
            print(f"Error: start_idx: {start_idx}, end_idx: {end_idx}")
            return None

        # print(f"Returning pkt count: {len(self._queue[start_idx:end_idx + 1])}")

        return len(self._queue[start_idx : end_idx + 1])  # +1 because index is 0 based

    def _get_packet_idx_of_timestamp(
        self, timestamp: float, check_time_interval: tuple[float | None, float | None] = (None, None)
    ) -> int | None:
        """
        Wrapper method for function to search the index of a timestamp in the queue. Window interval can be passed
        as a tuple to check if the timestamp of the found packet is located inside the interval. Returns None if this
        condition is false.

        Parameters
        ----------
        timestamp
        check_time_interval

        Returns
        -------
        None if a interval of timestamp is passed and the timestamp of the found packet is not inside the interval.
        The found index is returned otherwise.

        """
        target_idx = self._search_last_packet_in_window(timestamp)
        if target_idx is None:
            return False
        # if check_time_interval[0] is not None and check_time_interval[1] is not None:
        #    is_in_interval = self._is_index_in_time_window(target_idx, check_time_interval[0], check_time_interval[1])
        #    return target_idx if is_in_interval else None
        return target_idx

    def _is_index_in_time_window(self, index, start_timestamp, end_timestamp) -> bool:
        """
        Checks if the packets timestamp at the given index is between start_timestamp and end_timestamp.

        Parameters
        ----------
        index
        start_timestamp
        end_timestamp

        Returns
        -------
        True if start_timestamp <= queue[index].sniff_timestamp <= end_timestamp.
        False otherwise.

        """
        if index is None or index < 0 or index > (self.get_queue_size() - 1):
            return False
        timestamp_of_index = float(self._queue[index].sniff_timestamp)
        return start_timestamp <= timestamp_of_index <= end_timestamp

    def _search_last_packet_in_window(self, timestamp: float) -> int | None:
        """
        Find the index of the last packet whose timestamp is below the passed timestamp

        Parameters
        ----------
        timestamp

        Returns
        -------

        """
        if self.get_queue_size() < 1 or float(self._queue[0].sniff_timestamp) > timestamp:
            return None
        for idx in range(0, self.get_queue_size()):
            if float(self._queue[idx].sniff_timestamp) > timestamp:
                return idx - 1 if idx > 0 else 0
        return self.get_queue_size() - 1

    @staticmethod
    def _binary_search_timestamp(timestamp: float, data: list, start: int, end: int) -> int:
        """
        Search the passed timestamp in the passed list of packets using binary search (O(log n)) as the list is
        inherently sorted by the timestamp.

        Returns the index of packet object whose timestamp is equal or closest to the searched one.

        Parameters
        --------
        timestamp
            Timestamp that should be searched in the list
        data
            List (of packets) that should be searched
        start
            First index considered in the search
        end
            Last index considered in the search

        """
        idx_mid = (end - start) // 2

        while (end - start) > 1 and float(data[idx_mid].sniff_timestamp) != timestamp:
            if float(data[idx_mid].sniff_timestamp) < timestamp:
                start = idx_mid
            else:
                end = idx_mid
            idx_mid = (end - start) // 2 + start

        return idx_mid

    def get_pkt_idx_of_timestamp(self, timestamp: float) -> int:
        """takes timestamp and returns end idx of analysis window pkt_queue"""
        target_idx = self._binary_search_timestamp(timestamp, self._queue, 0, self.get_queue_size())
        if float(self._queue[target_idx].sniff_timestamp) > timestamp:
            target_idx += 1
        return target_idx
