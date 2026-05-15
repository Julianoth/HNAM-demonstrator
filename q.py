import json
import os
import re
import signal
import sys
import traceback
import time
from os import path
from threading import Event, current_thread

import pandas as pd
from pyshark import FileCapture, LiveCapture
from pyshark.packet.packet import Packet

import Configuration
import Logger
from analysis import FeatureExtraction
from pcap_import_real_time.TimeDeltas import TimeDeltas
from QueueHandler import QueueHandler
from utils.ThreadHandler import ThreadHandler

# for profiling
import cProfile
import pstats
from datetime import datetime


time_deltas: list[float] = []
process_in_real_time = False
packet_delay_event = Event()
# packet_count = 0
has_started = False

def sigint_handler(sig, frame):
    Logger.close_log_file()
    sys.exit()


signal.signal(signal.SIGINT, sigint_handler)


def check_config_vars():
    check_min_packet_count()
    check_window_sizes()


def check_min_packet_count():
    try:
        min_packet_count = int(Configuration.get("min_packet_count"))
        assert min_packet_count > 1, '"min_packet_count" must be greater than 1'
    except AssertionError as ae:
        Logger.error(f"An AssertionError (min packet count) occurred in the main program: {traceback.format_exc()}")
        raise ae


def check_window_sizes():
    total_window_size = int(Configuration.get("total_window_in_seconds"))
    analysis_window_size = int(Configuration.get("analysis_window_in_seconds"))
    analysis_window_shift = int(Configuration.get("analysis_window_shift_in_seconds"))

    try:
        assert total_window_size - analysis_window_size >= 0, "Analysis window size too large"
        assert (total_window_size - analysis_window_size) % analysis_window_shift == 0, "Window sizes do not match!"
    except AssertionError as assertion_error:
        Logger.info(f"Shift size does not match window size.")
        possible_shifts = [
            shift
            for shift in range(1, total_window_size + 1)
            if (total_window_size - analysis_window_size) % shift == 0
        ]
        Logger.info(f"Possible Shifts: {possible_shifts}")
        raise assertion_error


def validate_ip_address_range(ip_range: str) -> bool:
    """
    Validates whether the given IP address range is in the correct format.

    Args:
        ip_range (str): The IP address range to validate.

    Returns:
        bool: True if the IP address range is valid, False otherwise.
    """
    pattern = re.compile(
        r"^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\."
        r"(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\/"
        r"(3[0-2]|[12]?[0-9])$"
    )
    return bool(pattern.match(ip_range))


def usr_input(arguments):
    """
    Processes user input for the paths of input and output files.

    Args:
        arguments (list): A list of command-line arguments.

    Returns:
        capture type, input source and ipAddressRange

    Raises:
        SystemExit: The program exits if invalid arguments are provided.
    """
    if len(arguments) < 4:
        print("User input error: insufficient arguments")
        print(
            "Use: --live interfaceName --ip internalIpAddressRange or --pcap (or --pcapng) pathToInputFile --ip "
            "internalIpAddressRange (only for packet capture --realtime True) --ts [True|False] "
        )
        sys.exit(1)

    capture_type = None
    input_source = None
    ipaddr = None
    real_time = False
    ts = False

    if arguments[1] == "--live" and arguments[3] == "--ip" and arguments[5] == "--ts":
        if len(arguments) == 7 and validate_ip_address_range(arguments[4]):
            capture_type, input_source, ipaddr, ts = "live", arguments[2], arguments[4], arguments[6]
            print(f"\nUsr-input: {arguments[1]} interface: {arguments[2]} ip: {arguments[4]} ts: {arguments[6]}\n")
        else:
            print("User input error: invalid live capture parameters")
            print("Use: --live interfaceName --ip internalIpAddressRange (e.g. 192.168.1.1/24) --ts [True|False]")
            sys.exit(1)
    elif arguments[1] in ["--pcap", "--pcapng"] and arguments[3] == "--ip" and arguments[5] == "--realtime" and arguments[7] == "--ts":
        if os.path.isfile(arguments[2]) and validate_ip_address_range(arguments[4]) and arguments[8] in ["True", "False"]:
            capture_type, input_source, ipaddr, ts = "file", arguments[2], arguments[4], arguments[8]
            print(f"\nUsr-input: --pcap: {arguments[1]} --ip: {arguments[4]} --realtime {arguments[6]} --ts: {arguments[8]}\n")
            if arguments[6] == "True":
                global process_in_real_time
                process_in_real_time = True
        else:
            print("User input error: invalid packet capture parameters")
            print(
                "Use: --pcap (--pcapng) pathToInputFile --ip internalIpAddressRange (e.g. 192.168.1.1/24) --realtime [True|False] --ts [True|False]"
            )
            sys.exit(1)
    else:
        print("User input error: insufficient arguments")
        sys.exit(1)

    return capture_type, input_source, ipaddr, real_time, ts


def packet_callback(packet: Packet):
    """Pyshark capture() callback"""
    global time_deltas, process_in_real_time, packet_delay_event, has_started #,  packet_count

    # Sleeping for the time delta of the packet
    if process_in_real_time and len(time_deltas) > 0:
        sleep_time = time_deltas.pop()
        if sleep_time > 0:
            packet_delay_event.wait(sleep_time)

    # packet_count += 1
    #
    # # Print packet count == 1k
    # if packet_count % 1000 == 0:
    #     print(f" - packet count: {packet_count}")

    # Handle packet for analysis
    queue_handler.handle_packet(packet)

    # if packet_count == 1:
    if not has_started:
        # Check if the first packet has arrived
        has_started = True
        # set event flag to true to start the analyze loop in prioritizer
        thread_handler.event_call(float(packet.sniff_timestamp))

def delete_time_delta_json(file_to_delete):
    if os.path.isdir("./pcap_import_real_time/data/"):
    # Delete old delta file
        if os.path.exists(file_to_delete):
            os.remove(file_to_delete)
            Logger.info(f"Old time delta json deleted: {file_to_delete}")
        else:
            Logger.info(f"No time delta json for {file_to_delete} in buffer")


if __name__ == "__main__":
    """
    Manages threads for packet capturing and analysis
    """

    # Start Profiler
    profiler = cProfile.Profile()
    profiler.enable()
    # --------------------------------------------

    try:
        check_config_vars()
        usr_in_capture_type, usr_in_input_source, usr_in_ipAddr, real_time, ts = usr_input(sys.argv)
        Logger.init_log_dir(usr_in_capture_type, usr_in_input_source)

        update_config_param = {
            "internal_network_address": usr_in_ipAddr,
            "ts_capture": ts
        }

        Logger.info(f"Update Configuration with: {update_config_param}")
        Configuration.update_configuration(update_config_param)

        # Handler und Prioritizer initialisieren
        threads = []
        queue_handler = QueueHandler()
        thread_handler = ThreadHandler(queue_handler=queue_handler)
        thread_prioritizer = thread_handler.start_prioritizer_thread()
        threads.append(thread_prioritizer)
        thread_queuestats = thread_handler.start_queue_stats_thread()
        threads.append(thread_queuestats)

        # Start packet capturing
        delta_calculator = TimeDeltas()

        if usr_in_capture_type == "live":
            # Update Configuration
            update_config_param = {"live_capture": True}
            Logger.info(f"Update Configuration with: {update_config_param}")
            Configuration.update_configuration(update_config_param)

            capture = LiveCapture(interface=usr_in_input_source)
            capture.apply_on_packets(callback=packet_callback)

        elif usr_in_capture_type == "file":
            # Update Configuration
            update_config_param = {"live_capture": False}
            Logger.info(f"Update Configuration with: {update_config_param} \n")
            Configuration.update_configuration(update_config_param)

            # Calculate Deltas
            path_to_time_deltas = "./pcap_import_real_time/data/"
            Logger.info(f"Process in real time: {process_in_real_time}")
            if process_in_real_time:
                Logger.info(f"Path: {usr_in_input_source.split('/')[-1]}")

                # Delete time deltas of curren input
                # can be replaced if time delta should not be calculated again every time
                delete_time_delta_json(f"{path_to_time_deltas}{usr_in_input_source.split('/')[-1]}_deltas.json")

                # Check if time delta is already caculated
                if not path.isfile(f"{path_to_time_deltas}{usr_in_input_source.split('/')[-1]}_deltas.json"):
                    # Check if time deltas are already calculated if not calculate them
                    Logger.info("Starting time delta calculation...")
                    if delta_calculator.calculate_time_deltas(usr_in_input_source):
                        Logger.info("Time delta calculation completed.")
                    else:
                        Logger.info("Time delta calculation failed.")
                        sys.exit(1)

                    time.sleep(5)

                with open(f"{path_to_time_deltas}{usr_in_input_source.split('/')[-1]}_deltas.json") as deltas_file:
                    Logger.info(
                        f"Reading time deltas from {path_to_time_deltas}{usr_in_input_source.split('/')[-1]}_deltas.json"
                    )
                    json_array = json.loads(deltas_file.readline())
                    time_deltas = list(map(lambda x: float(x), json_array))
                    # reverse time_deltas because pop() takes from the end
                    time_deltas.reverse()
                    Logger.info(f"Loaded time deltas - len: {len(time_deltas)} \n")
                    queue_handler.pcap_pkt_count = len(time_deltas)

            capture = FileCapture(input_file=usr_in_input_source)
            capture.apply_on_packets(callback=packet_callback)

        else:
            Logger.warning("No capture type selected")
            sys.exit(1)

    except Exception as e:
        Logger.error(f"An error occurred in the main program: {traceback.format_exc()}")

    # --------------------------------------------
    # Wait for all threads to complete
    for thread in threads:
        thread.join()
    
    Logger.info("<<<<<<<<<<<>>>>>>>>>>>>")
    Logger.info("All threads completed")
    Logger.info("<<<<<<<<<<<>>>>>>>>>>>>")
    # Stop Profiler
    profiler.disable()
    profiler_stats = pstats.Stats(profiler).sort_stats("cumulative")

    directory = "profiler"
    if not os.path.exists(directory):
        os.makedirs(directory)
    timestamp = datetime.today().strftime("%Y-%m-%d_%H-%M-%S")
    path = f"profiler/profiler_stats_{timestamp}.prof"
    Logger.info(f"Saving profiler stats... to {path}")
    profiler_stats.dump_stats(path)
