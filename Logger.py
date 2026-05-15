import json
import logging
import os
import sys
import time

import pandas as pd
import threading

import Configuration
from datetime import datetime
from LogEntry import LogEntry

"""
Python Module - No class is used due to dependencies and instantiation. For each input file or capture session, a folder is created with the current timestamp, containing the following three logs: Monitoring, QueueStats, and Timeseries-pkt-features.

1.Monitoring.json: Logs general information and error messages – ideally, this log remains empty.
2.QueueStats.json: Logs queue statistics, formatted as a JSON array by default. Optionally, it can log in JSON Lines format for maximum performance.
3.Timeseries-pkt-features.json: Logs connection features in JSON Lines format for maximum performance.
"""


logger = logging.getLogger(__name__)
loglevel = int(Configuration.get("loglevel"))
logformat = str(Configuration.get("logformat"))
logstdout = Configuration.get("logtostdout")

# if sorted_queuestats is set to True, the queue stats will be sorted by the key before logging: useful for "compare with.." groundtruth
sorted_queuestats = bool(Configuration.get("sorted_queuestats"))


logging_cfg = {
    "encoding": "utf-8",
    "level": loglevel if loglevel is not None else logging.WARNING,
}

if logstdout:
    logging_cfg["format"] = (
        logformat if not (logformat is None or logformat == "") else "%(levelname)s [%(asctime)s] [%(threadName)s-%(thread)d] %(message)s"
    )
    logging_cfg["stream"] = sys.stdout
else:
    logging_cfg["format"] = "%(message)s"
    logging_cfg["filemode"] = "a+"
    # logging_cfg["filename"] = "logs/logfile.log"

if not os.path.isdir("logs"):
    os.mkdir("logs")

logging.basicConfig(**logging_cfg)


logger = logging.getLogger()

current_log_dir = None
closed = False # used for closing the json arrays at the end of the runtime


def init_log_dir(usr_in_capture_type, pcap_path) -> None:
    """
    Creates the log folder for the current capture session.
    Log_YYYY-MM-DD_HH-MM-SS[_live][_pcap_name][_counter]

    param usr_in_capture_type: filecaputre (pcap) or livecapture
    param pcap_path: path to the pcap file

    """
    global current_log_dir
    pcap_name = os.path.splitext(os.path.basename(pcap_path))[0]  # Remove the .pcap extension
    print(f"Init log dir for {pcap_name} \n")

    if not os.path.exists("logs"):
        os.mkdir("logs")

    timestamp = datetime.today().strftime("%Y-%m-%d_%H-%M-%S")
    counter = 0
    if usr_in_capture_type == "live":
        base_log_dir = f"logs/{timestamp}_live"
    else:
        base_log_dir = f"logs/{timestamp}_{pcap_name}"

    current_log_dir = base_log_dir
    while os.path.exists(current_log_dir):
        counter += 1
        current_log_dir = f"{base_log_dir}_{counter}"

    os.mkdir(current_log_dir)
    print(f"Log directory created: {current_log_dir}")

    with open(f"{current_log_dir}/QueueStats.json", "w") as f:
        f.write("[")
    print(f"QueueStats.json created")

    with open(f"{current_log_dir}/Monitoring.json", "w") as f:
        f.write("[")
    print(f"Monitoring.json created")

    with open(f"{current_log_dir}/Timeseries-pkt-features.json", "w") as f:
        f.write("[")
    print(f"Timeseries-pkt-features.json created \n")

    with open(f"{current_log_dir}/S1-model-features-and-results.json", "w") as f:
        f.write("[")
    print(f"S1-model-features-and-results.json created")

    # if not os.path.exists(f'{current_log_dir}/ts-features'):
    #     os.mkdir(f'{current_log_dir}/ts-features')
    # print(f"ts-features directory created \n")


def log_info_to_json(info_message: str):
    """
    Writes an info message to the Monitoring.json file.
    Call Logger.info(msg: str) -> None: to log an info message.
    e.g. missing protocols from protocolconf during QueueStats Protocol Feature calculation
    """
    log_entry = {
        "level": "INFO",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "thread_id": threading.get_ident(),
        "thread_name": threading.current_thread().name,
        "info": info_message,
    }
    log_file_path = os.path.join(current_log_dir, "Monitoring.json")
    if os.path.exists(log_file_path):
        with open(log_file_path, "r+") as file:
            content = file.read().strip()

            if content.endswith("]"):
                content = content[:-1] + ",\n"
            else:
                content += ",\n"

            file.seek(0)
            file.write(content)
            file.write(json.dumps(log_entry))
    else:
        with open(log_file_path, "w") as file:
            file.write("[\n")
            file.write(json.dumps(log_entry))

def log_warning_to_json(warning_message: str):
    """
    Writes an info message to the Monitoring.json file.
    Call Logger.info(msg: str) -> None: to log an info message.
    e.g. missing protocols from protocolconf during QueueStats Protocol Feature calculation
    """
    log_entry = {
        "level": "WARNING",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "thread_id": threading.get_ident(),
        "thread_name": threading.current_thread().name,
        "info": warning_message,
    }
    log_file_path = os.path.join(current_log_dir, "Monitoring.json")
    if os.path.exists(log_file_path):
        with open(log_file_path, "r+") as file:
            content = file.read().strip()

            if content.endswith("]"):
                content = content[:-1] + ",\n"
            else:
                content += ",\n"

            file.seek(0)
            file.write(content)
            file.write(json.dumps(log_entry))
    else:
        with open(log_file_path, "w") as file:
            file.write("[\n")
            file.write(json.dumps(log_entry))


def log_error_to_json(error_message: str):
    """
    Writes an error message to the Monitoring.json file.
    Call Logger.error(msg: str) -> None: to log an error message.

    """
    log_entry = {
        "level": "ERROR",
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "thread_id": threading.get_ident(),
        "thread_name": threading.current_thread().name,
        "error": error_message,
    }
    log_file_path = os.path.join(current_log_dir, "Monitoring.json")

    if os.path.exists(log_file_path):
        with open(log_file_path, "r+") as file:
            content = file.read().strip()

            if content.endswith("]"):
                content = content[:-1] + ",\n"
            else:
                content += ",\n"

            file.seek(0)
            file.write(content)
            file.write(json.dumps(log_entry))
    else:
        with open(log_file_path, "w") as file:
            file.write("[\n")
            file.write(json.dumps(log_entry))



def error(msg: str) -> None:
    """
    Logs an error message to the console and the Monitoring.json
    """
    #logger.error(_get_generic_message_string(msg))
    logger.error(json.dumps(msg))
    log_error_to_json(msg)


def warning(msg: str) -> None:
    """
    Not implemented yet
    """
    #logger.warning(_get_generic_message_string(msg))
    logger.warning(json.dumps(msg))
    log_warning_to_json(msg)


def info(msg: str) -> None:
    """
    Logs an info message to the console and the Monitoring.json
    """
    #logger.info(_get_generic_message_string(msg))
    logger.info(json.dumps(msg))
    log_info_to_json(msg)


def debug(msg: str) -> None:
    """
    Not implemented yet
    """
    logger.debug(_get_generic_message_string(msg))

def log_s1_model_features_and_results_to_json_append(cache_key: str, df: pd.DataFrame, model_name: str, anomaly_pred: float, ae_pred:int, ae_recon_error: float, rf_label: int, rf_score: float, priority: float = None):
    """
    Perfomant logging of S1 model features and results in JSON Lines format.
    """
    start = time.monotonic()
    log_file_path = os.path.join(current_log_dir, "S1-model-features-and-results.json")

    # Check if its a new file: size == 1 byte: then it only contains a '['
    if os.path.getsize(log_file_path) == 1:
        prefix = ""
    else:
        prefix = ","

    with open(log_file_path, "a", encoding="utf-8") as s1_json_file:
        s1_json_file.write(prefix)

        # Objekt beginnt
        s1_json_file.write('{ "cache_key": ')
        json.dump(cache_key, s1_json_file)  # sauber escapen
        s1_json_file.write(', "stats": ')

        # DataFrame als Array von Records
        df.to_json(s1_json_file, orient="records")

        # restliche Felder
        s1_json_file.write(
            f', "model_name": {json.dumps(model_name)}, '
            f'"anomaly_pred": {float(anomaly_pred)}, '
            f'"rf_label": {int(rf_label)}, '
            f'"rf_score": {float(rf_score)}, '
            f'"priority": {json.dumps(priority)}, '
            f'"ae_pred": {int(ae_pred)}, '
            f'"ae_recon_error": {float(ae_recon_error)}'
        )

        # Objekt schließen
        s1_json_file.write("}\n")

    end = time.monotonic()
    print(f"[*] Finished writing S1 model features and results log in {end - start:.2f} seconds")


def log_timeseries_features_to_json_append(df: pd.DataFrame):
    """
    Perfomant logging of timeseries features in JSON Lines format.
    Use "jq" for formatting afterwards
    """
    start = time.monotonic()

    log_file_path = os.path.join(current_log_dir, "Timeseries-pkt-features.json")
    # Check if its a new file: size == 1 byte: then it only contains a '[' and no "," is needed as a prefix
    if os.path.getsize(log_file_path) == 1:
        prefix = ""
    else:
        prefix = ","

    with open(log_file_path, "a") as ts_json_file:
        ts_json_file.write(prefix)
        df.to_json(ts_json_file, mode="w", orient="records", lines=False)
        ts_json_file.write("\n")
    end = time.monotonic()
    print(f"[*] Finished writing Timeseries feature log in {end - start:.2f} seconds")


def close_log_file():
    """Adds a ']' at the end of each log file (QueueStats, Monitoring, Timeseries-pkt-features) to close the json array
    properly."""
    global closed
    if not logstdout and not closed:
        closed = True
        queue_stats_path = os.path.join(current_log_dir, "QueueStats.json")
        monitoring_path = os.path.join(current_log_dir, "Monitoring.json")
        timeseries_path = os.path.join(current_log_dir, "Timeseries-pkt-features.json")
        s1_model_features_and_results_path = os.path.join(current_log_dir, "S1-model-features-and-results.json")

        if os.path.exists(queue_stats_path):
            with open(queue_stats_path, "a") as file:
                file.write("\n]")

        if os.path.exists(monitoring_path):
            with open(monitoring_path, "a") as file:
                file.write("\n]")

        if os.path.exists(timeseries_path):
            with open(timeseries_path, "a") as file:
                file.write("\n]")

        if os.path.exists(s1_model_features_and_results_path):
            with open(s1_model_features_and_results_path, "a") as file:
                file.write("\n]")


def _get_generic_message_string(msg: str) -> str:
    """
    Returns a string with the caller function and the given message.
    """
    return f"{logger.findCaller(stacklevel=4)[0]}:\n{msg}"


def log_queue_stats_to_json_lines(stats: dict):
    """
    Perfomant alterantive logging of queue stats in JSON Lines format.
    """
    log_dir = current_log_dir

    def convert_keys_to_str(d):
        if isinstance(d, dict):
            return {str(k): convert_keys_to_str(v) for k, v in d.items()}
        elif isinstance(d, list):
            return [convert_keys_to_str(i) for i in d]
        elif isinstance(d, tuple):
            return tuple(convert_keys_to_str(i) for i in d)
        else:
            return d

    log_data = convert_keys_to_str(stats)
    log_file_path = os.path.join(log_dir, "QueueStats.json")

    prefix = "," if os.path.getsize(log_file_path) > 1 else ""

    print("[*] Writing Timeseries feature logs...")
    with open(log_file_path, "a") as queuestats_json_file:
        queuestats_json_file.write(prefix)
        queuestats_json_file.write(json.dumps(log_data))
        queuestats_json_file.write("\n")
    print("[*] Finished writing Timeseries feature log")


def log_queue_stats_to_json(stats: dict):
    """
    Well-formatted logging of queue stats in JSON format. Not as performant as JSON Lines, but so far performance is
    not an issue. Time Measuring is included and logged to console. Use the shell/process_pcaps_in_dir.sh to save
    the console output to a file.
    """
    start = time.monotonic()
    log_dir = current_log_dir
    # sort stats["selected"] by the key

    def convert_keys_to_str(d):
        if isinstance(d, dict):
            return {str(k): convert_keys_to_str(v) for k, v in d.items()}
        elif isinstance(d, list):
            return [convert_keys_to_str(i) for i in d]
        elif isinstance(d, tuple):
            return tuple(convert_keys_to_str(i) for i in d)
        else:
            return d
    # optional sorting for easy log comparison (pycharm: right click -> compare with...)
    if sorted_queuestats:
        stats = dict(sorted(stats.items()))
    log_data = convert_keys_to_str(stats)
    log_file_path = os.path.join(log_dir, "QueueStats.json")

    if os.path.exists(log_file_path):
        with open(log_file_path, "r+") as file:
            content = file.read().strip()

            if len(content) > 1:
                # if the file is not empty, add a comma before the new entry
                file.write(",\n")
            else:
                # if the file only contains '[', add a newline
                file.write("\n")

            json.dump(log_data, file, indent=4)
    else:
        with open(log_file_path, "w") as file:
            file.write("[\n")
            json.dump(log_data, file, indent=4)

    end = time.monotonic()
    print(f"[*] Finished writing QueueStats log in {end - start:.2f} seconds")