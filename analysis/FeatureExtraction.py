import json
import operator
import os

import numpy as np
from collections import defaultdict
import pandas as pd
import pyshark.packet.consts
from pyshark.packet.packet import Packet
from scipy.stats import *
from math import sqrt

import warnings

from functools import reduce
from statistics import *

warnings.filterwarnings("ignore")
TCP_FLAGS = {
    "FIN": 0x1,
    "SYN": 0x2,
    "RST": 0x4,
    "PSH": 0x8,
    "ACK": 0x10,
    "URG": 0x20,
    "ECN": 0x40,
    "CWR": 0x80,
}


def get_dataframe_columns():
    return [
        "universal_ct_src_addresses",
        "universal_mode_src_addresses",
        "universal_ct_dst_addresses",
        "universal_mode_dst_addresses",
        "universal_ct_src_ports",
        "universal_mode_src_ports",
        "universal_ct_dst_ports",
        "universal_mode_dst_ports",
        "universal_ct_protocols",
        "universal_mode_protocols",
        "universal_ct_syn",
        "universal_ct_ack",
        "universal_ct_fin",
        "universal_ct_cwr",
        "universal_ct_psh",
        "universal_ct_urg",
        "universal_ct_ecn",
        "universal_ct_rst",
        "universal_mode_tcp_flags",
        "universal_ct_pkt_lens",
        "universal_mode_pkt_lens",
        "protocol_ct_src_addresses",
        "protocol_mode_src_addresses",
        "protocol_ct_dst_addresses",
        "protocol_mode_dst_addresses",
        "protocol_ct_src_ports",
        "protocol_mode_src_ports",
        "protocol_ct_dst_ports",
        "protocol_mode_dst_ports",
        "protocol_ct_syn",
        "protocol_ct_ack",
        "protocol_ct_fin",
        "protocol_ct_cwr",
        "protocol_ct_psh",
        "protocol_ct_urg",
        "protocol_ct_ecn",
        "protocol_ct_rst",
        "protocol_mode_tcp_flags",
        "protocol_ct_pkt_lens",
        "protocol_mode_pkt_lens",
        "host_ct_dst_addresses",
        "host_mode_dst_addresses",
        "host_ct_src_ports",
        "host_mode_src_ports",
        "host_ct_dst_ports",
        "host_mode_dst_ports",
        "host_ct_protocols",
        "host_mode_protocols",
        "host_ct_syn",
        "host_ct_ack",
        "host_ct_fin",
        "host_ct_cwr",
        "host_ct_psh",
        "host_ct_urg",
        "host_ct_ecn",
        "host_ct_rst",
        "host_mode_tcp_flags",
        "host_ct_pkt_lens",
        "host_mode_pkt_lens",
        "conn_window_start_time",
        "conn_window_end_time",
        "conn_protocol",
        "conn_src_ip",
        "conn_dst_ip",
        "conn_src_port",
        "conn_dst_port",
        "conn_connection_state",
        "conn_duration",
        "conn_packets/s",
        "conn_bytes_src",
        "conn_bytes_dst",
        "conn_src_ttl",
        "conn_dst_ttl",
        "conn_#src_pkts",
        "conn_#dst_pkts",
        "conn_src_dst_ratio",
        "conn_min_src_pkt_len",
        "conn_max_src_pkt_len",
        "conn_mean_src_pkt_len",
        "conn_stdev_src_pkt_len",
        "conn_mode_src_pkt_len",
        "conn_median_src_pkt_len",
        "conn_min_dst_pkt_len",
        "conn_max_dst_pkt_len",
        "conn_mean_dst_pkt_len",
        "conn_stdev_dst_pkt_len",
        "conn_mode_dst_pkt_len",
        "conn_median_dst_pkt_len",
        "conn_min_src_iats",
        "conn_max_src_iats",
        "conn_mean_src_iats",
        "conn_stdev_src_iats",
        "conn_median_src_iats",
        "conn_var_src_iats",
        "conn_min_dst_iats",
        "conn_max_dst_iats",
        "conn_mean_dst_iats",
        "conn_stdev_dst_iats",
        "conn_median_dst_iats",
        "conn_var_dst_iats",
        "conn_ct_src_syn",
        "conn_ct_src_ack",
        "conn_ct_src_fin",
        "conn_ct_src_cwr",
        "conn_ct_dst_syn",
        "conn_ct_dst_ack",
        "conn_ct_dst_fin",
        "conn_ct_dst_cwr",
        "conn_min_src_payload_len",
        "conn_max_src_payload_len",
        "conn_stdev_src_payload_len",
        "conn_median_src_payload_len",
        "conn_var_src_payload_len",
        "conn_mean_src_payload_len",
        "conn_1st_quartile_src_payload_len",
        "conn_3rd_quartile_src_payload_len",
        "conn_min_max_diff_src_payload_len",
        "conn_rms_src_payload_len",
        "conn_g1_skew_src_payload_len",
        "conn_G1_skew_src_payload_len",
        "conn_sk1_skew_src_payload_len",
        "conn_sk2_skew_src_payload_len",
        "conn_galton_skew_src_payload_len",
        "conn_entropy_src_payload_len",
        "conn_kurtosis_src_payload_len",
        "conn_coeff_variation_src_payload_len",
        "conn_min_dst_payload_len",
        "conn_max_dst_payload_len",
        "conn_stdev_dst_payload_len",
        "conn_median_dst_payload_len",
        "conn_var_dst_payload_len",
        "conn_mean_dst_payload_len",
        "conn_1st_quartile_dst_payload_len",
        "conn_3rd_quartile_dst_payload_len",
        "conn_min_max_diff_dst_payload_len",
        "conn_rms_dst_payload_len",
        "conn_g1_skew_dst_payload_len",
        "conn_G1_skew_dst_payload_len",
        "conn_sk1_skew_dst_payload_len",
        "conn_sk2_skew_dst_payload_len",
        "conn_galton_skew_dst_payload_len",
        "conn_entropy_dst_payload_len",
        "conn_kurtosis_dst_payload_len",
        "conn_coeff_variation_dst_payload_len",
        "conn_mean_relative_times",
        "conn_median_relative_times",
        "conn_1st_quartile_relative_times",
        "conn_3rd_quartile_relative_times",
        "conn_significant_spaces_src",
        "conn_significant_spaces_dst",
        "conn_count_of_zeros_src",
        "conn_count_of_zeros_dst",
    ]


def parse_tcp_flags(flags: int):
    return [flag for flag, code in TCP_FLAGS.items() if flags & code != 0]


# def extract_and_update_queue_stats_df(flat_queue_stats, existing_df=None, debug_export=True):
#     # Extract the time_window_key from the flat_queue_stats
#     time_window_key = list(flat_queue_stats.keys())[0].split()[0]
#
#     # Initialize a new row
#     new_row = {}
#
#     # Process general stats
#     general_stats = flat_queue_stats[time_window_key]
#     for key, val in general_stats.items():
#         if isinstance(val, dict):
#             for sub_key, sub_value in val.items():
#                 new_row[f'general_{key}_{sub_key}'] = sub_value
#         else:
#             new_row[f'general_{key}'] = val
#
#     # Process selected router stats
#     for router_id, router_stats in flat_queue_stats.items():
#         if router_id != time_window_key:
#             selected_prefix = f'selected_{router_id.split(" + ")[1]}_'
#             for key, val in router_stats.items():
#                 if isinstance(val, dict):
#                     for sub_key, sub_value in val.items():
#                         new_row[f'{selected_prefix}{key}_{sub_key}'] = sub_value
#                 else:
#                     new_row[f'{selected_prefix}{key}'] = val
#
#     # Create or update DataFrame
#     if existing_df is None:
#         df = pd.DataFrame([new_row], index=[time_window_key])
#     else:
#         if time_window_key in existing_df.index:
#             # Update existing row
#             for col, value in new_row.items():
#                 existing_df.at[time_window_key, col] = value
#             df = existing_df
#         else:
#             # Add new row
#             new_df = pd.DataFrame([new_row], index=[time_window_key])
#             df = pd.concat([existing_df, new_df])
#
#     # Sort by index (time_window_key) to ensure chronological order
#     #df = df.sort_index()
#
#     if debug_export:
#         df.to_csv('queue_stats.csv')
#
#     return df


def extract_queue_stats_to_df(flat_queue_stats, window_time_key, debug_csv=False):
    """
    Extracts the queue stats from the flat_queue_stats dictionary to a pandas DataFrame.
    Nested data types (dicts, lists) are converted to strings.
    Parameters
    ----------
    flat_queue_stats : dict
        The flat queue stats dictionary.
    window_time_key : str
        The window time key.
    debug_csv : bool
        Whether to export the DataFrame to a CSV file.

    Returns
    -------
    pd.DataFrame
        The DataFrame containing the queue stats.


    """
    # optional exclude keys from extraction
    exclude_keys = []

    df = pd.DataFrame()

    # 1. First column: window time key
    df["window_time_key"] = [window_time_key]

    # 2. General Stats
    general_stats = flat_queue_stats[window_time_key]
    for key, value in general_stats.items():
        if key not in exclude_keys:
            if isinstance(value, dict):
                df[key] = [", ".join(f"{k}: {v}" for k, v in value.items())]
            elif isinstance(value, list):
                df[key] = [", ".join(map(str, value))]
            else:
                df[key] = [value]

    # 3. Selected Router Stats
    selected_routers = [k for k in flat_queue_stats.keys() if k != window_time_key]
    for router in selected_routers:
        router_stats = flat_queue_stats[router]
        identifier = router.split(" + ")[1]
        for key, value in router_stats.items():
            column_name = f"{identifier}_{key}"
            if column_name not in exclude_keys:
                if isinstance(value, dict):
                    df[column_name] = [", ".join(f"{k}: {v}" for k, v in value.items())]
                elif isinstance(value, list):
                    df[column_name] = [", ".join(map(str, value))]
                else:
                    df[column_name] = [value]

    # 4. Return the DataFrame
    if debug_csv:
        df.to_csv(f"{window_time_key}_queue_stats_debug_output_df.csv", index=False)

    return df


def extract_queue_stats(
    general_stats: dict, selected_stats: dict, selected_router_identifier: str, window_time_key: str
):
    """

    TODO create queue stats dataframe (in prioritizer) and map it to the timeseries dataframe based on the timestamp
    Parameters
    ----------
    general_stats
    selected_stats
    selected_router_identifier
    window_time_key

    Returns
    -------
    pd.DataFrame
        DataFrame containing the queue stats
    TODO pd.DataFrame

    """

    prefix = "queuestats_"
    queue_stats_dict = {}
    exclude = [
        "shortest_queue",
        "longest_queue",
        "growth_rates",
        "growth_rates_percentage",
        "highest_priority",
        "lowest_priority",
    ]
    for key, val in general_stats.items():
        if key in exclude:
            continue
        queue_stats_dict[prefix + key] = val

    if general_stats["shortest_queue"]:
        queue_stats_dict[f"{prefix}shortest_queue"] = list(general_stats["shortest_queue"].keys())
    else:
        queue_stats_dict[f"{prefix}shortest_queue"] = None

    if general_stats["longest_queue"]:
        queue_stats_dict[f"{prefix}longest_queue"] = list(general_stats["longest_queue"].keys())
    else:
        queue_stats_dict[f"{prefix}longest_queue"] = None

    queue_stats_dict[f"{prefix}growth_rate"] = general_stats["growth_rates"].get(selected_router_identifier, 0)
    queue_stats_dict[f"{prefix}growth_rate_percentage"] = general_stats["growth_rates_percentage"].get(
        selected_router_identifier, 0
    )

    # protocol_queue_distribution_overall_percent
    # protocol_queue_distribution_l4_below_percent
    # protocol_queue_distribution_l5_plus_percent

    exclude_selected = [
        "connection_type_counts",
        "most_active_protocols",
        "local_port_counts",
        "remote_port_counts",
        "port_pair_counts",
        "most_active_local_ports",
        "most_active_remote_ports",
        "most_active_host_based_on_connections",
    ]
    for stats_name, stats_val in selected_stats.items():
        if stats_name in exclude_selected:
            continue
        queue_stats_dict[prefix + stats_name] = stats_val

    queue_stats_dict[f"{prefix}connection_type_counts"] = selected_stats["connection_type_counts"].get(
        "tcp", 0
    ) - selected_stats["connection_type_counts"].get("udp", 0)
    queue_stats_dict[f"{prefix}most_active_protocols"] = (
        list(selected_stats["most_active_protocols"].keys()) if selected_stats["most_active_protocols"] else None
    )

    queue_stats_dict[f"{prefix}local_port_counts"] = len(selected_stats["local_port_counts"])
    queue_stats_dict[f"{prefix}remote_port_counts"] = len(selected_stats["remote_port_counts"])
    queue_stats_dict[f"{prefix}port_pair_counts"] = len(selected_stats["port_pair_counts"])

    queue_stats_dict[f"{prefix}most_active_local_ports"] = (
        list(selected_stats["most_active_local_ports"].keys()) if selected_stats["most_active_local_ports"] else None
    )
    queue_stats_dict[f"{prefix}most_active_remote_ports"] = (
        list(selected_stats["most_active_remote_ports"].keys()) if selected_stats["most_active_remote_ports"] else None
    )
    queue_stats_dict[f"{prefix}most_active_host_based_on_connections"] = (
        list(selected_stats["most_active_host_based_on_connections"].keys())
        if selected_stats["most_active_host_based_on_connections"]
        else None
    )

    return queue_stats_dict


def get_connection_features(conn_packets: list[Packet], identifier: tuple, time_key: str):
    if len(conn_packets) < 1:
        return {}

    start_time, end_time = time_key.split("-")  # Time Key for Timeseries pkt features
    # protocol = str(conn_packets[0].transport_layer).lower()
    protocol = identifier[0]
    src_ip = identifier[1]
    dst_ip = identifier[2]
    src_port = identifier[3]
    dst_port = identifier[4]
    connection_state = conn_packets[-1].tcp.completeness if protocol == "tcp" else np.nan

    if protocol == "tcp":
        # print(f"{conn_packets[-1].tcp.completeness}: {connection_state}")
        pass

    duration = (
        float(conn_packets[-1].sniff_timestamp) - float(conn_packets[0].sniff_timestamp) if len(conn_packets) > 1 else 0
    )

    pps = len(conn_packets) / duration if duration != 0 else len(conn_packets)

    src_packets = list(filter(lambda p: p.ip.src == src_ip, conn_packets))
    dst_packets = list(filter(lambda p: p.ip.src == dst_ip, conn_packets))

    src_bytes = reduce(lambda acc, p: acc + len(p), src_packets, 0)
    dst_bytes = reduce(lambda acc, p: acc + len(p), dst_packets, 0)

    src_dst_ratio = len(src_packets) / len(dst_packets) if len(dst_packets) != 0 else np.nan

    src_pkt_lens = list(map(lambda p: int(p.length), src_packets))
    dst_pkt_lens = list(map(lambda p: int(p.length), dst_packets))

    src_ttl = mean(map(lambda p: int(p.ip.ttl), src_packets)) if len(src_packets) > 0 else np.nan
    dst_ttl = mean(map(lambda p: int(p.ip.ttl), dst_packets)) if len(dst_packets) > 0 else np.nan

    iats = []
    for i in range(1, len(conn_packets)):
        iats.append(float(conn_packets[i].sniff_timestamp) - float(conn_packets[i - 1].sniff_timestamp))

    src_iats = []
    for i in range(1, len(src_packets)):
        src_iats.append(float(src_packets[i].sniff_timestamp) - float(src_packets[i - 1].sniff_timestamp))

    if len(src_iats) > 1:
        stdev_src_iats = stdev(src_iats)
        significant_spaces_src = any(map(lambda x: x >= 2 * stdev_src_iats, src_iats))
        count_of_zeros_src = any(map(lambda x: x >= 1, src_iats))
    else:
        stdev_src_iats = np.nan
        significant_spaces_src = False
        count_of_zeros_src = False

    dst_iats = []
    for i in range(1, len(dst_packets)):
        dst_iats.append(float(dst_packets[i].sniff_timestamp) - float(dst_packets[i - 1].sniff_timestamp))

    if len(dst_iats) > 1:
        stdev_dst_iats = stdev(dst_iats)
        significant_spaces_dst = any(map(lambda x: x >= 2 * stdev_dst_iats, dst_iats))
        count_of_zeros_dst = any(map(lambda x: x >= 1, dst_iats))
    else:
        stdev_dst_iats = np.nan
        significant_spaces_dst = False
        count_of_zeros_dst = False

    src_flag_count = {flag: 0 for flag in TCP_FLAGS.keys()}
    dst_flag_count = {flag: 0 for flag in TCP_FLAGS.keys()}

    for packet in filter(lambda p: "TCP" in p, src_packets):
        found_flags = parse_tcp_flags(int(packet.tcp.flags, 16))
        for flag in found_flags:
            src_flag_count[flag] += 1

    for packet in filter(lambda p: "TCP" in p, dst_packets):
        found_flags = parse_tcp_flags(int(packet.tcp.flags, 16))
        for flag in found_flags:
            dst_flag_count[flag] += 1

    src_payload_lengths = list(
        map(lambda p: len(p[protocol].payload.binary_value) if hasattr(p[protocol], "payload") else 0, src_packets)
    )
    dst_payload_lengths = list(
        map(lambda p: len(p[protocol].payload.binary_value) if hasattr(p[protocol], "payload") else 0, dst_packets)
    )

    rms_src_payload = sqrt(mean(map(lambda x: x * x, src_payload_lengths))) if len(src_payload_lengths) > 0 else np.nan
    rms_dst_payload = sqrt(mean(map(lambda x: x * x, dst_payload_lengths))) if len(dst_payload_lengths) > 0 else np.nan

    mean_src_payload_lens = mean(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan
    mode_src_payload_lens = mode(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan
    median_src_payload_lens = median(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan
    stdev_src_payload_lens = stdev(src_payload_lengths) if len(src_payload_lengths) > 1 else np.nan

    pearson_sk1_skew_src_payload_lens = (
        (mean_src_payload_lens - mode_src_payload_lens) / stdev_src_payload_lens
        if stdev_src_payload_lens != 0
        else np.nan
    )
    pearson_sk2_skew_src_payload_lens = (
        (3 * (mean_src_payload_lens - median_src_payload_lens) / stdev_src_payload_lens)
        if stdev_src_payload_lens != 0
        else np.nan
    )

    src_payload_quartiles = quantiles(src_payload_lengths, n=4) if len(src_payload_lengths) > 2 else [0, 0, 0]
    dst_payload_quartiles = quantiles(dst_payload_lengths, n=4) if len(dst_payload_lengths) > 2 else [0, 0, 0]

    galton_skew_src_payload_lens = (
        (src_payload_quartiles[2] + src_payload_quartiles[0] - 2 * src_payload_quartiles[1])
        / (src_payload_quartiles[2] - src_payload_quartiles[0])
        if len(src_payload_lengths) > 2 and src_payload_quartiles[0] != src_payload_quartiles[2]
        else np.nan
    )

    galton_skew_dst_payload_lens = (
        (dst_payload_quartiles[2] + dst_payload_quartiles[0] - 2 * dst_payload_quartiles[1])
        / (dst_payload_quartiles[2] - dst_payload_quartiles[0])
        if len(dst_payload_lengths) > 2 and dst_payload_quartiles[0] != dst_payload_quartiles[2]
        else np.nan
    )

    entropy_src_payload_lens = entropy(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan
    kurtosis_src_payload_lens = kurtosis(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan

    mean_dst_payload_lens = mean(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan
    mode_dst_payload_lens = mode(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan
    median_dst_payload_lens = median(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan
    stdev_dst_payload_lens = stdev(dst_payload_lengths) if len(dst_payload_lengths) > 1 else np.nan

    pearson_sk1_skew_dst_payload_lens = (
        (mean_dst_payload_lens - mode_dst_payload_lens) / stdev_dst_payload_lens
        if stdev_dst_payload_lens != 0
        else np.nan
    )
    pearson_sk2_skew_dst_payload_lens = (
        (3 * (mean_dst_payload_lens - median_dst_payload_lens) / stdev_dst_payload_lens)
        if stdev_dst_payload_lens != 0
        else np.nan
    )

    entropy_dst_payload_lens = entropy(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan
    kurtosis_dst_payload_lens = kurtosis(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan

    coeff_variation_src_payload_lens = (
        stdev_src_payload_lens / mean_src_payload_lens if mean_src_payload_lens != 0 else np.nan
    )
    coeff_variation_dst_payload_lens = (
        stdev_dst_payload_lens / mean_dst_payload_lens if mean_dst_payload_lens != 0 else np.nan
    )

    first_ts = float(conn_packets[0].sniff_timestamp)
    relative_times = list(map(lambda p: float(p.sniff_timestamp) - first_ts, conn_packets))
    quartiles_relative_times = quantiles(relative_times, n=4) if len(relative_times) > 1 else [0, 0, 0]

    return {
        "conn_window_start_time": start_time,
        "conn_window_end_time": end_time,
        "conn_protocol": protocol,
        "conn_src_ip": src_ip,
        "conn_dst_ip": dst_ip,
        "conn_src_port": src_port,
        "conn_dst_port": dst_port,
        "conn_connection_state": connection_state,
        "conn_duration": duration,
        "conn_packets/s": pps,
        "conn_bytes_src": src_bytes,
        "conn_bytes_dst": dst_bytes,
        "conn_src_ttl": src_ttl,
        "conn_dst_ttl": dst_ttl,
        "conn_#src_pkts": len(src_packets),
        "conn_#dst_pkts": len(dst_packets),
        "conn_src_dst_ratio": src_dst_ratio,
        "conn_min_src_pkt_len": min(src_pkt_lens) if len(src_pkt_lens) > 0 else np.nan,
        "conn_max_src_pkt_len": max(src_pkt_lens) if len(src_pkt_lens) > 0 else np.nan,
        "conn_mean_src_pkt_len": mean(src_pkt_lens) if len(src_pkt_lens) > 0 else np.nan,
        "conn_stdev_src_pkt_len": stdev(src_pkt_lens) if len(src_pkt_lens) > 1 else np.nan,
        "conn_mode_src_pkt_len": mode(src_pkt_lens) if len(src_pkt_lens) > 0 else np.nan,
        "conn_median_src_pkt_len": median(src_pkt_lens) if len(src_pkt_lens) > 0 else np.nan,
        "conn_min_dst_pkt_len": min(dst_pkt_lens) if len(dst_pkt_lens) > 0 else np.nan,
        "conn_max_dst_pkt_len": max(dst_pkt_lens) if len(dst_pkt_lens) > 0 else np.nan,
        "conn_mean_dst_pkt_len": mean(dst_pkt_lens) if len(dst_pkt_lens) > 0 else np.nan,
        "conn_stdev_dst_pkt_len": stdev(dst_pkt_lens) if len(dst_pkt_lens) > 1 else np.nan,
        "conn_mode_dst_pkt_len": mode(dst_pkt_lens) if len(dst_pkt_lens) > 0 else np.nan,
        "conn_median_dst_pkt_len": median(dst_pkt_lens) if len(dst_pkt_lens) > 0 else np.nan,
        "conn_min_src_iats": min(src_iats) if len(src_iats) > 0 else np.nan,
        "conn_max_src_iats": max(src_iats) if len(src_iats) > 0 else np.nan,
        "conn_mean_src_iats": mean(src_iats) if len(src_iats) > 0 else np.nan,
        "conn_stdev_src_iats": stdev(src_iats) if len(src_iats) > 1 else np.nan,
        "conn_median_src_iats": median(src_iats) if len(src_iats) > 0 else np.nan,
        "conn_var_src_iats": variance(src_iats) if len(src_iats) > 1 else np.nan,
        "conn_min_dst_iats": min(dst_iats) if len(dst_iats) > 0 else np.nan,
        "conn_max_dst_iats": max(dst_iats) if len(dst_iats) > 0 else np.nan,
        "conn_mean_dst_iats": mean(dst_iats) if len(dst_iats) > 0 else np.nan,
        "conn_stdev_dst_iats": stdev(dst_iats) if len(dst_iats) > 1 else np.nan,
        "conn_median_dst_iats": median(dst_iats) if len(dst_iats) > 0 else np.nan,
        "conn_var_dst_iats": variance(dst_iats) if len(dst_iats) > 1 else np.nan,
        "conn_ct_src_syn": src_flag_count["SYN"],
        "conn_ct_src_ack": src_flag_count["ACK"],
        "conn_ct_src_fin": src_flag_count["FIN"],
        "conn_ct_src_cwr": src_flag_count["CWR"],
        "conn_ct_dst_syn": dst_flag_count["SYN"],
        "conn_ct_dst_ack": dst_flag_count["ACK"],
        "conn_ct_dst_fin": dst_flag_count["FIN"],
        "conn_ct_dst_cwr": dst_flag_count["CWR"],
        "conn_min_src_payload_len": min(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan,
        "conn_max_src_payload_len": max(src_payload_lengths) if len(src_payload_lengths) > 0 else np.nan,
        "conn_stdev_src_payload_len": stdev_src_payload_lens,
        "conn_median_src_payload_len": median_src_payload_lens,
        "conn_var_src_payload_len": variance(src_payload_lengths) if len(src_payload_lengths) > 1 else np.nan,
        "conn_mean_src_payload_len": mean_src_payload_lens,
        "conn_1st_quartile_src_payload_len": src_payload_quartiles[0],
        "conn_3rd_quartile_src_payload_len": src_payload_quartiles[2],
        "conn_min_max_diff_src_payload_len": (
            max(src_payload_lengths) - min(src_payload_lengths) if len(src_payload_lengths) > 1 else np.nan
        ),
        "conn_rms_src_payload_len": rms_src_payload,
        "conn_g1_skew_src_payload_len": skew(np.array(src_payload_lengths)) if len(src_payload_lengths) > 1 else np.nan,
        "conn_G1_skew_src_payload_len": (
            skew(np.array(src_payload_lengths), bias=False) if len(src_payload_lengths) > 1 else np.nan
        ),
        "conn_sk1_skew_src_payload_len": pearson_sk1_skew_src_payload_lens,
        "conn_sk2_skew_src_payload_len": pearson_sk2_skew_src_payload_lens,
        "conn_galton_skew_src_payload_len": galton_skew_src_payload_lens,
        "conn_entropy_src_payload_len": entropy_src_payload_lens,
        "conn_kurtosis_src_payload_len": kurtosis_src_payload_lens,
        "conn_coeff_variation_src_payload_len": coeff_variation_src_payload_lens,
        "conn_min_dst_payload_len": min(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan,
        "conn_max_dst_payload_len": max(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan,
        "conn_stdev_dst_payload_len": stdev_dst_payload_lens,
        "conn_median_dst_payload_len": median_dst_payload_lens,
        "conn_var_dst_payload_len": variance(dst_payload_lengths) if len(dst_payload_lengths) > 1 else np.nan,
        "conn_mean_dst_payload_len": mean_dst_payload_lens,
        "conn_1st_quartile_dst_payload_len": dst_payload_quartiles[0],
        "conn_3rd_quartile_dst_payload_len": dst_payload_quartiles[2],
        "conn_min_max_diff_dst_payload_len": (
            min(dst_payload_lengths) - max(dst_payload_lengths) if len(dst_payload_lengths) > 0 else np.nan
        ),
        "conn_rms_dst_payload_len": rms_dst_payload,
        "conn_g1_skew_dst_payload_len": skew(np.array(dst_payload_lengths)) if len(dst_payload_lengths) > 1 else np.nan,
        "conn_G1_skew_dst_payload_len": (
            skew(np.array(dst_payload_lengths), bias=False) if len(dst_payload_lengths) > 1 else np.nan
        ),
        "conn_sk1_skew_dst_payload_len": pearson_sk1_skew_dst_payload_lens,
        "conn_sk2_skew_dst_payload_len": pearson_sk2_skew_dst_payload_lens,
        "conn_galton_skew_dst_payload_len": galton_skew_dst_payload_lens,
        "conn_entropy_dst_payload_len": entropy_dst_payload_lens,
        "conn_kurtosis_dst_payload_len": kurtosis_dst_payload_lens,
        "conn_coeff_variation_dst_payload_len": coeff_variation_dst_payload_lens,
        "conn_mean_relative_times": mean(relative_times),
        "conn_median_relative_times": median(relative_times),
        "conn_1st_quartile_relative_times": quartiles_relative_times[0],
        "conn_3rd_quartile_relative_times": quartiles_relative_times[2],
        "conn_significant_spaces_src": significant_spaces_src,
        "conn_significant_spaces_dst": significant_spaces_dst,
        "conn_count_of_zeros_src": count_of_zeros_src,
        "conn_count_of_zeros_dst": count_of_zeros_dst,
    }


def get_host_features(host_packets: list[Packet]):

    dst_addresses = []
    src_ports = []
    dst_ports = []
    flag_count = {flag: 0 for flag in TCP_FLAGS.keys()}
    for p in host_packets:
        if "IP" in p:
            dst_addresses.append(p.ip.dst)

        if p.transport_layer in pyshark.packet.consts.TRANSPORT_LAYERS:
            src_ports.append(p[p.transport_layer].srcPort)
            dst_ports.append(p[p.transport_layer].dstPort)

            if "TCP" in p:
                found_flags = parse_tcp_flags(int(p.tcp.flags, 16))
                for flag in found_flags:
                    flag_count[flag] += 1

    dist_dst_addresses = set(dst_addresses)
    dist_src_ports = set(src_ports)
    dist_dst_ports = set(dst_ports)

    below_layer_4 = ["eth", "ip"]
    protocols = list(
        filter(
            lambda l: l not in below_layer_4,
            reduce(
                operator.iconcat,
                list(map(lambda p: (map(lambda l: str(l.layer_name).lower(), p.layers)), host_packets)),
                [],
            ),
        )
    )
    dist_protocols = {*protocols}

    pkt_lens = list(map(lambda p: int(p.length), host_packets))

    return {
        "host_ct_dst_addresses": len(dist_dst_addresses),
        "host_mode_dst_addresses": mode(dst_addresses) if len(dst_addresses) > 0 else np.nan,
        "host_ct_src_ports": len(dist_src_ports),
        "host_mode_src_ports": mode(src_ports) if len(src_ports) > 0 else np.nan,
        "host_ct_dst_ports": len(dist_dst_ports),
        "host_mode_dst_ports": mode(dst_ports) if len(dst_ports) > 0 else np.nan,
        "host_ct_protocols": len(dist_protocols),
        "host_mode_protocols": mode(protocols) if len(protocols) > 0 else "",
        "host_ct_syn": flag_count["SYN"],
        "host_ct_ack": flag_count["ACK"],
        "host_ct_fin": flag_count["FIN"],
        "host_ct_cwr": flag_count["CWR"],
        "host_ct_psh": flag_count["PSH"],
        "host_ct_urg": flag_count["URG"],
        "host_ct_ecn": flag_count["ECN"],
        "host_ct_rst": flag_count["RST"],
        "host_mode_tcp_flags": max(flag_count, key=flag_count.get),
        "host_ct_pkt_lens": len({*pkt_lens}),
        "host_mode_pkt_lens": mode(pkt_lens) if len(pkt_lens) > 0 else np.nan,
    }


def get_protocol_features(protocol_packets: list[Packet]) -> dict:

    src_addresses = []
    dst_addresses = []
    src_ports = []
    dst_ports = []
    flag_count = {flag: 0 for flag in TCP_FLAGS.keys()}
    for p in protocol_packets:
        if "IP" in p:
            src_addresses.append(p.ip.src)
            dst_addresses.append(p.ip.dst)

        if p.transport_layer in pyshark.packet.consts.TRANSPORT_LAYERS:
            src_ports.append(p[p.transport_layer].srcPort)
            dst_ports.append(p[p.transport_layer].dstPort)

            if "TCP" in p:
                found_flags = parse_tcp_flags(int(p.tcp.flags, 16))
                for flag in found_flags:
                    flag_count[flag] += 1

    dist_src_addresses = set(src_addresses)
    dist_dst_addresses = set(dst_addresses)
    dist_src_ports = set(src_ports)
    dist_dst_ports = set(dst_ports)
    pkt_lens = list(map(lambda p: int(p.length), protocol_packets))

    return {
        "protocol_ct_src_addresses": len(dist_src_addresses),
        "protocol_mode_src_addresses": mode(src_addresses) if len(src_addresses) > 0 else np.nan,
        "protocol_ct_dst_addresses": len(dist_dst_addresses),
        "protocol_mode_dst_addresses": mode(dst_addresses) if len(dst_addresses) > 0 else np.nan,
        "protocol_ct_src_ports": len(dist_src_ports),
        "protocol_mode_src_ports": mode(src_ports) if len(src_ports) > 0 else np.nan,
        "protocol_ct_dst_ports": len(dist_dst_ports),
        "protocol_mode_dst_ports": mode(dst_ports) if len(dst_ports) > 0 else np.nan,
        "protocol_ct_syn": flag_count["SYN"],
        "protocol_ct_ack": flag_count["ACK"],
        "protocol_ct_fin": flag_count["FIN"],
        "protocol_ct_cwr": flag_count["CWR"],
        "protocol_ct_psh": flag_count["PSH"],
        "protocol_ct_urg": flag_count["URG"],
        "protocol_ct_ecn": flag_count["ECN"],
        "protocol_ct_rst": flag_count["RST"],
        "protocol_mode_tcp_flags": max(flag_count, key=flag_count.get),
        "protocol_ct_pkt_lens": len({*pkt_lens}),
        "protocol_mode_pkt_lens": mode(pkt_lens) if len(pkt_lens) > 0 else np.nan,
    }


def get_universal_features(universal_packets: list[Packet]) -> dict:

    src_addresses = []
    dst_addresses = []
    src_ports = []
    dst_ports = []
    flag_count = {flag: 0 for flag in TCP_FLAGS.keys()}
    for p in universal_packets:
        if "IP" in p:
            src_addresses.append(p.ip.src)
            dst_addresses.append(p.ip.dst)

        if p.transport_layer in pyshark.packet.consts.TRANSPORT_LAYERS:
            src_ports.append(p[p.transport_layer].srcPort)
            dst_ports.append(p[p.transport_layer].dstPort)

            if "TCP" in p:
                found_flags = parse_tcp_flags(int(p.tcp.flags, 16))
                for flag in found_flags:
                    flag_count[flag] += 1

    dist_src_addresses = set(src_addresses)
    dist_dst_addresses = set(dst_addresses)
    dist_src_ports = set(src_ports)
    dist_dst_ports = set(dst_ports)

    below_layer_4 = ["eth", "ip"]
    protocols = list(
        filter(
            lambda l: l not in below_layer_4,
            reduce(
                operator.iconcat,
                list(map(lambda p: (map(lambda l: str(l.layer_name).lower(), p.layers)), universal_packets)),
                [],
            ),
        )
    )
    dist_protocols = {*protocols}

    pkt_lens = list(map(lambda p: int(p.length), universal_packets))

    return {
        "universal_ct_src_addresses": len(dist_src_addresses),
        "universal_mode_src_addresses": mode(src_addresses) if len(src_addresses) > 0 else np.nan,
        "universal_ct_dst_addresses": len(dist_dst_addresses),
        "universal_mode_dst_addresses": mode(dst_addresses) if len(dst_addresses) > 0 else np.nan,
        "universal_ct_src_ports": len(dist_src_ports),
        "universal_mode_src_ports": mode(src_ports) if len(src_ports) > 0 else np.nan,
        "universal_ct_dst_ports": len(dist_dst_ports),
        "universal_mode_dst_ports": mode(dst_ports) if len(dst_ports) > 0 else np.nan,
        "universal_ct_protocols": len(dist_protocols),
        "universal_mode_protocols": mode(protocols) if len(protocols) > 0 else "",
        "universal_ct_syn": flag_count["SYN"],
        "universal_ct_ack": flag_count["ACK"],
        "universal_ct_fin": flag_count["FIN"],
        "universal_ct_cwr": flag_count["CWR"],
        "universal_ct_psh": flag_count["PSH"],
        "universal_ct_urg": flag_count["URG"],
        "universal_ct_ecn": flag_count["ECN"],
        "universal_ct_rst": flag_count["RST"],
        "universal_mode_tcp_flags": max(flag_count, key=flag_count.get),
        "universal_ct_pkt_lens": len({*pkt_lens}),
        "universal_mode_pkt_lens": mode(pkt_lens) if len(pkt_lens) > 0 else np.nan,
    }
