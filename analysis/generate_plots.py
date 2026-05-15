import os

import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd

def conn_state():
    lp = sns.scatterplot(x=x_axis, y=df["conn_connection_state"], size=1, alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Verbindungsstatus")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/connection_state.png", dpi=300)
    plt.clf()

def conn_dur():
    lp = sns.scatterplot(x=x_axis, y=df["conn_duration"], size=1, alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Dauer der Verbindung [s]")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/duration.png", dpi=300)
    plt.clf()

def pps():
    lp = sns.scatterplot(x=x_axis, y=df["conn_packets/s"], size=1, alpha=.5, legend=False)
    lp.set_yscale("log")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Pakete pro Sekunde")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/packetss.png", dpi=300)
    plt.clf()

def bytes():
    sns.scatterplot(x=x_axis, y=df["conn_bytes_src"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_bytes_dst"], size=1,
                         alpha=.5, legend=False)
    lp.set_yscale("log")
    plt.xlabel("Zeit [s]")
    plt.ylabel("übertragene Bytes")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/bytes.png", dpi=300)
    plt.clf()

def ttl():
    sns.scatterplot(x=x_axis, y=df["conn_src_ttl"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_dst_ttl"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("TTL-Werte")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/ttl.png", dpi=300)
    plt.clf()

def pkt_cnt():
    sns.scatterplot(x=x_axis, y=df["conn_#src_pkts"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_#dst_pkts"], size=1,
                         alpha=.5, legend=False)
    lp.set_yscale("log")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Pakete")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/pkt_count.png", dpi=300)
    plt.clf()

def ratio():
    lp = sns.scatterplot(x=x_axis, y=df["conn_src_dst_ratio"], size=1, alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Verhältnis der Paketanzahl")
    lp.set_yscale('log')
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/src_dst_ratio.png", dpi=300)
    plt.clf()

def mean_pkt_len():
    sns.scatterplot(x=x_axis, y=df["conn_mean_src_pkt_len"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_mean_dst_pkt_len"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Durchschnittliche Paketlängen")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/mean_pkt_lens.png", dpi=300)
    plt.clf()

def iats():
    sns.scatterplot(x=x_axis, y=df["conn_mean_src_iats"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_mean_dst_iats"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Durchschnittliche Interarrival-Time [s]")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/mean_iats.png", dpi=300)
    plt.clf()

def flag_cnt():
    lp = sns.scatterplot(x=x_axis, y=df["conn_ct_src_ack"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der gesetzten SYN-Flags")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/ct_syn.png", dpi=300)
    plt.clf()

def payload_len():
    sns.scatterplot(x=x_axis, y=df["conn_mean_src_payload_len"], size=1, alpha=.5, legend=False)
    lp = sns.scatterplot(x=x_axis, y=df["conn_mean_dst_payload_len"], size=1,
                         alpha=.5, legend=False)
    lp.set_yscale("log")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Länge der Nutzdaten")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/payload_len.png", dpi=300)
    plt.clf()

def sig_spaces():
    sns.lineplot(x=x_axis, y=df["conn_significant_spaces_src"], size=1, alpha=.5, legend=False)
    lp = sns.lineplot(x=x_axis, y=df["conn_significant_spaces_dst"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Vorhandene Lücken (über 2σ)")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/significant_spaces.png", dpi=300)
    plt.clf()

def cnt_zeros():
    sns.lineplot(x=x_axis, y=df["conn_count_of_zeros_src"], size=1, alpha=.5, legend=False)
    lp = sns.lineplot(x=x_axis, y=df["conn_count_of_zeros_dst"], size=1,
                         alpha=.5, legend=False)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Vorhandene Lücken >= 1s")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/count_of_zeros.png", dpi=300)
    plt.clf()


def src_ports():
    sns.lineplot(x=x_axis, y=df["host_ct_src_ports"], label="Host-Queue")
    sns.lineplot(x=x_axis, y=df["protocol_ct_src_ports"], label="Protokoll-Queue")
    lp = sns.lineplot(x=x_axis, y=df["universal_ct_src_ports"], label="universal-Queue")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Quell-Ports")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/src_ports.png", dpi=300)
    plt.clf()

def dst_ports():
    sns.lineplot(x=x_axis, y=df["host_ct_dst_ports"], label="Host-Queue")
    sns.lineplot(x=x_axis, y=df["protocol_ct_dst_ports"], label="Protokoll-Queue")
    lp = sns.lineplot(x=x_axis, y=df["universal_ct_dst_ports"], label="universal-Queue")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Ziel-Ports")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/dst_ports.png", dpi=300)
    plt.clf()

def src_addresses():
    sns.lineplot(x=x_axis, y=df["host_ct_src_addresses"], label="Host-Queue")
    sns.lineplot(x=x_axis, y=df["protocol_ct_src_addresses"], label="Protokoll-Queue")
    lp = sns.lineplot(x=x_axis, y=df["universal_ct_src_addresses"], label="universal-Queue")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Quell-Adressen")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/dst_addresses.png", dpi=300)
    plt.clf()
def dst_addresses():
    sns.lineplot(x=x_axis, y=df["host_ct_dst_addresses"], label="Host-Queue")
    sns.lineplot(x=x_axis, y=df["protocol_ct_dst_addresses"], label="Protokoll-Queue")
    lp = sns.lineplot(x=x_axis, y=df["universal_ct_dst_addresses"], label="universal-Queue")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Ziel-Adressen")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/dst_addresses.png", dpi=300)
    plt.clf()

def pkt_lens():

    sns.lineplot(x=x_axis, y=df["host_ct_pkt_lens"], label="Host-Queue")
    sns.lineplot(x=x_axis, y=df["protocol_ct_pkt_lens"], label="Protokoll-Queue")
    lp = sns.lineplot(x=x_axis, y=df["universal_ct_pkt_lens"], label="universal-Queue")
    plt.xlabel("Zeit [s]")
    plt.ylabel("Anzahl der Paket-Längen")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/pkt_lens.png", dpi=300)
    plt.clf()

def mode_tcp_flags():
    sns.scatterplot(x=x_axis, y=df["host_mode_tcp_flags"], label="Host-Queue", alpha=0.3)
    sns.scatterplot(x=x_axis, y=df["protocol_mode_tcp_flags"], label="Protokoll-Queue", alpha=0.3)
    lp = sns.scatterplot(x=x_axis, y=df["universal_mode_tcp_flags"], label="universal-Queue", alpha=0.3)
    plt.xlabel("Zeit [s]")
    plt.ylabel("Modus der gesetzten TCP-Flags")
    lp.get_figure().savefig(f"./generated_plots/{target_folder}/queue/mode_tcp_flags.png", dpi=300)
    plt.clf()

for file in os.listdir("./data/process"):
    ton_type = file.split("_")[1]
    print(ton_type)
    target_folder = f"ton_{ton_type}"
    if not os.path.isdir(f"./generated_plots/{target_folder}"):
        os.makedirs(f"./generated_plots/{target_folder}")
    if not os.path.isdir(f"./generated_plots/{target_folder}/queue"):
        os.makedirs(f"./generated_plots/{target_folder}/queue")


    df = pd.read_csv(f"./data/process/{file}", low_memory=False)

    first_start_time = df["conn_window_start_time"][0]
    df["conn_window_start_time"] = df["conn_window_start_time"].apply(lambda x: x - first_start_time)
    df["conn_window_end_time"] = df["conn_window_end_time"].apply(lambda x: x - first_start_time)

    x_axis = df["conn_window_start_time"]
    src_ports()
    dst_ports()
    src_addresses()
    dst_addresses()
    pkt_lens()
    mode_tcp_flags()
    conn_state()
    conn_dur()
    pps()
    bytes()
    ttl()
    pkt_cnt()
    ratio()
    mean_pkt_len()
    iats()
    flag_cnt()
    payload_len()
    sig_spaces()
    cnt_zeros()

