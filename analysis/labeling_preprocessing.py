from utils.Preprocessor import Preprocessor
import pandas as pd

malicious_ranges = {
    "scan": list(range(20,39)),
    "dos": [30,31,39],
    "ddos": [30,31,34,35,36,37,38],
    "ransomware": [33,37],
    "backdoor": [33,37],
    "xss": [32,35,36,39]
}

pp = Preprocessor()
df = pd.read_csv("normal_dos_00000_20190424201341.pcap.csv", low_memory=False)
df2 = pd.read_csv("normal_dos_00001_20190424201913.pcap.csv", low_memory=False)
mal_ips = malicious_ranges["dos"]

df["label"] = 0
df2["label"] = 0

for ip in mal_ips:
    df.loc[df["conn_src_ip"] == f"192.168.1.{ip}", "label"] = 1
    df.loc[df["conn_dst_ip"] == f"192.168.1.{ip}", "label"] = 1
    df2.loc[df2["conn_src_ip"] == f"192.168.1.{ip}", "label"] = 1
    df2.loc[df2["conn_dst_ip"] == f"192.168.1.{ip}", "label"] = 1

df_pp = pp.preprocess(df)
df2_pp = pp.preprocess(df2)

df_pp.to_csv("./data/preprocessed/normal_dos_1.csv")
df2_pp.to_csv("./data/preprocessed/normal_dos_2.csv")
