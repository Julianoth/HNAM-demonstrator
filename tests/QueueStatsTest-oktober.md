## Validierung der TS-Pkt-Features und QueueStats-Logs [23.10.2024]
### Übersicht getestete Stats
1. connection_count_total: OK
2. connection_count_total_diff: OK 
3. gs_cs_protocol_queue_distribution_overall_percent: minimale Rundungsfehler - ansonsten OK (100,02)
4. gs_cs_protocol_distribution_l4_below_percent: minimale Rundungsfehler - ansonsten OK (100,01)
5. most_active_layer_4_below: eth:  OK
6. most_active_layer_5_plus: dns: OK 
7. shortest_queue = data, pkt count = 11 OK 
8. longest_queue = 192.168.1.118  = 45 OK 
9. active_router_count = 11 OK 
10. total_router_count OK 
11. total_packet_count OK
12. growth rate mean ok
13. growth rate median ok
14. sr growth rate OK
15.mean queue len ok
15. popped pkts cum
17. popped pkts iteration
18. sr_prio: OK
19. sr_age: OK
20. sr_host_or_protocol_queue OK
21. sr_popped_pkts: OK
22. sr_connection_count: OK
23. sr_connection_count_diff: OK
24. gs_host_count: OK



### ToDo / Fehler: 
1. Abbruchbedingung prüfen! -- erledigt: War auskommentiert
2. Validierung der Connection-Qs -- erledigt
3. Validierung der Connection-QueueStats
4. Conn-Diff stimmt nicht -- erledigt \
5. Conn-Count in Window 1 für UDP stimmt nicht -- erledigt (ipv6 adresse die nicht erfasst werden kann) \
6. Mean Queue Len Abweichung: erledigt
### Input
- Logs erzeugt am Branch MA-Goertz Stand 23.10.2024 (commit 256327f)
- QueueStats-log: als well formatted json ausgegeben 
- TS-pkt-features: als json lines ausgegeben und mit jq formatiert 
- Python 3.12 
- Programmaufruf *"--pcap data/1k_cut.pcap --ip 192.168.1.0/24 --realtime True"*
### PCAP Windows
- 1k_cut.pcap (die ersten 1000 Pakete aus dem 5k_cut.pcap)
  - Total-Window 1: Pkt 1 to Pkt 113 
  - Analysis Window PKt 1 to 74

### Configuration.json 
```
{
    "internal_network_address": "192.168.1.0/24",
    "loglevel": 20,
    "logtostdout": false,
    "logformat": "",
    "min_packet_count": 10,
    "analysis_window_shift_in_seconds": 2,
    "analysis_window_in_seconds": 4,
    "total_window_in_seconds": 10,
    "withhold_all_connection_queues": false,
    "live_capture": false,
    "update_rate": 1,
    "output_csv": "1k_cut.pcap.csv"
    
}
```

### Ablauf
1. Log erzeugen; Aufbereitung mit jq. 


### Jq
Installation: https://wiki.ubuntuusers.de/jq/ \ 
```bash
sudo apt-get install jq 
```

**Extract JSON Array with all Connections aus dem TS Log**
```bash
cat Timeseries-pkt-features.json | jq '[.[][] | {"time_key": .window_time_key, "analysis_window_start": .conn_window_start_time, "analysis_windoonend": .conn_window_end_time, "conn_tuple": [.conn_protocol,.conn_src_ip, .conn_dst_ip, .conn_src_port, .conn_dst_port]}]' > connections.js 
```
**Extract JSON Array with all data from the TS Log into a JSON Array**
```bash
cat Timeseries-pkt-features.json | jq '[.[][] | {"time_key": .window_time_key, "analysis_window_start": .conn_window_start_time, "analysis_window_end": .conn_window_end_time, "conn_tuple": [.conn_protocol,.conn_src_ip, .conn_dst_ip, .conn_src_port, .conn_dst_port], "data": .}]' > ts-features-array.json
```


## Test 1: Connections
Validierung der Connections: Vergleich der Connections in der PCAP und in den TS-Pkt-feature-connections: 

- Bildet auch die Grundlage für die Validierung der QueueStats Connection Features. 
- Pcap in Wireshark öffnen: Paket auswählen -> analyze -> follow {TCP, UDP} -> bis zum ende des kleinen Fensters iterieren
- Es gibt mindestens 5 mal so viele Connections im Log als in Wireshark, je nach L5+ Protokollen auch mehr!! 

**Prüfe**
1. Anzahl der Connection Objekte: mindestens 4x idr 4-7; Je nach Toplayer Protokollen auch mehr. Über Debugging des ts-features-df 
kann nachvollzogen werden, woher die Connection Q. stammt. 
- Universal-Q: 1x
- Host-Q: 0-2x (mindest Packet Count aus config muss erfüllt sein; Wenn es 2 lokalen Adressen gibt: 2 Host-Qs)
- Protokoll-Qs: idR ETH + IP + UDP / TCP + ggf. Layer 5/6/7 Protokolle: also mind 3x 
2. Übereinstimmung der Conn-Werte: Src Ip, Src Port, Dst Ip, Dst Port 


### Analysis Window 1: t = 0s to t = 4s 

#### 1.UDP Verbindungen in Analysis Window 1: OK 
Streams 0 bis 8 im ersten window (exkl. IpV6)

```Wireshark Displayfilter 
udp.stream eq 0
7x als Connection im Log: ETH, IP, UDP, DNS; Host1, Host2, Universal: OK 
```

```Wireshark Displayfilter 
udp.stream eq 1  OK
4x als Connection im Log: ETH, IP, UDP, Universal 1x 
1x Host und 1x Protokoll Queue (MDNS) unter Packet Count Bedingung 
```

```Wireshark Displayfilter
tcp.stream eq 1 OK 
```



#### 2.TCP Verbindungen in Analysis Window 1: OK 
```Wireshark Displayfilter 
tcp.stream eq 3
```
### Anzahl der Verbindungen je Total Window
Ermittlug basierend auf PCAP per Wireshark: Nachverfolgen der Verbindungen und Summieren dieser für für
die Zeiträume der jeweiligen Windows (UDP + TCP)

1. Displayfilter für Windows (per index oder per Zeitraum):
```Wireshark Displayfilter
1. frame.number <= 113
2. frame.number >= 114 && frame.number <= 183
3. frame.number >= 184 && frame.number <= 315
4. frame.number >= 315 && frame.number <= 388
5. frame.number >= 389
```
2. "Statistics -> Conversations": Limit to Display Filter: Count UDP and TCP 
3. QueueStats Connections:
Total Connections == gs_cs_connection_count == sr_universal_connection_count 
- gs_cs_connection_count: OK
- gs_cs_connection_count_diff: OK
- sr_{udp,tcp}_connection_count:
- sr_{udp,tcp}_connection_count_diff:


# Test 28-10-2024 und 29-10-2024
## Values of Qstats json log 
| Total Window | Index      | Time              | QS: gs_cs_connection_count | QS: gs_cs_connection_count_diff | QS: sr_udp_connection_count              | QS: sr_udp_connection_count_diff | QS: sr_tcp_connection_count | QS: sr_tcp_connection_count_diff |
|--------------|------------|-------------------|----------------------------|---------------------------------|------------------------------------------|----------------------------------|-----------------------------|----------------------------------|
| Window 1     | 1 - 113    | 0 - 10s           | 18 [OK]                    | 18    [OK]                      | 10 [OK] (ipv6 fehlt im vgl. zu wireshark) | 10 [OK]                          | 8   [OK]                    | 8     [OK]                       |
| Window 2     | 114 - 183  | 10-20s            |12 [OK]                         | - 6      [OK]               | 9 [OK]                                   | -1 [OK]                          | 0 [Ok] unter min pkt count | 0 |
| Window 3     | 184 - 315  | 20-30s            |22  [OK]                        | 10     [OK]                 | 13 [OK]                                  | + 4 [OK]                         | 9 | 9 |
| Window 4     | 315 - 388  | 30-40s  16 [OK]   | -6       [OK]               | 7 [OK]                          | -6 [OK]                          | 9 | 9 | 0 | 



- Window 1: Müssten 19 statt 18 sein! -> debuggen Ich habe "TCP:8 und UDP:10 -->  1 ipv6 Adressse in UDP" stimmt
- Window 2: OK TCP hat zu wenig pakete, daher kommt es in window 2 nicht vor und wird stattdessen 
- Window 3: frame.number >= 184 && frame.number <= 315 "BIDIREKTIONAL BUG??"
- Window 4: OK - stimmt für TCP 

### sr_connection_count OK 
### sr_connection_count_diff OK 

### Queue len: OK 
```
frame.number <= 113
```
- universal == 113: ok
- eth == 113 ok 
- 192.168.1.118 == 45 Ok 
- ip == 77 
**Queue Len Iteration 0**
113 + 113 + 32 + 45 + 12 + 77 + 30 +12 +51 +20 +11 = 516
und 11 stk 

113 + 113+ 32+ 45 + 12+ 77 +30 + 12+ 51+ 20 +11 = 516 
### Queue Len i = 0 

- universal = 113
- eth = 113
- arp = 32
- 192.168.1.118 = 45
- 192.168.1.1 = 12
- ip = 77
- udp = 30 
- dns = 12
- tcp = 51
- tls = 20
- data = 11

#### Queue Len i = 1
- universal = 70
- eth = 70
- arp = 26
- 192.168.1.1 = 12
- ip = 42
- udp = 27
- dns = 12
- 192.168.1.3 = 17
- data = 10

### Growth Rates nachegrechnet: OK
Growth Rate i = 1
Universal: 70 - 113 = -43
eth: 70 - 113 = -43
ip = 42 - 77 = -35
data = 10 - 11 = -1

[-43, -43, -6, 0, -35, -3, 0, 0, -1]

### Growth Rate Mean  OK
### Growh Rate Median OK
### Mean Queue Len OK 
i = 0 
total_router_len / acticve_routers = mean_queue_len 
516 / 11 = 46,90 [nachgererchnet] - fixed! 

### Median Queue Len OK
total_router_len: Ok + statsmodule 

### active router count = 11 OK 
11
### Popped Pkts Iteration = 516 OK 
popped pkts iteration = Summe(sr_queue_len) = 516

### popped pkts cumulated  OK
i = 0: 516 [aufsummierung funktioniert nicht] - fixed 

### Growth Rate
i = 0  \ 
-> keine growth rates: passt \ 

### "gs_host_count": 11,
### "gs_cs_protocol_queue_count": 11,
--> zählt auch non selected router unter pkt treshold:
Weil auch host mit pkt count < min pkt count hinzugefügt werden 

### shortest Queue OK
"gs_shortest_queue": {
 "data": 11
},

### longest Queue OK 
"gs_longest_queue": {
"192.168.1.118": 45
},

### gs_most_active_host_based_on_pkts OK 
    "host": "192.168.1.118",
            "packet_count": 45
        },


### Relative Queue Len
- total queue len
- total rotuer count 
### Mean Queue
- total queue len
- total rotuer count 
### Median Queue
- total queue len
- total rotuer count 

### Queue Age: 
- Age stellt die Auswertungsreihenfolge dar, ist bei jeder ausführung zufällig unter allen selektierbaren routern
- hat aktuelle keine relevanz / bedeutung 

### Queue Delay
- basiert auf dem Age
- hat aktuell keine Relevanz / Bedeutung 