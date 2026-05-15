### Groundtruth 1k_cut.pcap 
Für zukünftige Tests der Queuestats: den config.json parameter "sorted_queuestats = true" setzten, dann kann das Log Queuestats.json 
als Groundtruth verwendet werden und neue Logs direkt verglichen werden. Beispielsweise über die pycharm Funktion "rechtsklick auf Datei (Log 1) -> compare with (Log 2)" Wichtig: Min packet count und beide window sizes müssen gleich sein. 
Wie nachfolgend unter "Setup" beschrieben.
### Setup 
**Input pcap: 1k_cut.pcap**: Entspricht den ersten 1000 Paketen der 5k_cut.pcap 
## HINWEIS 
- seit 11-12-2024 sind protocol queues nicht mehr von longest / shortest queues ausgeschlossen - dementsprchend ist die GT
für longest / shortest queue nicht mehr gültig

```bash
--pcap data/1k_cut.pcap --ip 192.168.1.0/24 --realtime True

```

```json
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
    "sorted_queuestats": true,
    "output_csv": "1k_cut.pcap.csv"
}
```


##### JSON Log parsing mit jq 
Für Tests der Timeseries-pkt-features kann die Lesbarkeit durch das Tool jq verbessert werden. Falls die Queustats nicht wellformatted 
(per default sind sie well formatted, alternativ gibt es im Logger.py eine Queuestats-to-json-lines funktion) geloggt werden, 
ist ein preprocessing durch jq ebenfalls hilfreich.
```bash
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

### Windows 
Die pcap enthält 4 komplette Time-Windows (total_window_in_seconds), das fünfte Window wird nicht ausgewertet. 
Die entsprechenden Zeitfenster können per Wireshark Displayfilter in der PCAP identifiziert werden. Entweder über den Packetcount
oder über die relative Zeit. 
```Wireshark Displayfilter
1. [0-10s]  "frame.number <= 113"
2. [10-20s] "frame.number >= 114 && frame.number <= 183" oder "frame.time_relative > 10 && frame.time_relative < 20" 
3. [20-30s] "frame.number >= 184 && frame.number <= 316" oder "frame.time_relative > 20 && frame.time_relative < 30"
4. [30-40s] "frame.number >= 317 && frame.number <= 388" oder "frame.time_relative > 30 && frame.time_relative < 40"
5. [40s-46s]"frame.number >= 389" oder "frame.time_relative > 40" oder "frame.number >= 389" 
```

## Window 1
#### Connections
Die TCP und UDP Connections wurden über die Wireshark streams innerhalb des jeweiligen Windows analysiert. Es werden nur 
Connections von selected routern (deren queue länge > min pkt count - hier 10pkts, siehe configuration.json) gezählt.
Beginned mit *udp.stream eq 0* bzw *tcp.stream eq 0* dann iterativ erhöht. 
Vorsicht: Es kann sein, dass gewissen Streams im Zeitfenster leer sind (zb udp.stream.eq 11) aber nachfolgende wieder belegt sind 
(zb udp.stream eq 12). Damit eine Connection gezählt wird, muss der jeweilige Router mehr pkts als der min_pkt_count haben.
```Displayfilter 
udp.stream eq 0 && frame.number <= 113
tcp.stream eq 0  && frame.number <= 113
```
- 192.168.1.118: 1 UDP Conenction + 1  UDP Connection + 1  UDP connection + 1 TCP Connection (ok)
- 192.168.1.1: 1 UDP Connection  + 1 udp Connection 
- 192.168.1.3: 1 UDP Connection (unter pkt treshold) + 1 tcp 
- 192.168.1.5: 1 TCP Connection (unter pkt treshold)
- 192.168.1.11: 1 UDP Connection (unter pkt treshold) + 1tcp 
- 192.168.1.15: 1 UDP Connection (unter pkt treshold) + 1 tcp 
- 192.168.1.17: 1 UDP Connection (unter pkt treshold) + 1 tcp 
- 192.168.1.12: 1 UDP Connection (unter pkt treshold)
- 192.168.1.147: 1 TCP Connection (unter pkt treshold) + 1 tcp 
- 192.168.1.156: 1 UDP Connection (unter pkt treshold)

- *most active host based on connections*: 192.168.1.118 (4 connections)

#### Cache Len = 14
{'0.0.0.0': 0,'192.168.1.1': 0.06299212598425197, '192.168.1.11': 0, '192.168.1.118': 0.1968503937007874, '192.168.1.12': 0, '192.168.1.147': 0, '192.168.1.15': 0, '192.168.1.156': 0, '192.168.1.17': 0, '192.168.1.3': 0, '192.168.1.5': 0, 'tcp': 0.21653543307086615, 'udp': 0.15354330708661418, 'universal': 0.3700787401574803}

#### Selected Host Router Connection Count
1. 192.168.1.1: 2 
2. 192.168.1.118: 4 

#### gq_active_router_count 
- 5  (OK)
Der aktive Router Count entspricht dem Selected Host Router Count + Universal Queue + Protokoll  Queues 
1. 192.168.1.1  
2. 192.168.1.118
3. TCP
4. UDP
5. Universal


##### Connection PKT Count Sum  
Nur für selected router über min_pkt treshold \
Die bilaterale interne kommunikation zwischen 192.168.1.1 und 192.168.1.118 muss doppelt gezählt werden. \
45 + 12 = 57 (OK)
```
frame.number <= 113 &&(( tcp || udp) && (ip.addr == 192.168.1.1 || ip.addr == 192.168.1.118))
frame.number <= 113 &&(( tcp || udp) && (ip.addr == 192.168.1.1 )) 
```

#### Queue_length
Die Queue Längen sind die Berechnungsgrundlage für viele Queuestats: Mean queue len, median queue len, relative router queue len, shortest queue, longest queue 
- Es gilt queue_länge = popped_pkt_count -> Popped_pkt_Count_iteration = Sum(queue_länge) einer Iteration 
- Alle Pkts eines Hosts sind idR auch einem Protokoll zugeordnet 
- Die Universal-Queue erhält eine Kopie von jedem Paket (idr gilt: Summe aller relevanten Protokoll-Pakete = Universal Queue)

1. Universal_Queue =  81 (OK)
2. UDP_Queue = 30 pkts (OK)
3. TCP_Queue = 51 pkts (OK)
4. 192.168.1.118 = 45 pkts (longest queue) (OK), (most_active_host_based_on_pkts)
5. 192.168.1.1 = 12 pkts (shortest queue) (OK)


##### gq_popped_pkts_iteration und gq_popped_pkts_cumulative:
1. gq_popped_pkts_iteration =  81 + 30 + 51 + 45 + 12 = 219
2. gq_popped_pkts_iteration = gq_popped_pkts_cum = 219 = 219 OK

##### gq_active_router_count 
5 (Universal, UDP, TCP, 192.168.1.1, 192.168.1.118) 

#### Mean Queue Length 
mean_queue_length = 81 + 30 + 51  + 45 + 12 = 43,8 

#### relative queue length selected router
1. Universal = 81 / 43.8 = 1.85
2. UDP = 30 / 43.8 = 0.68 (OK)
3. TCP = 51 / 43.8 = 1.16 (OK)
4. 192.168.1.118 = 45 / 43.8 = 1.03 (OK)
5. 192.168.1.1 = 12 / 43.8 = 0.27 (OK)

#### mean protocol queue length
30 + 51 = 81 / 2 = 40.5 (OK)

#### relative protocol queue length
1. UDP = 30 / 40.5 = 0.74 (OK)
2. TCP = 51 / 40.5 = 1.26 (OK)

#### mean host queue length
45 + 12 = 57 / 2 = 28.5 (OK)

#### relative host queue length selected router
1. 192.168.1.1: 12 / 28.5 = 0.42 (OK)
2. 192.168.1.118: 45 / 28.5 = 1.57 (OK)


#### Growth Rates
In Iteration 0 sind alle Growth Rates mit dem Wert 0 belegt, da es der erste Wert ist und es keine vorherige Iteration zur Differenzbildung gibt. 

#### Host-Count und Protocol-Queue-Count
1. Host-Count: 2  (192.168.1.118 und 192.168.1.1) (OK)
2. Protocol-Queue-Count: 2 (TCP und UDP) OK)
3. gq_non_protocol_non_host_queues: 1 (Universal) (OK)
3. Host-Count-Diff: +2 (0 +2 = 2) (OK)
4. Protocol-Queue-Count-Diff: +2 (0 + 2 = 2 ) (OK)


#### gq_protocol_queue_distribution:
1. Overall: \
- "tcp": 62.96,
- "udp": 37.04

2. L4 and below
- "tcp": 62.96,
- "udp": 37.04

- UDP_Queue = 30 pkts == 37,03 % 
- TCP_Queue = 51 pkts == 62,96 %
- 100 % = 81 pkts 


### gq_protocol_queue_count_layer_4_below
2 = udp und tcp 

#### Prioritites
1. 192.168.1.1: 0.05286343612334802 (lowest priority) (OK)
2. 192.168.1.118: 0.19823788546255505
3. tcp:  0.23348017621145375
4. udp:  0.14096916299559473
5. universal: 0.3744493392070485 (highest priority) (OK)

#### mean priority
= 0,2 = (0.05286343612334802 + 0.19823788546255505 + 0.23348017621145375 + 0.14096916299559473 + 0.3744493392070485) / 5 (OK)

#### relative priorities
1. 192.168.1.1: 0.2643171806167401 =  0.05286343612334802 / 0.2 = 0.2643171806167401 (OK)
2. 192.168.1.118: 0.9911894273127753 = 0.19823788546255505 / 0.2 = 0.9911894273127753 (OK)
3. tcp:  1.1674008810572687 = 0.23348017621145375 / 0,2  = 1.1674008810572687 (OK)
4. udp: 0.7048458149779736 = 0.14096916299559473 / 0,2 = 0.7048458149779736 (OK)


#### Selected Router 192.168.1.1
- sq_cq_connection_queues_length_sum_iteration": 12 = queue_len = 12 OK
- sq_conn_count = 2: ok (2x UDP) (OK)
- sq_conn_count_diff = 2 
- sq_connection_type_counts: 2x UDP (OK)
- sq_connection_count_diff: 2 (0 -> 2) OK 
- sq_most_active_protocols = udp: 2 (OK)
- sq_relative_connection_count: 6 connection total count, 2 / 6 = 0.33 (OK)
- sq_relative_host_queue_length  = 0.42105263157894735 = 12 / 28.5 = 0.42 (OK)
- sq_relative_prioritiy = 0.2643171806167401


#### Selected Router 192.168.1.118
- sq_cq_connection_queues_length_sum_iteration = 45 = queue len (OK)
- sq_connection_count = 4 (OK)
- sq_connection_count_diff = 4 (0 -> 4) (OK)
- sq_connection_type_counts: 3x UDP, 1x TCP (OK)
- sq_most_active_protocols = udp 3x (OK)
- sq_relative_connection_count = 4 / 6 = 0.66 (OK)
- sq_relative_host_queue_length = 45 / 28,5 = 1.57 (OK) 
- sq_relative_prioritiy = 0.9911894273127753


### Window 2
#### Connections
```
udp.stream eq 0 && frame.number >= 114 && frame.number <= 183
tcp.stream eq 0 && frame.number >= 114 && frame.number <= 183
```
1. 192.168.1.3: 1 UDP + 1UDP 
2. 192.168.1.11: 1 UDP
3. 192.168.1.15: 1 UDP 
4. 192.168.1.118: 1 UDP 
5. 192.168.1.1: 1 UDP 
6. 192.168.1.147: 1 TCP 

- Keine Selected Router, alle sind unterm Pkts threshold
#### cache len = 14 { '192.168.1.1': 0, '192.168.1.11': 0, '192.168.1.118': 0.1632047477744807, '192.168.1.12': 0, '192.168.1.147': 0, '192.168.1.15': 0, '192.168.1.156': 0, '192.168.1.17': 0, '192.168.1.3': 0.04747774480712166, '192.168.1.4': 0, '192.168.1.5': 0, 'tcp': 0, 'udp': 0.20178041543026706, 'universal': 0.5875370919881305}

#### Queue_length
1. Universal_Queue = 34 pkts (OK)
2. UDP_Queue = 27 pkts (OK)
4. 192.168.1.1 = 9 pkts (Unter min_pkt_count: nicht im log)
5. 192.168.1.3 = 9 pkts  (Unter min_pkt_count: nicht im log)

#### gq_popped_pkts_iteration und gq_popped_pkts_cum: OK 
 1. "gq_popped_pkts_iteration": 61 = 34 + 27 = 61 OK
 2. "gq_popped_pkts_cumulative": 280 = 61 + 219 = 280 OK

#### gq_mean_queue_length
 34 + 27 = 61 / 2 = 30.5 (OK)

#### sq_relative_queue_length 
1. Universal = 34 / 30,5 = 1,114 (OK)
2. UDP = 27 / 30,5 = 88,5 (OK)

#### Growth Rates
1. Universal: - 47  (81 - 47) = 34 (OK)
2. UDP: -3 (30-3 = 27) (OK)

#### gq_growth_rates_percentage
1. universal - 58,02 % (OK)
2. udp: -10 % (OK)

#### gq_mean_growth_rate:  OK 
- 25 = - (47 + 3) / 2 = 25

#### gq_median_growth_rate OK 
- 25 = - (47 + 3) / 2 = 25#


-> Keine Selected Router: - **Es gibt mit min_pkt = 10 keine selected router und somit keine connections** 

#### gq_active_router_count
2: UDP und Universal

#### Prioritites
1. udp 0.23448275862068965 (lowest prio) OK 
2. universal 0.7655172413793103 (highest prio) OK
**mean_priority** = 0.5 = (0.23448275862068965 + 0.7655172413793103) / 2 (OK)

#### Host-Count und Protocol-Queue-Count
1. Host-Count: 0 (OK)
2. Protocol-Queue-Count: 1 (OK)
3. gq_non_protocol_non_host_queues: 1 (OK)
3. Host-Count-Diff: - 2 [2-> 0 = -2] (OK)
4. Protocol-Queue-Count-Diff: - 1 [2-> 1 = -1] (OK)

##### gq_protocol_queue_distribution
- UDP = 100 % (OK) overall 
- UDP = 100 % (OK) layer 4 below

#### gq_protocol_queue_count_layer_4_below
1 = UDP

##### gq_protocol_queue_count_layer_4_below_diff 
- 1, in i = 0 gab es TCP und UDP - in i = 1 nur noch UDP 



### Window 3
#### Connection Count 
4. 192.168.1.1: 1 UDP + 1 UDP  (unter threshold) 
1. 192.168.1.11: 1 UDP (unter threshold)
2. 192.168.1.15: 1 UDP (unter threshold)
3. 192.168.1.118: 1 UDP + 1 UDP (unter threshold)
5. 192.168.1.17: 1 UDP + 1 UDP (unter threshold) 
6. 192.168.1.12: 1 UDP (unter threshold) 
7. 192.168.1.156: 1 UDP (unter threshold) 
8. 192.168.1.3: 1 UDP (unter threshold)
9. 192.168.1.214: 1 UDP (unter threshold) 
10. 192.168.1.10: 1 UDP (unter threshold) 
11. 192.168.1.147: 1 TCP + 1 TCP + 1 TCP + 1 TCP + 1 TCP + 1 UDP + 1 UDP (77 pkts insgesamt)

*most_active_host_based_on_connections*: 192.168.1.147 (7 Connections)

````
frame.time_relative > 20 && frame.time_relative <30 && tcp.stream eq 3 OK
frame.time_relative > 20 && frame.time_relative <30 && tcp.stream eq 4 OK
frame.time_relative > 20 && frame.time_relative <30 && tcp.stream eq 10
frame.time_relative > 20 && frame.time_relative <30 && tcp.stream eq 11
frame.time_relative > 20 && frame.time_relative <30 && tcp.stream eq 14 OK

````
#### cache len = 17 
{'192.168.1.1': 0, '192.168.1.10': 0, '192.168.1.11': 0, '192.168.1.118': 0, '192.168.1.12': 0, '192.168.1.147': 0.2222222222222222, '192.168.1.15': 0, '192.168.1.156': 0, '192.168.1.17': 0, '192.168.1.214': 0, '192.168.1.3': 0, '192.168.1.4': 0.024691358024691357, '192.168.1.5': 0, '192.168.1.7': 0, 'tcp': 0.291358024691358, 'udp': 0.09382716049382717, 'universal': 0.36790123456790125}

#### Queue_length 
1. Universal_Queue = 112 pkts OK
2. UDP_Queue = 22 pkts OK 
3. TCP_Queue = 90 pkts OK
4. 192.168.1.147 = 77 pkts (shortest and longest queue) OK 

#### mean_host_queue_length OK
Nur 192.168.1.147 = 77 

#### mean queue length OK
122 + 22 + 90 + 77 = 301 / 4 = 75,25 

#### Conn pkt count sum OK 
77 pkts == 77 pkts der 192.168.1.147 OK

### relative queue length selected router  OK
1. Universal : 112 / 75,25 = 1,49 
2. UDP: 22 / 75,25 = 0,29
3. TCP: 90 / 75,25 = 1,19
4. 192.168.1.147 / 75,25 = 1,02

#### Growth Rates OK 
1. universal:  34 + 78 = 112 
2. udp: -5 (27 -5 =  22 )
3. tcp: 0 (90 + 0 = 90)
4. 192.168.1.147: 0 

#### Growth rates percentage OK 
```
 "gq_growth_rates_percentage": {
            "universal": 229.41176470588235,
            "udp": -18.51851851851852,
            "tcp": 0,
            "192.168.1.147": 0
        },
```
1. Universal: 229.41 (112 - 34) / 34 = 229.41
2. UDP: - 18.52 (22 - 27) / 27 = -18.52
3. TCP: 0 
4. 192.168.1.147: 0 

#### gq_active_router_count OK 
4 : Universal, UDP, TCP, 192.168.1.147 

#### Host-Count und Protocol-Queue-Count  OK 
1. gq_host_count": 1,
2. "gq_protocol_queue_count": 2,
3. gq_non_protocol_non_host_queues": 1,
4. Host-Count-Diff: 1 (0 + 1 = 1 ) OK 
5. Protocol-Queue-Count-Diff: 1 (0 +1 = 1 )


#### "gq_protocol_queue_distribution_overall_percent": {
            1. "tcp": 80.36,
            2. "udp": 19.64
        


##### "gq_protocol_distribution_l4_below_percent": {
            1. "tcp": 80.36,
            2. "udp": 19.64
#### gq_protocol_queue_count_layer_4_below
2 = udp und tcp 


#### Prioritites 
1. 192.168.1.147 0.24431818181818182
2. tcp: 0.30113636363636365
3. udp: 0.07670454545454546 (lowest prio)
4. universal: 0.3778409090909091 (highest prio )

**mean_priority** = 0.25 = (0.24431818181818182 + 0.30113636363636365 + 0.07670454545454546 + 0.3778409090909091) / 4

#### Selected Router 192.168.1.147
- sq_cq_connection_queues_length_sum_iteration = 77 = queue_len = OK
- sq_connection_count = 7 (OK)
- sq_connection_type_counts = udp x2 und tcp x5 = OK
- sq_most_active_protocols: tcp: 5 OK 
- sq_conn_count_diff = 7 ok 
- sq_relative_connection_count 7 / 7 = 1



### Window 4

#### Queue_length
1. Universal_Queue = 46 pkts OK
2. UDP_Queue = 18 pkts  OK 
3. TCP_Queue = 28 pkts   OK 
4. 192.168.1.147 = 14 pkts (shortest and longest queue) OK 

#### cache len 

#####  sq_queue_length und sq_popped_pkt_count: OK 
1. Universal: 46 OK
2. UDP: 18 == 18 OK
3. TCP: 28 == 28 OK
4. 192.168.1.147: 14 == 14 OK 

#####  gq_popped_pkts_iteration und gq_popped_pkts_cum: OK 
1. "gq_popped_pkts_iteration": 46 + 18 + 28 + 14 = 106 OK
2. "gq_popped_pkts_cumulative": 106 + 581 = 687 OK


#### Connections
1. 192.168.1.11: 1 UDP + 1 UDP 
2. 192.168.1.15: 1 UDP + 1 TCP
3. 192.168.1.118: 1 UDP + 1 UDP + 1 UDP 
4. 192.168.1.17: 1 UDP 
5. 192.168.1.12: 1 UDP
6. 192.168.1.156: 1 UDP
7. 192.168.1.5: 1 TCP
8. 192.168.1.3: 1 TCP + 1 TCP + 1 TCP 
9. 192.168.1.147: 1 TCP + 1 TCP + 1 TCP + 1 TCP (14 pkts insgesamt) (shortest und longest queue)

*most_active_host_based_on_connections*: 192.168.1.147 (4 Connections)

````

#### gq_connection_count_total
4 TCP Verbindungen durch 192.168.1.147 


#### Host Count und Protokoll Count 
1. Host-Count: 1 == 1 OK (147)
2. Protocol-Queue-Count: 2 == 2 (udp und tcp)
3. gq_non_protocol_non_host_queues: 1 == 1 OK (universal)
4. host-count-diff: 0 OK
5. protocol-queue-count-diff: 0

#### active router counbt 
4: Universal, UDP, TCP, 192.168.1.147 

#### Host-Count und Protocol-Queue-Count
1. "gq_host_count": 1,
2. "gq_protocol_queue_count": 3,
3. "gq_non_protocol_non_host_queues": 1

#### gq_active_router_count == gq_active_router_in_cache_count:
4: Universal, UDP, TCP, 192.168.1.147 

#### priorites
1. 192.168.1.147:  0.11666666666666667 (lowest prio)
2. tcp: 0.275
3. udp: 0.16666666666666666
4. universal: 0.44166666666666665 (highest prio)

**mean_priority** = 0.25 = (0.11666666666666667 + 0.275 + 0.16666666666666666 + 0.44166666666666665) / 4



