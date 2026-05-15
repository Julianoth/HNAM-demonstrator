### Setup 
**Input pcap: 1k_cut.pcap**: Entspricht den ersten 1000 Paketen der 5k_cut.pcap 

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

# Übersicht der getesteten QueueStats 
### General Queue Stats
    1. gq_cq_connection_count_total: OK --> ACHTUNG kommt nur vor, wenn es auch selected Router gibt --> TODO Default wert? 
    2. gq_cq_connection_count_total_diff: OK 
    3. gq_cq_connection_queues_length_mean: Berechungsgrundlage OK 
    4. gq_cq_connection_queues_length_median: Berechungsgrundlage OK
    5. gq_cq_connection_queues_length_sum_iteration: OK
    6. gq_protocol_queue_distribution_overall_percent: OK
    7. gq_protocol_distribution_l4_below_percent: OK 
    8. gq_protocol_distribution_l5_plus_percent: {} OK - gibts es aktuell nicht ist immer NULL 
    9. gq_shortest_queue: OK 
    10. gq_longest_queue: OK 
    11. gq_mean_protocol_queue_length: 40.5 - OK
    12. gq_protocol_queue_length_variance: 220.5 - Berechungsgrundlage OK 
    13. gq_protocol_queue_length_entropy: 0.9509560484549724 -  Berechnungsgrundlage OK
    14. gq_median_protocol_queue_length: 40.5 -  Berechnungsgrundlage OK 
    15. gq_mean_host_queue_length: 28.5 -  OK  
    16. gq_median_host_queue_length: 28.5 -   Berechnungsgrundlage OK
    17. gq_host_queue_length_variance: 544.5 -   Berechnungsgrundlage  OK 
    18. gq_host_queue_length_entropy: 0.7424875695421236 -   Berechnungsgrundlage OK 
    19. gq_most_active_host_based_on_pkts: OK
    20. gq_mean_queue_length: 43.8-  OK   T
    21. gq_median_queue_length: 45 -   Berechnungsgrundlage OK 
    22. gq_mean_queue_age: 0.0 - todo  
    23. gq_median_queue_age: 0 - todo
    24. gq_active_router_count: 5 - OK 
    25. gq_popped_pkts_iteration: 219 - OK 
    26. gq_popped_pkts_cumulative: 219 - OK 
    27. gq_total_cache_len: 14 - variabel in jeder Programmausführung: nicht getestet 
    28. gq_active_router_in_cache_count: 5 - OK (enspricht immer dem gq_qctive_router_count) 
    29. gq_host_count: 2 - OK 
    30. gq_protocol_queue_count: 2 - OK 
    31. gq_non_protocol_non_host_queues: 1 - OK (ist derzeit immer 1, betrifft nur Universal Queue) 
    32. gq_protocol_queue_count_layer_4_below: 2 - OK 
    33. gq_protocol_queue_count_layer_5_plus: 0 - OK (gibt es derzeit nicht) 
    34. gq_most_active_protocol_layer_4_below: tcp - OK 
    35. gq_most_active_protocol_layer_5_plus: null - OK (gibt es derzeit nicht) 
    36. gq_mean_priority: 0.2 - OK
    37. gq_median_priority: 0.19823788546255505 - Berechnungsgrundlage OK 
    38. gq_highest_priority: - OK
    39. gq_lowest_priority: - OK 
    40. gq_host_count_diff: - OK 
    41. gq_protocol_queue_count_diff: - OK 
    42. gq_protocol_queue_count_layer_4_below_diff: - OK - ACHTUNG kommt nur vor, wenn es eine DIFF gibt -> TODO Default Wert? i.e. NIE im ersten log entry 
    43. gq_protocol_queue_count_layer_5_plus_diff:  - OK (gibt es derzeit nicht) 
    44. gq_growth_rates: - OK
    45. gq_growth_rates_percentage: OK
    46. gq_mean_growth_rate: 0 - OK
    47. gq_median_growth_rate: 0 - OK


#### Übersicht Selected Queue Stats  
##### Universal Queue und Protokoll-Queues
Die Universal Queue sowie die Protokoll-Queues haben keine Connection Features, weil für sie keine Connections zurückgebildet werden. 

        1. "sq_identifier": OK 
        2. "sq_host_or_protocol_queue": OK 
        3. "sq_queue_lengtht OK 
        4. "sq_priority": OK 
        5. "sq_age": todo - NICHT OK 
        6. "sq_popped_pkts": OK 
        7. "sq_relative_queue_length":  OK 
        8. "sq_queue_delay":- todo - AGE NICHT OK 
        9. "sq_relative_priority": -  OK 
        10. "sq_relative_age":   todo - Age nicht OK 

##### Host-Queues
        1. "sq_identifier": OK 
        2. "sq_host_or_protocol_queue": OK 
        3. "sq_queue_length": OK 
        4. "sq_priority": - OK
        5. "sq_age":  - todo NICHT OK 
        6. "sq_popped_pkts": OK 
        7. "sq_cq_connection_queues_length_sum_iteration":  OK 
        8. "sq_cq_connection_queues_length_median": Berechnungsgrundlage OK  
        9. "sq_cq_connection_queues_length_mean":  Berechnungsgrundlage OK  
        10. "sq_connection_count":  OK 
        11. "sq_connection_type_counts":OK
        12. "sq_most_active_protocols": OK
        13. "sq_connection_count_diff":  OK 
        14. "sq_relative_queue_length":  OK 
        15. "sq_relative_connection_queue_length": OK  
        16. "sq_relative_mean_conn_queue_length":  Berechnungsgrundlage OK
        17. "sq_relative_median_conn_queue_length":  Berechnungsgrundlage OK 
        18. "sq_relative_connection_count": OK
        19. "sq_queue_delay":  todo  
        20. "sq_relative_priority":OK 
        21. "sq_relative_age":  todo 
        22. "sq_relative_host_queue_length":  OK
        23. sq_relative_protocol_queue_length  OK 
    





### Tests Windows 1
##### Test sq_conn_stats 192.168.1.1
- sq_cq_connection_queues_length_sum_iteration": 12 = queue_len = 12 OK
- sq_conn_count = 2: ok (2x UDP) (OK)
- sq_conn_count_diff = 2 
- sq_connection_type_counts: 2x UDP (OK)
- sq_connection_count_diff: 2 (0 -> 2) OK 
- sq_most_active_protocols = udp: 2 (OK)
- sq_relative_connection_count: 6 connection total count, 2 / 6 = 0.33 (OK)
- sq_relative_host_queue_length  = 0.42105263157894735 = 12 / 28.5 = 0.42 (OK)

##### Test sq_conn_stats 192.168.1.118        
- sq_cq_connection_queues_length_sum_iteration = 45 = queue len (OK)
- sq_connection_count = 4 (OK)
- sq_connection_count_diff = 4 (0 -> 4) (OK)
- sq_connection_type_counts: 3x UDP, 1x TCP (OK)
- sq_most_active_protocols = udp 3x (OK)
- sq_relative_connection_count = 4 / 6 = 0.66 (OK)
- sq_relative_host_queue_length = 45 / 28,5 = 1.57 (OK) 

##### Test Host-Count und Protocol-Queue-Count sowie Host-Count-Diff und Protocol-Queue-Count-Diff OK 
1. Host-Count: 2 == 2 OK
2. Protocol-Queue-Count: 2 == 2 OK
3. gq_non_protocol_non_host_queues: 1 == 1 OK
4. host-count-diff == +2 
5. protocol-queue-count-diff == +2


##### Test gq_mean_queue_length  OK 
mean_queue_length = 81 + 30 + 51  + 45 + 12 = 43,8 

##### Test sq_relative_queue_length OK 

1. Universal_Queue =  81 / 43.8 = 1.85
2. UDP_Queue = 30 / 43.8 = 0.68
3. TCP_Queue = 51 / 43.8 = 1.16
4. 192.168.1.118 = 45 / 43.8 = 1.03
5. 192.168.1.1 = 12 / 43.8 = 0.27


##### Test gq_mean_host_queue_length OK 
mean host queue länge = 28.5 = 45 + 12 = 57 / 2 = 28.5 

##### Test  gq_protocol_queue_distribution OK 
```
  "gq_protocol_queue_distribution_overall_percent": {
            "tcp": 62.96,
            "udp": 37.04
        },
        "gq_protocol_distribution_l4_below_percent": {
            "tcp": 62.96,
            "udp": 37.04
        },

```
2. UDP_Queue = 30 pkts == 37,03 %
3. TCP_Queue = 51 pkts == 62,96 %
3. 100 % = 81 pkts 

###### gq_mean_protocol_queue_length
gq_mean_protocol_queue_length": 40.5  = (30 + 51) / 2 = 81/2 = OK 


###### Test Active Router Count
5 = 5 

###### Test Connection Count
6 = 6 

###### Test Connection pkt count sum ** 
57 = 57 OK 

###### Test Longest_queue und shortest_queue
1. "gq_shortest_queue": {"192.168.1.1": 12} OK 
2. "gq_longest_queue": {"192.168.1.118": 45 } OK,

###### Test most_active_host_based_on_pkts
 "gq_most_active_host_based_on_pkts": { OK 
            "host": "192.168.1.118",
            "packet_count": 45
        },

###### Test sq_queue_length und sq_popped_pkt_count 
1. Universal: 81 == 81
2. UDP: 30 == 30
3. TCP: 51 == 51
4. 192.158.1.118: 45 == 45
5. 192.168.1.1: 12 == 12

##### Test gq_popped_pkts_iteration und gq_popped_pkts_cumulative:
1. gq_popped_pkts_iteration =  81 + 30 + 51 + 45 + 12 = 219
2. gq_popped_pkts_iteration = gq_popped_pkts_cum = 219 = 219 OK


##### Test gq_host_count und gq_protocol_count und gq_protocol_count_diff:
1. Host-Count: 2 == 2 OK und Host_count_diff: +2 == +2 OK
2. Protocol-Queue-Count: 3 == 3 OK und protocol_count_diff = +3 == +3 OK
3. gq_non_protocol_non_host_queues: 1 == 1 OK
3. Host-Count-Diff: +2 == +2 OK
4. Protocol-Queue-Count-Diff: +3 == +3 OK



### Tests Window 2

###### Test Host-Count und Protocol-Queue-Count sowie Host-Count-Diff und Protocol-Queue-Count-Diff
OK (2-> 0 = -2 und 3-> 2 = -1)
###### Test gq_mean_host_queue_length OK
0 = 0 , keine Selected Router  OK

##### Test gq_protocol_queue_distribution OK
```
   "gq_protocol_queue_distribution_overall_percent": {
            "udp": 100.0
        },
        "gq_protocol_distribution_l4_below_percent": {
            "udp": 100.0
        },


```

##### gq_protocol_queue_count_layer_4_below_diff 
- 1, in i = 0 gab es TCP und UDP - in i = 1 nur noch UDP 

##### Test gq_mean_protocol_length OK 
"gq_mean_protocol_queue_length": 27 = 27 (nur UDP Queue)

##### Test Active Router Count
2 = 2 OK

##### Test Host-Count und Protocol-Queue-Count
1. Host-Count: 0 OK 
2. Protocol-Queue-Count: 1 OK 
3. gq_non_protocol_non_host_queues: 1 OK 
3. Host-Count-Diff: - 2
4. Protocol-Queue-Count-Diff: - 1 OK 

##### Test sq_queue_length sq_popped_pkt_count 
1. Universal: 34 == 34 OK 
2. UDP: 27 == 27 OK
3. TCP: 7  -> NICHT im log, da unter min_pkt_count OK 

##### Test gq_popped_pkts_iteration und gq_popped_pkts_cum: OK 
 1. "gq_popped_pkts_iteration": 61 = 34 + 27 = 61 OK
 2. "gq_popped_pkts_cumulative": 280 = 61 + 219 = 280 OK

##### Tests Window 3

######  Test selected router 192.168.1.147
- sq_cq_connection_queues_length_sum_iteration = 77 = queue_len = OK
- sq_connection_count = 7 (OK)
- sq_connection_type_counts = udp x2 und tcp x5 = OK
- sq_most_active_protocols: tcp: 5 OK 
- sq_conn_count_diff = 7 ok 
- sq_relative_connection_count 7 / 7 = 1



##### Test gq_mean_host_queue_length =
77 = 77 nur ein Selected Router
##### Test gq_mean_host_queue_length OK
77 = 77 nur ein Selected Router

#### gq_mean_protocol_queue_length OK
gq_mean_protocol_queue_length = 56 = (22+90)/2 = 56 

##### Test most_active_host_based_on_pkts OK
     "gq_most_active_host_based_on_pkts": {  
            "host": "192.168.1.147",
            "packet_count": 77
        },

##### Test gq_protocol_queue_distribution  OK
```
   "gq_protocol_queue_distribution_overall_percent": {
            "tcp": 80.36,
            "udp": 19.64
        },
        "gq_protocol_distribution_l4_below_percent": {
            "tcp": 80.36,
            "udp": 19.64
        },

```
 
1. UDP_Queue = 22 pkts == 19,64 %
2. TCP_Queue = 90 pkts == 80,36 % 
3. 112 pkts = 100% 

###### Test Host-Count und Protocol-Queue-Count OK 
1. Host-Count: 1 == 1 OK (nur 147)
2. Protocol-Queue-Count: 2 == 2 OK
3. gq_non_protocol_non_host_queues: 1   
4. Host-Count-Diff: 1 (0 + 1 = 1 ) OK 
5. Protocol-Queue-Count-Diff (0 +1 = 1 )

###### Test Conn pkt count sum OK 
77 pkts == 77 pkts der 192.168.1.147 OK 

###### Test Longest_queue und shortest_queue OK 
  "gq_shortest_queue": {
            "192.168.1.147": 77
        },
        "gq_longest_queue": {
            "192.168.1.147": 77
        },

##### Test sq_queue_length  und sq_popped_pkt_count OK
1. Universal: 112 == 112 OK
2. UDP: 22 == 22 OK
3. TCP: 90 == 90 OK
5. 192.168.1.147: 77  OK 

##### Test gq_popped_pkts_iteration und gq_popped_pkts_cum: OK 
 1. "gq_popped_pkts_iteration": 112 + 22 + 90 + 77 = 301 OK 
 2. "gq_popped_pkts_cumulative": 280 (vorherige iteration) + 301 = 581 OK


### Tests Window 4

##### Test Connection Count
- 4 TCP Verbindungen durch 192.168.1.147 OK

##### Test Conn pkt count sum
14 pkts = 14 pkts


##### Test gq_active_router_count:
4 = 4 OK

##### Test most_active_host_based_on_pkts OK
 "gq_most_active_host_based_on_pkts": { OK 
            "host": "192.168.1.147",
            "packet_count": 14
        },

##### Test Shortest_queue und longest_queue OK
  "gq_shortest_queue": {
            "192.168.1.147": 14
        },
        "gq_longest_queue": {
            "192.168.1.147": 14
        },


##### Test Host-Count und Protocol-Queue-Count
1. Host-Count: 1 == 1 OK (147)
2. Protocol-Queue-Count: 2 == 2 (udp und tcp)
3. gq_non_protocol_non_host_queues: 1 == 1 OK (universal)
4. host-count-diff: 0 OK
5. protocol-queue-count-diff: 0 

##### Test sq_queue_length und sq_popped_pkt_count: OK 
1. Universal: 46 OK
2. UDP: 18 == 18 OK
3. TCP: 28 == 28 OK
4. 192.168.1.147: 14 == 14 OK 


##### Test gq_popped_pkts_iteration und gq_popped_pkts_cum: OK 
1. "gq_popped_pkts_iteration": 46 + 18 + 28 + 14 = 106 OK
2. "gq_popped_pkts_cumulative": 106 + 581 = 687 OK