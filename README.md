# HNAM Demonstrator

Demonstrator software PoC of the theoretical network analysis model for advanced AI-based intrusion detection.


## Dependencies

### System Requirements

- Python 3.10+
- `tshark` (Wireshark CLI): <https://tshark.dev/>

### Python Packages

| Package | Purpose |
|---------|---------|
| `pyshark` | PCAP parsing and live capture |
| `pandas` | Data processing, feature DataFrames |
| `numpy` | Numerical computations |
| `scikit-learn` | RandomForest, IsolationForest, preprocessing pipelines |
| `torch` (PyTorch) | AutoEncoder model |
| `joblib` | Model serialization |
| `scipy` | Entropy, skewness, kurtosis calculations |

### Optional Tools

| Tool | Purpose |
|------|---------|
| `hyperfine` | Performance benchmarking (`shell/perf_test.sh`) |
| `jq` | JSON log processing |

---

## Usage

### Entry Point

The entry point is `q.py`. It supports two modes: **PCAP(/NG) file** and **live capture**.

### PCAP File Analysis

```bash
python3 q.py --pcap <path> --ip <CIDR> --realtime <True|False> --ts <True|False>
```

**Example:**

```bash
python3 q.py --pcap data/1k_cut.pcap --ip 192.168.1.0/24 --realtime True --ts True
```

### Live Capture (requires root)

```bash
sudo python3 q.py --live <interface> --ip <CIDR> --ts <True|False>
```

**Example:**

```bash
sudo python3 q.py --live enp69s0 --ip 192.168.1.0/24 --ts True
```

### Parameters

| Parameter | Description |
|-----------|------------|
| `--pcap <path>` | Path to PCAP/PCAPNG file |
| `--live <interface>` | Network interface for live capture |
| `--ip <CIDR>` | Local subnet (e.g. `192.168.1.0/24`) |
| `--realtime True/False` | Replay PCAP at original timing (requires precomputed time deltas in `pcap_import_real_time/data/`) |
| `--ts True/False` | Enable time-series feature extraction |

### Batch Processing

**Sequential** (IP extracted from filename prefix before first `-` + `/24`):

```bash
./run_all_pcaps_hunter.ids.sh
# Prompts for the PCAP directory path
```

**Parallel:**

```bash
./run_all_pcaps_parallel_hunter.ids.sh
# Each PCAP runs as a background process
```

**Directory-based** (fixed IP `192.168.1.0/24`):

```bash
# Place PCAPs in data/process/, then:
bash shell/process_pcaps_in_dir.sh
```

Creates a `.log` file with console output for each processed file.

### Termination

- **PCAP mode:** Automatic after all packets are processed + one additional analysis window + waiting period (`termination_condition_waiting_factor * total_window_in_seconds`).
- **Live mode:** Manual via `Ctrl+C` (SIGINT). JSON log arrays are closed on exit.

---

## Configuration

### configuration.json

| Parameter | Default | Description |
|-----------|---------|------------|
| `internal_network_address` | (via `--ip`) | Local subnet, set via CLI argument |
| `min_packet_count` | `10` | Minimum packets for a router to qualify as "selected" for analysis |
| `analysis_window_in_seconds` | `10` | Small sliding window size (feature extraction) |
| `analysis_window_shift_in_seconds` | `2` | Small window shift interval |
| `total_window_in_seconds` | `30` | Large window containing the sliding small windows. QueueStats refer to this window |
| `live_capture` | `false` | Set automatically via `--live` |
| `ts_capture` | `false` | Set automatically via `--ts` |
| `sorted_queuestats` | `false` | Alphabetical sorting of QueueStats keys (for reproducible testing) |
| `termination_condition_waiting_factor` | `100` | Termination delay = `waiting_factor * total_window_in_seconds` |
| `loglevel` | `20` | Python log level |

### protocol_list.conf

Defines recognized network protocols by ISO-OSI layer. Unrecognized protocols are logged to `Monitoring.json` and must be added here. Protocol queues are only created for **Layer 4** protocols.

```conf
[protocols]
Layer2 = eth,pppoe,mpls,...
Layer3 = arp,icmp,icmpv6,...
Layer4 = tcp,udp,quic,sctp,...    # Queues created only for this layer
Layer5 = 9p,h.245,rpc,...
Layer6 = ssl,tls,dhcpv6,...
Layer7 = http,https,dns,ssh,...
SpecialLayer =
```

---


### ThreadHandler

`ThreadHandler` (`utils/ThreadHandler.py`) initializes and starts both analysis threads. Synchronization uses `threading.Event` objects. The base timestamp is derived from the first packet in the universal queue.

---

## Components

### q (Entry Point)

- Parses CLI arguments and validates configuration
- Starts `pyshark.FileCapture` or `pyshark.LiveCapture`
- Calls `QueueHandler.handle_packet()` for each packet
- Initializes `ThreadHandler` with all analysis components
- Termination: automatic (PCAP) or manual via SIGINT (live)

### QueueHandler

Routes each packet to matching routers. Manages a thread-safe `router_dict` (using `threading.Lock`).

**Routing logic per packet:**

1. Find or create protocol router (e.g. `tcp`, `udp`)
2. Find or create host router (by source IP)
3. Universal router receives every packet
4. Packet is inserted into all matching routers

Protocol assignment is based on `protocol_list.conf`.

### Router Hierarchy

```text
ProtocolRouter (TCP, UDP, ICMP, ...)
    +-- PacketQueue

HostRouter (per source IP)
    +-- PacketQueue
    +-- ConnectionRouter
            +-- PacketQueue[] (per 5-tuple connection)

Universal Router (all packets)
    +-- PacketQueue
```

| Class | File | Description |
|-------|------|------------|
| `Router` | `router/Router.py` | Abstract base class |
| `ProtocolRouter` | `router/ProtocolRouter.py` | Groups packets by protocol |
| `HostRouter` | `router/HostRouter.py` | Groups packets by source IP, contains a ConnectionRouter |
| `ConnectionRouter` | `router/ConnectionRouter.py` | Groups packets by 5-tuple (protocol, src IP, dst IP, src port, dst port). Internal IPs are always normalized as source |
| `PacketQueue` | `router/PacketQueue.py` | FIFO queue with sliding window operations, binary search by timestamp, threshold flag (`over_packet_threshold`) |

### QueueStats

**File:** `queueStats/QueueStats.py`

Computes 40+ metrics per `total_window`. Runs in a dedicated thread. Full field documentation is in `queueStats/QueueStats.md`.

**Computation order:**

1. `set_queue_priority()` -- Compute priorities for all routers
2. `calculate_stats()` -- General stats (prefix `gq_`) and selected router stats (prefix `sq_`)
3. `calculate_host_protocol_diff_stats()` -- Differences from previous window
4. `calculate_growth_rates()` -- Queue length growth rates
5. `calculate_selected_router_stats()` -- Relative metrics (queue length, priority, connections)
6. `calculate_s1_questats()` -- Integrate ML model scores

**Statistics categories:**

| Prefix | Category | Examples |
|--------|----------|---------|
| `gq_` | General Queue Stats | `gq_mean_queue_length`, `gq_host_count`, `gq_protocol_queue_distribution_overall_percent` |
| `gq_cq_` | General Connection Stats | `gq_cq_connection_count_total`, `gq_cq_connection_queues_length_mean` |
| `sq_` | Selected Router Stats | `sq_queue_length`, `sq_priority`, `sq_relative_queue_length` |
| `sq_cq_` | Selected Connection Stats | `sq_cq_connection_queues_length_sum_iteration`, `sq_connection_count` |

### PriorityCalculation

**File:** `PriorityCalculation.py`

Computes priority for each router based on:

- **Frequency:** `queue_size / total_queue_size`
- **ML score:** S1 priority (weighted with `alpha_s1_priority = 0.5`)
- **Weighting factors:** `alpha_frequency = 0.5`, `alpha_s1_priority = 0.5`

Results are stored in a time-window-based cache (`priority_cache`).

### Prioritizer

**File:** `Prioritizer.py`

Orchestrates the analysis loop:

1. Waits for cache entry for the current window
2. Filters routers with priority > 0
3. Selects router via weighted random selection (`priority_selection`)
4. Calls feature extraction for the selected router:
   - **HostRouter:** Connection reconstruction + host features + connection features
   - **ProtocolRouter/Universal:** Protocol or universal features
5. Logs extracted features
6. Cleans up expired packets and empty routers

### FeatureExtraction

**File:** `Analysis/FeatureExtraction.py`

Extracts 185+ features at three levels:

| Level | Method | Features (selection) |
|-------|--------|---------------------|
| **Connection** | `get_connection_features()` | Packet lengths, inter-arrival times, payload stats, TCP flags, entropy, skewness, kurtosis |
| **Host** | `get_host_features()` | Distinct addresses, ports, protocols, TCP flags |
| **Protocol/Universal** | `get_protocol_features()` / `get_universal_features()` | Distinct sources/destinations, ports, TCP flags |

### Utility Modules (utils/)

| Module | Description |
|--------|------------|
| `connection_utils.py` | IP classification (`is_internal_ip`), packet info extraction (`get_packet_info`), connection reconstruction |
| `ThreadHandler.py` | Initializes and starts prioritizer and QueueStats threads |
| `Scheduler.py` | Creates repeating events via `sched` module for termination |

### TimeDeltas

**File:** `pcap_import_real_time/TimeDeltas.py`

Computes inter-arrival times for all packets in a PCAP and saves them as JSON in `pcap_import_real_time/data/`. These files are required for `--realtime True` to replay PCAPs at original timing. Computation runs automatically on first use; for large PCAPs it may be useful to copy precomputed JSONs between systems.

---

## Logging

`Logger` (`Logger.py`) creates a directory per run under `logs/` named `YYYY-MM-DD-HH-MM-SS_{Live|filename}` and writes four JSON files:

| File | Content |
|------|---------|
| `Monitoring.json` | Errors, warnings, info messages |
| `QueueStats.json` | Queue statistics per `total_window` as JSON array |
| `Timeseries-pkt-features.json` | Feature vectors per connection/protocol as JSON array |
| `S1-model-features-and-results.json` | ML model features, predictions, and risk scores |

All files are written as JSON arrays. On program exit (or SIGINT) each file is closed with `]`.

**Extract timeseries features:**

```bash
jq '[.[][] | {window_time_key, analysis_time_key, conn_window_start_time, conn_window_end_time, selected_queue, "conn_tuple": "\(.conn_protocol), \(.conn_src_ip), \(.conn_dst_ip), \(.conn_src_port), \(.conn_dst_port)"}]' < Timeseries-pkt-features.json > output.json
```

---

## ML Models (S1 Analysis)

### Overview

S1 analysis uses three models operating on QueueStats features (prefix `gq_`):

| Model | Type | Path | Task |
|-------|------|------|------|
| **IsolationForest** | Anomaly detection | `s1_analysis/models/anomaly_detectors/` | Unsupervised anomaly detection |
| **RandomForest** | Classification | `s1_analysis/models/classifiers/` | Binary classification (benign=0, intrusion=1), threshold: 0.7 |
| **AutoEncoder** | Anomaly detection | `s1_analysis/models/anomaly_detectors/autoencoder/` | MSE-based anomaly detection, threshold: 0.00718 |

### Risk Score Computation (S1PriorityCalculator)

`S1PriorityCalculator` (`s1_analysis/S1PriorityCalculator.py`) combines the three model results into a score (0.0 - 1.0):

| Score | Condition | Risk |
|-------|-----------|------|
| **1.0** | RandomForest + (IsolationForest OR AutoEncoder) | High |
| **0.8** | RandomForest intrusion only | Medium-High |
| **0.7** | IsolationForest AND AutoEncoder | Medium |
| **0.6** | AutoEncoder only | Medium-Low |
| **0.5** | IsolationForest only | Medium-Low |
| **0.2** | No detection | Low |

### Input Features (17)

The models use the following QueueStats metrics as input:

- `gq_mean_queue_length`, `gq_median_queue_length`
- `gq_mean_growth_rate`, `gq_median_growth_rate`
- `gq_popped_pkts_iteration`, `gq_popped_pkts_cumulative`
- `gq_mean_host_queue_length`, `gq_median_host_queue_length`
- `gq_host_queue_length_variance`, `gq_host_queue_length_entropy`
- `gq_mean_protocol_queue_length`, `gq_protocol_queue_length_variance`, `gq_protocol_queue_length_entropy`
- `gq_protocol_queue_count`, `gq_protocol_queue_count_diff`, `gq_median_protocol_queue_length`
- `gq_protocol_queue_count_layer_4_below`

Feature lists are defined in `s1_analysis/s1_feature_list.json` (17 features) and `s1_analysis/s1_feature_list_with_host_features.json` (19 features, adding `gq_host_count` and `gq_host_count_diff`).

### AutoEncoder Architecture

- Input: 17 features
- Hidden layer: [195]
- Bottleneck: 54
- Activation: LeakyReLU
- Anomaly threshold (MSE): 0.00718

