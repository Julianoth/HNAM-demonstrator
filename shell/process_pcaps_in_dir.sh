#!/bin/bash

DIRECTORY="./data/process"

# command args for queue-exp.py
IP_RANGE="192.168.1.0/24"
REALTIME="True"
TS="False"

# Loop over every PCAP or PCAPNG
for FILE in "$DIRECTORY"/*.pcap "$DIRECTORY"/*.pcapng; do
  # check if the file exists
  if [ -e "$FILE" ]; then
    # run q.py
    touch "$FILE".log
    time python3 q.py --pcap "$FILE" --ip "$IP_RANGE" --realtime "$REALTIME" --ts "$TS" | tee -a "$FILE".log 2>&1
    echo "----------------------------------- Finished -----------------------------------"
    sleep 15
  fi
done
