#!/usr/bin/env bash

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

PYTHON_SCRIPT="$SCRIPT_DIR/q.py"

if [ ! -f "$PYTHON_SCRIPT" ]; then
  echo "Fehler: q.py wurde nicht im gleichen Ordner gefunden: $PYTHON_SCRIPT"
  exit 1
fi

read -rp "Bitte den Pfad zu den Pcap-Dateien eingeben: " PCAP_DIR

if [ ! -d "$PCAP_DIR" ]; then
  echo "Fehler: Verzeichnis '$PCAP_DIR' existiert nicht."
  exit 1
fi

shopt -s nullglob

pcap_files=( "$PCAP_DIR"/*.pcap "$PCAP_DIR/"*.pcapng )

shopt -u nullglob

if [ ${#pcap_files[@]} -eq 0 ]; then
  echo "Keine pcap- oder pcapng-Dateien im Ordner '$PCAP_DIR' gefunden."
  exit 0
fi

for pcap_file in "${pcap_files[@]}"; do
    filename="$(basename "$pcap_file")"

    ip_part="${filename%%-*}"
    ip_cidr="${ip_part}/24"

    REALTIME="True"
    TS="False"

    (
        echo "Starte Verarbeitung für Datei: $pcap_file"
        echo "Verwende IP: $ip_cidr"
        echo "python3 \"$PYTHON_SCRIPT\" --pcap \"$pcap_file\" --ip \"$ip_cidr\" --realtime \"$REALTIME\" --ts \"$TS\""

        python3 "$PYTHON_SCRIPT" \
            --pcap "$pcap_file" \
            --ip "$ip_cidr" \
            --realtime "$REALTIME" \
            --ts "$TS"

        echo "SHELL PROMPT: Finished \"$pcap_file\""
    ) &
done

wait

echo "Alle PCAP-Dateien wurden verarbeitet."