#!/bin/zsh
r=$1
if [[ -z $r ]] || [[ $r -le 0 ]]; then
  r=1
fi
for f in ./data/test/*.pcap; do
	pcaplist="$pcaplist,$f";
done;
pcaplist=${pcaplist#,};
hyperfine -r "$r" -L pcap "$pcaplist" "python q.py --pcap {pcap}"
