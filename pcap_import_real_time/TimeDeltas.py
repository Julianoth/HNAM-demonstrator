import os
import tqdm
from pyshark import FileCapture
from pyshark.packet.packet import Packet

import Logger

time_deltas: list[float] = []
last_timestamp: float = -1


class TimeDeltas:
        
    def packet_callback(self, packet: Packet) -> None:
        global last_timestamp
        global time_deltas
        try:
            current_timestamp = float(str(packet.sniff_timestamp))
            if last_timestamp > 0:
                time_deltas.append(current_timestamp - last_timestamp)
            last_timestamp = current_timestamp
        except Exception as e:
            print("Error processing packet: ", e)
            Logger.error(f"An error occurred while calculating time deltas: {e}")

    def calculate_time_deltas(self, path_to_file: str):
        print(f"Calculate time deltas for pcap with path: {path_to_file}")
            
        #capture.apply_on_packets(callback=self.packet_callback)
        try:

            # bottleneck: Only for small files
            #with FileCapture(path_to_file) as capture:
            #    with tqdm.tqdm(total=len(list(capture)), desc="Processing packets") as pbar:
            #        for packet in capture:
            #            self.packet_callback(packet)
            #            pbar.update(1)

            with FileCapture(path_to_file) as capture:
                capture.apply_on_packets(callback=self.packet_callback)
            print(f"Created FileCapture {capture}")
                      

        except Exception as e:
            print(f"Error creating FileCapture: {e}")
            Logger.error(f"An error occurred while creating FileCapture: {e}")
            return
        
        finally:
            capture.close()
            print(f"Closed FileCapture {capture}")

        if not os.path.isdir("./pcap_import_real_time/data/"):
            os.chdir("./pcap_import_real_time")
            os.mkdir("./data")

        with open(f"./pcap_import_real_time/data/{path_to_file.split('/')[-1]}_deltas.json", "w") as output_file:
            print(f"Calculate time deltas to: .pcap_import_real_time/data/{path_to_file.split('/')[-1]}_deltas.json")
            output_file.write(str(time_deltas))

        return True


