import logging
from typing import Any

import Configuration
from router.Router import Router

'''
1 Ordner Je Ausführung mit den 3 Logs: 
OrdnerName YYYY-MM-DD-HH-MM-SS_{Live | filename } 

- QueueStats.json
- Packet-Features.json
- Monitoring.json


QueueStats Log Struktur [
TS-Start-TS-End : {General_Stats}, # passt mit flatten dict 
TS-Start-TS-End + Queue_Identifier : {Selected Router Stats}, # passt mit flatten dict (inkl. connection stats) 
TS-Start-TS-End + Queue_Identifier +  (5-Tupel): {Connection Stats}} # todo: an welcher stelle? 
]

# nach conn rückbildung in todo in Simons Branch -> flatten -> speichern 
# Simons Branch (2klasse für Features, Pipeline für ML ggf auskommentieren)  -> MA Goertz  -> Logging 
# Feature Berechnung -> ML ggf auskommentieren? 
Timeseries-Pkt-Features Log Struktur [
TS-Start-TS-End + Queue_Identifier : {Queue Bezogene TS Features} 
TS-Start-TS-End + Queue_Identifier +  (5-Tupel): {Connection Bezogene TS Features}} zB Host Queues 
]

Error-Log Struktur [
Logging-Time: Error-Message,
versch. Log-Level, Entstehungsort, TS, Message 
]

Log Aufteilung: 
- Error-Log: Fehler, System Monitoring
- QueueStats-Log: Statistiken zu den Queues siehe oben
- Timeseries-Pkt-Features: Zeitreihenbasierte Features

'''

class LogEntry:

    def __init__(self):
        self._log = {}
        self._log_level: int = int(Configuration.get("loglevel"))

    def __repr__(self) -> str:
        repr_string = ""  # "{\n"
        repr_string += self._format_dict(self._log, 1)
        return repr_string.rstrip(",\n")  # + "\n},"

    def _format_dict(self, d: dict, indent_lvl: int = 0) -> str:
        string = "\t" * indent_lvl + "{\n"
        for key, value in d.items():
            string += "\t" * indent_lvl + f'"{key}": '

            if isinstance(value, dict):
                string_value = "\n" + self._format_dict(value, indent_lvl + 1)
            elif hasattr(value, "dict_repr"):
                string_value = "\n" + self._format_dict(
                    value.dict_repr(), indent_lvl + 1
                )
            elif isinstance(value, list):
                string_value = "\n" + self._format_list(value, indent_lvl + 1)
            elif isinstance(value, bool):
                # JSON bool representation is lower case
                string_value = f"{str(value).lower()},\n"
            else:
                string_value = f"{value},\n"
            string += string_value

        string = string.rstrip(",\n") + "\n" + "\t" * indent_lvl + "},\n"
        return string

    def _format_list(self, list_: list, indent_lvl: int = 0) -> str:
        string = "\t" * indent_lvl + "["
        for value in list_:
            string += "\t" * (indent_lvl + 1)
            if isinstance(value, dict):
                string_value = "\n" + self._format_dict(value, indent_lvl + 2)
            elif hasattr(value, "dict_repr"):
                string_value = "\n" + self._format_dict(
                    value.dict_repr(), indent_lvl + 2
                )
            elif isinstance(value, list):
                string_value = "\n" + self._format_list(value, indent_lvl + 2)
            else:
                string_value = f"{value},\n"

            string += string_value
        string = string.rstrip(",\n") + "\n" + "\t" * indent_lvl + "],\n"
        return string

    def add_log_attribute(self, name: str, attr: Any) -> None:
        if self._log_level > logging.INFO:
            return
        if isinstance(attr, list) and all(isinstance(item, Router) for item in attr):
            attr = self._persist_current_state(attr)
        self._log[name] = attr

    @staticmethod
    def _persist_current_state(attr: list[Router]) -> list[dict]:
        return list(map(lambda x: x.dict_repr(), attr))

    def get_log(self) -> dict:
        return self._log
