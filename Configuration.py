import json
from pathlib import Path
from typing import Any, Dict


CONFIG_PATH = "./configuration.json"

path = Path(CONFIG_PATH)
with open(CONFIG_PATH) as config_file:
    config = json.load(config_file)


def get(config_key: str) -> int | str:
    import Logger  # dynamic import to prevent circular imports
    try:
        if config_key not in config.keys():
            raise ConfigKeyNotFound()
        return config[config_key]
    except Exception as e:
        Logger.error(f"Error fetching configuration for key {config_key}: {e}")
        raise


def update_configuration(updates: Dict[str, Any]) -> None:
    """
    Updates the configuration file with the given updates.

    Args:
        file_path (str): path to the configuration file.
        updates (Dict[str, any]): dict with the config key value pairs to update.

    Raises:
        FileNotFoundError: if the configuration file does not exist.
        ValueError: if the configuration file is empty.
    """
    import Logger  # dynamic import to prevent circular imports
    global config

    file_path = CONFIG_PATH
    try:
        # load the existing configuration
        with open(file_path, "r") as file:
            config = json.load(file)

        # update config with new values
        config.update(updates)

        # save the updated configuration to file again
        with open(file_path, "w") as file:
            json.dump(config, file, indent=4)

        # Reload the updated configuration from the file
        with open(file_path, "r") as file:
            config = json.load(file)

        if "internal_network_address" in updates:
            Logger.info(f"Reloading config with: {config['internal_network_address']}")

    except Exception as e:
        Logger.error(f"An Error occured during updating the configuration: {e}")



class ConfigKeyNotFound(Exception):
    def __init__(self, *args: object) -> None:
        super().__init__(*args)
