
import json
from pathlib import Path

import pandas as pd


def load_json(file_path: str) -> list[dict]:
    """
    Load security alerts from a JSON file.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    # Accept either a list or an object containing "alerts".
    if isinstance(data, dict):
        data = data.get("alerts")

    if not isinstance(data, list):
        raise TypeError(
            "JSON must contain a list of alerts "
            "or an object with an 'alerts' list."
        )

    if not all(isinstance(alert, dict) for alert in data):
        raise ValueError("Every alert must be a JSON object.")

    return data


def load_csv(file_path: str) -> list[dict]:
    """
    Load security alerts from a CSV file.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    dataframe = pd.read_csv(path)

    return dataframe.to_dict(orient="records")


def load_alerts(file_path: str) -> list[dict]:
    """
    Automatically select the loader based on file extension.
    """

    extension = Path(file_path).suffix.lower()

    if extension == ".json":
        return load_json(file_path)

    if extension == ".csv":
        return load_csv(file_path)

    raise ValueError(
        f"Unsupported file format: {extension}. "
        "Only JSON and CSV are supported."
    )
