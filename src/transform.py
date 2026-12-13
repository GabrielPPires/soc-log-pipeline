import re

import pandas as pd

PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd\[(?P<pid>\d+)\]: "
    r"(?P<result>Accepted|Failed) password for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)


def to_dataframe(lines):
    """Converte linhas de log em uma tabela (DataFrame) organizada."""
    rows = []
    for line in lines:
        match = PATTERN.match(line)
        if match:
            rows.append(match.groupdict())

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["pid"] = df["pid"].astype(int)
    df["port"] = df["port"].astype(int)
    df["success"] = df["result"] == "Accepted"
    df["hour"] = df["timestamp"].dt.hour
    df["is_internal"] = df["ip"].str.startswith("192.168.")
    return df.drop(columns=["result"])


if __name__ == "__main__":
    from extract import read_log

    lines = read_log()
    df = to_dataframe(lines)
    df.to_csv("data/processed/events.csv", index=False)

    print(f"{len(lines)} linhas lidas, {len(df)} eventos processados")
    print(df.head())
    print()
    print("Falhas por IP (top 5):")
    print(df[~df["success"]].groupby("ip").size().sort_values(ascending=False).head(5))