import sqlite3
from pathlib import Path

import pandas as pd

DB_PATH = Path("data/processed/security.db")

# Limites das regras (ajuste à vontade e veja os alertas mudarem)
FAIL_THRESHOLD = 10      # falhas...
WINDOW = "10min"         # ...dentro dessa janela de tempo
NIGHT_HOURS = range(0, 6)  # madrugada: 00h as 05h


def read_events(db_path=DB_PATH):
    """Lê os eventos do banco SQLite."""
    conn = sqlite3.connect(db_path)
    try:
        df = pd.read_sql("SELECT * FROM auth_events", conn, parse_dates=["timestamp"])
    finally:
        conn.close()
    df["success"] = df["success"].astype(bool)
    df["is_internal"] = df["is_internal"].astype(bool)
    return df


def detect_brute_force(df):
    """Regra 1: muitas falhas de um mesmo IP em pouco tempo."""
    alerts = []
    fails = df[~df["success"]].sort_values("timestamp")
    for ip, group in fails.groupby("ip"):
        counts = pd.Series(1, index=group["timestamp"]).rolling(WINDOW).count()
        if counts.max() >= FAIL_THRESHOLD:
            alerts.append({
                "rule": "brute_force",
                "severity": "HIGH",
                "ip": ip,
                "user": ", ".join(sorted(group["user"].unique())),
                "timestamp": group["timestamp"].min(),
                "detail": f"{len(group)} falhas de login ({int(counts.max())} em {WINDOW})",
            })
    return alerts


def detect_compromise(df, brute_ips):
    """Regra 2: login com SUCESSO vindo de um IP que fez brute force antes."""
    alerts = []
    for ip in brute_ips:
        ip_events = df[df["ip"] == ip]
        first_fail = ip_events.loc[~ip_events["success"], "timestamp"].min()
        wins = ip_events[ip_events["success"] & (ip_events["timestamp"] >= first_fail)]
        for _, row in wins.iterrows():
            alerts.append({
                "rule": "success_after_brute_force",
                "severity": "CRITICAL",
                "ip": ip,
                "user": row["user"],
                "timestamp": row["timestamp"],
                "detail": "login bem-sucedido depois de brute force: possível invasão",
            })
    return alerts


def detect_external_night_login(df):
    """Regra 3: login com sucesso de IP externo na madrugada."""
    hits = df[df["success"] & ~df["is_internal"] & df["hour"].isin(NIGHT_HOURS)]
    return [
        {
            "rule": "external_night_login",
            "severity": "MEDIUM",
            "ip": row["ip"],
            "user": row["user"],
            "timestamp": row["timestamp"],
            "detail": f"login de IP externo as {row['hour']:02d}h",
        }
        for _, row in hits.iterrows()
    ]


def run_detection(df):
    brute = detect_brute_force(df)
    brute_ips = [a["ip"] for a in brute]
    alerts = brute + detect_compromise(df, brute_ips) + detect_external_night_login(df)
    columns = ["rule", "severity", "ip", "user", "timestamp", "detail"]
    return pd.DataFrame(alerts, columns=columns).sort_values("timestamp").reset_index(drop=True)


def save_alerts(alerts, db_path=DB_PATH):
    conn = sqlite3.connect(db_path)
    try:
        alerts.to_sql("alerts", conn, if_exists="replace", index=False)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    events = read_events()
    alerts = run_detection(events)
    save_alerts(alerts)

    print(f"{len(events)} eventos analisados, {len(alerts)} alertas gerados")
    print()
    for _, a in alerts.iterrows():
        print(f"[{a['severity']}] {a['timestamp']:%d/%m %H:%M} {a['rule']}")
        print(f"    IP {a['ip']} | usuario(s): {a['user']}")
        print(f"    {a['detail']}")