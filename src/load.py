import sqlite3
from pathlib import Path

DB_PATH = Path("data/processed/security.db")


def load_events(df, db_path=DB_PATH):
    """Salva a tabela de eventos em um banco SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        df.to_sql("auth_events", conn, if_exists="replace", index=False)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON auth_events(ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON auth_events(timestamp)")
        conn.commit()
    finally:
        conn.close()
    return db_path


if __name__ == "__main__":
    from extract import read_log
    from transform import to_dataframe

    df = to_dataframe(read_log())
    path = load_events(df)

    conn = sqlite3.connect(path)
    total = conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0]
    print(f"{total} eventos salvos em {path}")
    print()
    print("Top IPs com falhas (consulta SQL):")
    query = """
        SELECT ip, COUNT(*) AS falhas
        FROM auth_events
        WHERE success = 0
        GROUP BY ip
        ORDER BY falhas DESC
        LIMIT 5
    """
    for ip, falhas in conn.execute(query):
        print(f"  {ip}: {falhas}")
    conn.close()