import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)  # mesmo resultado toda vez que rodar

OUTPUT = Path("data/raw/auth.log")
USERS = ["gabriel", "maria", "joao", "ana", "carlos"]
INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 20)]
ATTACKER_IPS = ["185.220.101.5", "45.155.205.10", "91.240.118.22"]
ATTACK_USERS = ["root", "admin", "test", "oracle", "ubuntu"]


def fmt(ts, msg):
    pid = random.randint(1000, 9999)
    return ts, f"{ts:%Y-%m-%d %H:%M:%S} srv01 sshd[{pid}]: {msg}"


def normal_events(start, days):
    events = []
    for d in range(days):
        day = start + timedelta(days=d)
        for _ in range(random.randint(30, 50)):
            ts = day.replace(
                hour=random.randint(8, 18),
                minute=random.randint(0, 59),
                second=random.randint(0, 59),
            )
            user = random.choice(USERS)
            ip = random.choice(INTERNAL_IPS)
            port = random.randint(40000, 65000)
            if random.random() < 0.08:  # erro de digitação da senha
                msg = f"Failed password for {user} from {ip} port {port} ssh2"
            else:
                msg = f"Accepted password for {user} from {ip} port {port} ssh2"
            events.append(fmt(ts, msg))
    return events


def brute_force(start_ts, ip, attempts, success=False):
    events = []
    ts = start_ts
    for _ in range(attempts):
        ts += timedelta(seconds=random.randint(1, 3))
        user = random.choice(ATTACK_USERS)
        port = random.randint(40000, 65000)
        events.append(fmt(ts, f"Failed password for {user} from {ip} port {port} ssh2"))
    if success:
        ts += timedelta(seconds=2)
        events.append(fmt(ts, f"Accepted password for root from {ip} port 51234 ssh2"))
    return events


def main():
    start = datetime(2026, 12, 1)
    events = normal_events(start, days=7)

    # Ataque 1: brute force que falha
    events += brute_force(datetime(2026, 12, 3, 2, 14, 0), ATTACKER_IPS[0], 60)
    # Ataque 2: brute force que TEM SUCESSO (o mais perigoso)
    events += brute_force(datetime(2026, 12, 5, 4, 40, 0), ATTACKER_IPS[1], 45, success=True)
    # Ataque 3: poucas tentativas espalhadas (mais difícil de achar)
    events += brute_force(datetime(2026, 12, 6, 23, 5, 0), ATTACKER_IPS[2], 12)
    # Login suspeito: usuário legítimo, IP externo, de madrugada
    events.append(fmt(datetime(2026, 12, 4, 3, 12, 33),
                      f"Accepted password for maria from {ATTACKER_IPS[2]} port 50022 ssh2"))

    events.sort(key=lambda e: e[0])  # ordena por horário
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("\n".join(line for _, line in events) + "\n", encoding="utf-8")
    print(f"{len(events)} linhas geradas em {OUTPUT}")


if __name__ == "__main__":
    main()