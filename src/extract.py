from pathlib import Path


def read_log(path="data/raw/auth.log"):
    """Lê o arquivo de log e devolve uma lista de linhas."""
    return Path(path).read_text(encoding="utf-8").splitlines()