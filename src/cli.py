"""Gerencia as chaves de API do Aegis SOAR.

Uso:
    python -m src.cli criar <nome> <papel>     papel: analyst | viewer | sensor
    python -m src.cli criar <nome> <papel> --salvar-em <arquivo .env>
        grava a chave como AEGIS_API_KEY no arquivo, sem mostrá-la na tela
    python -m src.cli listar
    python -m src.cli revogar <nome ou prefixo>
"""
from __future__ import annotations

import sys
from pathlib import Path

from src.config import load_settings
from src.security.auth import KeyStore, Role


def save_to_env(path: Path, token: str) -> None:
    """Grava AEGIS_API_KEY=<token> no .env, substituindo a linha se ela já existir."""
    lines = path.read_text(encoding="utf-8-sig").splitlines() if path.exists() else []
    new_line = f"AEGIS_API_KEY={token}"
    for i, line in enumerate(lines):
        if line.strip().startswith("AEGIS_API_KEY="):
            lines[i] = new_line
            break
    else:
        lines.append(new_line)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    settings = load_settings()
    if not settings.database or settings.database == ":memory:":
        print("Defina storage.database em config/settings.yaml para guardar chaves.")
        return 1
    store = KeyStore(settings.database)
    cmd = argv[0] if argv else ""

    if cmd == "criar" and len(argv) == 5 and argv[3] == "--salvar-em":
        env_path = Path(argv[4])
        if not env_path.parent.is_dir():
            print(f"Pasta não encontrada: {env_path.parent}")
            return 1
        try:
            token = store.create(argv[1], argv[2])
        except ValueError:
            print(f"Papel inválido. Use: {', '.join(r.value for r in Role)}")
            return 1
        save_to_env(env_path, token)
        print(f"Chave criada para '{argv[1]}' ({argv[2]}) e gravada em {env_path} (não exibida).")
        return 0

    if cmd == "criar" and len(argv) == 3:
        try:
            token = store.create(argv[1], argv[2])
        except ValueError:
            print(f"Papel inválido. Use: {', '.join(r.value for r in Role)}")
            return 1
        print(f"Chave criada para '{argv[1]}' ({argv[2]}). Guarde agora, ela não aparece de novo:\n")
        print(f"    {token}\n")
        return 0

    if cmd == "listar":
        keys = store.list()
        if not keys:
            print("Nenhuma chave cadastrada.")
        for k in keys:
            status = "REVOGADA" if k["revoked"] else "ativa"
            print(f"{k['prefix']}…  {k['name']:<15} {k['role']:<8} {status:<8} último uso: {k['last_used'] or '-'}")
        return 0

    if cmd == "revogar" and len(argv) == 2:
        n = store.revoke(argv[1])
        print(f"{n} chave(s) revogada(s).")
        return 0 if n else 1

    print(__doc__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
