# -*- coding: utf-8 -*-
r"""
Configurador do Telegram do Aegis SOAR.
Uso simples (sem colar nada):
    .\.venv\Scripts\python.exe tools\configurar_telegram.py
Le o token que esta no config/settings.yaml, confere, e fica esperando
voce mandar 'oi' pro bot para pegar o chat_id. Nao imprime o token.
Rode com o servidor Aegis DESLIGADO.
"""
import sys
import re
import json
import time
import pathlib

CFG = pathlib.Path(__file__).resolve().parent.parent / "config" / "settings.yaml"


def _set_line(text, key, value, quoted=True):
    val = f'"{value}"' if quoted else str(value)
    pat = (r'(?m)^(\s*' + re.escape(key) + r':\s*)"[^"]*"') if quoted \
        else (r'(?m)^(\s*' + re.escape(key) + r':\s*)\S+')
    return re.subn(pat, lambda m: m.group(1) + val, text, count=1)


def read_token(text):
    m = re.search(r'(?m)^\s*bot_token:\s*"([^"]*)"', text)
    return (m.group(1).strip() if m else "")


def get_updates(token):
    url = f"https://api.telegram.org/bot{token}/getUpdates"
    try:
        import httpx
        return httpx.get(url, timeout=20).json()
    except ImportError:
        import urllib.request
        with urllib.request.urlopen(url, timeout=20) as r:
            return json.loads(r.read())


def main():
    if not CFG.exists():
        print(f"Nao achei {CFG}")
        return 1
    text = CFG.read_text(encoding="utf-8")

    # token: argumento > tools/token.txt > settings.yaml
    TOKENFILE = pathlib.Path(__file__).resolve().parent / "token.txt"
    if len(sys.argv) > 1:
        token = sys.argv[1]
    elif TOKENFILE.exists() and ":" in TOKENFILE.read_text(encoding="utf-8"):
        token = TOKENFILE.read_text(encoding="utf-8")
    else:
        token = read_token(text)
    token = token.strip().strip('"').strip("'")
    if ":" not in token or len(token) < 20:
        print("Nao achei um token valido no settings.yaml.")
        print("Peca ajuda pro Claude colocar o token, ou rode passando ele como argumento.")
        return 1

    # garante token gravado + telegram ligado
    text, _ = _set_line(text, "bot_token", token, quoted=True)
    # liga o enabled DENTRO do bloco telegram (ha outros 'enabled:' no arquivo)
    mblk = re.search(r'(?ms)^(telegram:.*?)(?=^\S|\Z)', text)
    if mblk:
        blk2, _ = re.subn(r'(?m)^(\s*enabled:\s*)\S+', lambda mm: mm.group(1)+"true", mblk.group(1), count=1)
        text = text[:mblk.start()] + blk2 + text[mblk.end():]
    CFG.write_text(text, encoding="utf-8")
    try:
        TOKENFILE.write_text("", encoding="utf-8")  # nao deixa a senha solta
    except Exception:
        pass

    print("Conferindo o token com o Telegram...")
    try:
        payload = get_updates(token)
    except Exception as e:
        print(f"Erro de rede: {e}")
        return 1
    if not payload.get("ok"):
        print(f"O Telegram RECUSOU o token: {payload.get('description')}")
        print("-> O token nao vale mais. Pegue o ATUAL no BotFather com /token.")
        return 1
    print("Token valido! :)\n")

    print(">>> AGORA abra  t.me/aegis_carap_bot  e mande 'oi' pro bot. <<<")
    print("Estou esperando sua mensagem (ate 90s)...")

    chats = {}
    for _ in range(30):
        try:
            payload = get_updates(token)
        except Exception:
            time.sleep(3); continue
        for u in payload.get("result", []):
            msg = u.get("message") or u.get("edited_message") or {}
            chat = msg.get("chat") or {}
            if chat.get("id") is not None:
                chats[chat["id"]] = chat.get("first_name") or chat.get("title") or ""
        if chats:
            break
        print("  ...ainda esperando (mande 'oi' pro bot)")
        time.sleep(3)

    if not chats:
        print("\nNao recebi nenhuma mensagem. Confira que mandou 'oi' pro bot e rode de novo.")
        return 1

    last_id = list(chats.keys())[-1]
    nome = chats[last_id]
    text = CFG.read_text(encoding="utf-8")
    text, _ = _set_line(text, "chat_id", str(last_id), quoted=True)
    CFG.write_text(text, encoding="utf-8")

    print("\n" + "=" * 48)
    print(f"  chat_id = {last_id}   (conversa: {nome})")
    print("  Gravado no settings.yaml. TELEGRAM CONFIGURADO!")
    print("=" * 48)
    if len(chats) > 1:
        print("  Obs: achei mais de uma conversa:", chats)
    return 0


if __name__ == "__main__":
    sys.exit(main())
