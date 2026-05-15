#!/usr/bin/env python3

"""
AmneziaWG / WireGuard monitoring collector

Возможности:
- Отслеживание online/offline состояния peer'ов
- Определение смены endpoint
- Определение изменения allowed_ips
- Запись JSON событий
- Хранение текущего состояния peer'ов
- Поддержка alias-имен устройств
"""

import json
import os
import subprocess
import time

from datetime import datetime
from pathlib import Path


# -------------------------------------------------------------------
# КОНФИГУРАЦИЯ
# -------------------------------------------------------------------

PROJECT_DIR = Path(__file__).resolve().parent
ENV_FILE = PROJECT_DIR / ".env"


def load_env_file(path):
    """
    Загружает простые KEY=VALUE строки из .env, не перезаписывая уже
    заданные переменные окружения.
    """

    if not path.exists():
        return

    with open(path, "r") as f:
        for raw_line in f:
            line = raw_line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


load_env_file(ENV_FILE)

# Имя Docker контейнера с AmneziaWG
CONTAINER = os.environ.get("AMNEZIA_MONITOR_CONTAINER", "amnezia-awg2")

# Базовая директория monitor
BASE_DIR = Path(os.environ.get("AMNEZIA_MONITOR_BASE_DIR", "/opt/amnezia-monitor"))

# Runtime файлы
STATE_FILE = BASE_DIR / "state.json"
LOG_FILE = BASE_DIR / "logs/events.jsonl"
PEERS_FILE = BASE_DIR / "peers.json"

# Peer считается offline если handshake старше этого значения
OFFLINE_THRESHOLD = int(os.environ.get("AMNEZIA_MONITOR_OFFLINE_THRESHOLD", "90"))


# -------------------------------------------------------------------
# ИНИЦИАЛИЗАЦИЯ ДИРЕКТОРИЙ
# -------------------------------------------------------------------

BASE_DIR.mkdir(exist_ok=True)
(BASE_DIR / "logs").mkdir(exist_ok=True)

# Создаём state файл если отсутствует
if not STATE_FILE.exists():
    STATE_FILE.write_text("{}")

# Создаём log файл если отсутствует
if not LOG_FILE.exists():
    LOG_FILE.touch()


# -------------------------------------------------------------------
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# -------------------------------------------------------------------

def load_json(path, default):
    """
    Безопасная загрузка JSON файла.

    Возвращает:
        распарсенный JSON объект
        ИЛИ default значение при ошибке
    """

    try:
        with open(path, "r") as f:
            return json.load(f)

    except Exception:
        return default


def save_json(path, data):
    """
    Сохраняет JSON объект в файл.
    """

    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def log_event(event):
    """
    Добавляет JSON событие в лог.

    Формат:
        один JSON объект на строку (JSONL)
    """

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")


def get_peer_name(peer_key):
    """
    Получает alias peer'а из peers.json.

    Пример:
        {
            "public_key": "iphone"
        }

    Если alias отсутствует:
        возвращает original public key.
    """

    peers = load_json(PEERS_FILE, {})

    return peers.get(peer_key, peer_key)


# -------------------------------------------------------------------
# WIREGUARD
# -------------------------------------------------------------------

def get_wg_dump():
    """
    Выполняет команду:

        docker exec <container> wg show all dump

    Возвращает:
        список строк output
    """

    result = subprocess.run(
        [
            "docker",
            "exec",
            CONTAINER,
            "wg",
            "show",
            "all",
            "dump",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout.strip().splitlines()


def parse_peers(lines):
    """
    Парсит WireGuard dump в структурированный словарь peer'ов.

    Возвращает:
        {
            peer_key: {
                endpoint,
                allowed_ips,
                handshake,
                rx,
                tx,
                online
            }
        }
    """

    peers = {}

    current_ts = int(time.time())

    # Первая строка содержит metadata интерфейса
    # Пропускаем её
    for line in lines[1:]:

        parts = line.split("\t")

        # Невалидная строка
        if len(parts) < 8:
            continue

        (
            interface,
            public_key,
            preshared_key,
            endpoint,
            allowed_ips,
            handshake,
            rx,
            tx,
            *rest,
        ) = parts

        # Определяем online статус
        online = False

        try:
            handshake = int(handshake)

            # Свежий handshake = peer online
            if current_ts - handshake < OFFLINE_THRESHOLD:
                online = True

        except Exception:
            handshake = 0

        peers[public_key] = {
            "endpoint": endpoint,
            "allowed_ips": allowed_ips,
            "handshake": handshake,
            "rx": int(rx),
            "tx": int(tx),
            "online": online,
        }

    return peers


# -------------------------------------------------------------------
# СОБЫТИЯ
# -------------------------------------------------------------------

def emit_event(event_type, peer, extra=None):
    """
    Создаёт и записывает event объект.

    Примеры событий:
        connected
        disconnected
        endpoint_changed
        handshake
    """

    if extra is None:
        extra = {}

    payload = {
        "time": datetime.utcnow().isoformat(),
        "event": event_type,
        "peer": get_peer_name(peer),
    }

    payload.update(extra)

    log_event(payload)


def compare_states(old_state, new_state):
    """
    Сравнивает предыдущее и текущее состояние peer'ов.

    Генерирует события:
    - handshake
    - connect
    - disconnect
    - endpoint change
    - allowed_ips change
    """

    for peer, new_data in new_state.items():

        old_data = old_state.get(peer)

        # -----------------------------------------------------------
        # ПЕРВОЕ ПОДКЛЮЧЕНИЕ
        # -----------------------------------------------------------

        if old_data is None and new_data["online"]:

            emit_event(
                "connected",
                peer,
                {
                    "endpoint": new_data["endpoint"],
                    "allowed_ips": new_data["allowed_ips"],
                },
            )

            continue

        if old_data is None:
            continue

        # -----------------------------------------------------------
        # НОВЫЙ HANDSHAKE
        # -----------------------------------------------------------

        if old_data["handshake"] != new_data["handshake"]:

            emit_event(
                "handshake",
                peer,
                {
                    "endpoint": new_data["endpoint"],
                },
            )

        # -----------------------------------------------------------
        # СМЕНА ENDPOINT
        # -----------------------------------------------------------

        if old_data["endpoint"] != new_data["endpoint"]:

            emit_event(
                "endpoint_changed",
                peer,
                {
                    "old_endpoint": old_data["endpoint"],
                    "new_endpoint": new_data["endpoint"],
                },
            )

        # -----------------------------------------------------------
        # ИЗМЕНЕНИЕ ALLOWED IPS
        # -----------------------------------------------------------

        if old_data["allowed_ips"] != new_data["allowed_ips"]:

            emit_event(
                "allowed_ips_changed",
                peer,
                {
                    "old_allowed_ips": old_data["allowed_ips"],
                    "new_allowed_ips": new_data["allowed_ips"],
                },
            )

        # -----------------------------------------------------------
        # PEER СТАЛ ONLINE
        # -----------------------------------------------------------

        if not old_data["online"] and new_data["online"]:

            emit_event(
                "connected",
                peer,
                {
                    "endpoint": new_data["endpoint"],
                },
            )

        # -----------------------------------------------------------
        # PEER СТАЛ OFFLINE
        # -----------------------------------------------------------

        if old_data["online"] and not new_data["online"]:

            emit_event(
                "disconnected",
                peer,
                {
                    "endpoint": old_data["endpoint"],
                },
            )


# -------------------------------------------------------------------
# MAIN
# -------------------------------------------------------------------

def main():
    """
    Основной workflow collector'а.

    Схема работы:
        загрузка предыдущего state
            ↓
        получение WireGuard dump
            ↓
        парсинг peer'ов
            ↓
        сравнение состояний
            ↓
        сохранение нового state
    """

    # Загружаем предыдущее состояние peer'ов
    old_state = load_json(STATE_FILE, {})

    # Получаем WireGuard dump
    lines = get_wg_dump()

    # Парсим текущее состояние peer'ов
    new_state = parse_peers(lines)

    # Сравниваем состояния и генерируем события
    compare_states(old_state, new_state)

    # Сохраняем новое состояние
    save_json(STATE_FILE, new_state)


if __name__ == "__main__":
    main()
