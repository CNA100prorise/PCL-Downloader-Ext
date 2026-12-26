#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Native messaging host：供扩展「启动本地助手」按钮调用。

协议：stdin/stdout 各消息为 4 字节小端长度 + UTF-8 JSON。
支持 action = status / start（可带 port，默认 47821）。
优先使用便携目录的 python\\python.exe，否则回退源码目录的 .venv。
"""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PORT = 47821
HOST = '127.0.0.1'


def read_message():
    raw = sys.stdin.buffer.read(4)
    if len(raw) < 4:
        return None
    length = struct.unpack('@I', raw)[0]
    if length <= 0 or length > 1024 * 1024:
        return None
    data = sys.stdin.buffer.read(length)
    try:
        return json.loads(data.decode('utf-8'))
    except Exception:
        return None


def send_message(payload: dict):
    data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
    sys.stdout.buffer.write(struct.pack('@I', len(data)) + data)
    sys.stdout.buffer.flush()


def port_open(port: int) -> bool:
    try:
        with socket.create_connection((HOST, port), timeout=0.35):
            return True
    except OSError:
        return False


def find_python() -> str:
    portable = os.path.join(BASE, 'python', 'python.exe')
    if os.path.isfile(portable):
        return portable
    venv = os.path.join(BASE, '.venv', 'Scripts', 'python.exe')
    if os.path.isfile(venv):
        return venv
    return ''


def start_helper(port: int):
    if port_open(port):
        return True, 'already_running'
    python_exe = find_python()
    script = os.path.join(BASE, 'scanner_helper.py')
    if not python_exe or not os.path.isfile(script):
        return False, 'missing_runtime'
    creationflags = 0
    if hasattr(subprocess, 'CREATE_NO_WINDOW'):
        creationflags = subprocess.CREATE_NO_WINDOW
    log_path = os.path.join(BASE, 'helper.log')
    try:
        log = open(log_path, 'ab')
    except OSError:
        log = subprocess.DEVNULL
    try:
        subprocess.Popen(
            [python_exe, script, '--port', str(port)],
            cwd=BASE,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            creationflags=creationflags,
            close_fds=True,
        )
    except Exception as exc:
        return False, f'spawn_failed: {exc}'
    finally:
        try:
            if log is not subprocess.DEVNULL:
                log.close()
        except Exception:
            pass
    deadline = time.time() + 30.0
    while time.time() < deadline:
        if port_open(port):
            return True, 'started'
        time.sleep(0.15)
    return False, 'start_timeout'


def main():
    msg = read_message() or {}
    action = str(msg.get('action') or 'start')
    try:
        port = int(msg.get('port') or DEFAULT_PORT)
        if not (1024 <= port <= 65535):
            port = DEFAULT_PORT
    except Exception:
        port = DEFAULT_PORT

    if action == 'status':
        running = port_open(port)
        send_message({'ok': True, 'running': running, 'port': port})
        return
    if action == 'ping':
        send_message({'ok': True, 'pong': True, 'pid': os.getpid()})
        return
    ok, status = start_helper(port)
    send_message({'ok': ok, 'status': status, 'port': port})


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:  # 防止协议断掉后扩展一直等待
        try:
            send_message({'ok': False, 'error': str(exc)})
        except Exception:
            pass
