import atexit
import concurrent.futures
import errno
import heapq
import html
import ipaddress
import json
import math
import os
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

import bot_ext

N = chr(10)

# Загрузка учетных данных: EnvironmentFile (/etc/default/tg-bot) с чтением файла при запуске вне systemd.
# Извлекаем секреты через pop(), чтобы они не утекали в окружение дочерних процессов.
TOK = os.environ.pop("TG_BOT_TOKEN", "").strip()
os.environ.pop("VPNPI_GIT_TOKEN", None)
ADM = os.environ.get("TG_ADMIN_ID", "").strip()
if not TOK or not ADM:
    try:
        _env = bot_ext.load_env_file("/etc/default/tg-bot")
        TOK = TOK or _env.get("TG_BOT_TOKEN", "").strip()
        ADM = ADM or _env.get("TG_ADMIN_ID", "").strip()
    except Exception as e:
        sys.stderr.write(f"[init] Ошибка чтения /etc/default/tg-bot: {e}\n")

if not TOK or not ADM:
    sys.stderr.write("[init] Критическая ошибка: не заданы TG_BOT_TOKEN или TG_ADMIN_ID\n")
    sys.exit(1)

BTN_STATUS = f"{chr(0x1f4ca)} Статус"
BTN_NET = f"{chr(0x1f310)} VPN и DNS"
BTN_AI = f"{chr(0x26a1)} Узлы Xray"
BTN_DEVICES = f"{chr(0x1f4f1)} Устройства"
BTN_RULES = f"{chr(0x1f4dc)} Правила"
BTN_MANAGE = f"{chr(0x1f5a5)}{chr(0xfe0f)} Система"
BTN_HELP = f"{chr(0x2139)}{chr(0xfe0f)} Справка"

_BOT_RESTART_SERVICES = ("wg-quick@wg0", "AdGuardHome", "xray-ai", "tg-bot", "pi-dash")
_BOT_SERVICE_LABELS = {
    "wg-quick@wg0": "WireGuard (wg0)",
    "AdGuardHome": "AdGuard",
    "xray-ai": "Xray",
    "tg-bot": "Telegram-бот",
    "pi-dash": "Веб-панель",
}

REMOVE_KB = json.dumps({"remove_keyboard": True})

BOT_COMMANDS = [
    {"command": "status", "description": "Статус шлюза и главное меню"},
    {"command": "vpn", "description": "VPN (Штатный WG / Всё через Xray), профили и DNS"},
    {"command": "ai", "description": "Узлы Xray (ИИ, Fast, TG)"},
    {"command": "devices", "description": "Устройства в сети и обход VPN"},
    {"command": "rules", "description": "Правила маршрутизации доменов"},
    {"command": "diag", "description": "Диагностика и проверка связи"},
    {"command": "system", "description": "Система: логи, бэкапы, службы"},
    {"command": "updates", "description": "Обновления проекта, AdGuard Home и Xray-core"},
    {"command": "help", "description": "Справка и команды"},
]


def esc(value):
    """Жёстко экранирует произвольную строку для безопасной вставки в Telegram HTML."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _register_bot_commands():
    """Регистрирует список слэш-команд бота в Telegram через setMyCommands."""
    try:
        r = api("setMyCommands", {"commands": json.dumps(BOT_COMMANDS, ensure_ascii=False)})
        return isinstance(r, dict) and bool(r.get("ok"))
    except Exception as e:
        sys.stderr.write(f"[init] Ошибка setMyCommands: {_mask_tok(e)}\n")
        return False


_UI_MAX_PENDING = 32
_HEAVY_MAX_PENDING = 16
_UI_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="bot-ui")
_HEAVY_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=3, thread_name_prefix="bot-hv")
_ui_sem = threading.BoundedSemaphore(_UI_MAX_PENDING)
_heavy_sem = threading.BoundedSemaphore(_HEAVY_MAX_PENDING)


def _run_pool_task(pool_name, fn, args):
    try:
        return fn(*args)
    except Exception as e:
        tb = traceback.format_exc()
        sys.stderr.write(f"[{pool_name}] Необработанное исключение в {getattr(fn, '__name__', fn)}: {_mask_tok(e)}\n{_mask_tok(tb)}\n")
        return None


def _submit_bounded(pool, sem, pool_name, fn, args):
    if not sem.acquire(blocking=False):
        sys.stderr.write(f"[{pool_name}] Очередь задач переполнена — задача {getattr(fn, '__name__', fn)} отклонена\n")
        return False

    def _wrapped():
        try:
            return _run_pool_task(pool_name, fn, args)
        finally:
            sem.release()

    try:
        pool.submit(_wrapped)
        return True
    except Exception:
        sem.release()
        raise


def _ui(fn, *args):
    return _submit_bounded(_UI_POOL, _ui_sem, "bot-ui", fn, args)


def _heavy(fn, *args):
    return _submit_bounded(_HEAVY_POOL, _heavy_sem, "bot-hv", fn, args)


def load_devices():
    """Загружает базу устройств /etc/devices.json."""
    return bot_ext.load_devices()


def save_device(target, name):
    """Сохраняет ручное имя устройства в /etc/devices.json по IPv4 или MAC."""
    mac = bot_ext.resolve_device_mac(target)
    if not mac:
        return None
    ip = target.strip() if bot_ext.is_ipv4(target) else None
    return bot_ext.save_device_record(
        mac,
        name=name.strip()[:64],
        ip=ip,
        known=True,
        ignored=False,
        manual=True,
        last_seen=int(time.time()),
    )


TG_HOST = bot_ext.TG_HOST
TG_PROXY_HOST = bot_ext.TG_PROXY_HOST
TG_PROXY_PORT = bot_ext.TG_HTTP_PORT
_SSL_CTX = bot_ext._TG_SSL_CTX


class _IPv4HTTPSConnection(bot_ext.IPv4HTTPSConnection):
    def __init__(self, host, port=443, timeout=10.0, context=None):
        super().__init__(host, port=port, timeout=timeout, context=context or _SSL_CTX)


class _ProxyHTTPSConnection(bot_ext.ProxyHTTPSConnection):
    def __init__(self, proxy_host, proxy_port, target_host, target_port=443, timeout=10.0, context=None):
        super().__init__(proxy_host, proxy_port, target_host, target_port=target_port, timeout=timeout, context=context or _SSL_CTX)


_API_POOL = queue.LifoQueue(maxsize=4)
_API_EPOCH = 0
_POLL_LOCK = threading.Lock()
_POLL_CONN = None
_POLL_ACTIVE_CONN = None
_POLL_EPOCH = 0


def _close_conn(conn):
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _abort_conn(conn):
    """Аварийно прерывает активный сокет getUpdates через shutdown (close выполняет владеющий поток в api())."""
    if conn is None:
        return
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def reset_tg_conn_pool():
    """Закрывает все кэшированные и активное getUpdates соединения при смене маршрута Telegram."""
    global _POLL_CONN, _POLL_ACTIVE_CONN, _POLL_EPOCH, _API_EPOCH
    with _POLL_LOCK:
        _POLL_EPOCH += 1
        _API_EPOCH += 1
        c = _POLL_CONN
        _POLL_CONN = None
        c_active = _POLL_ACTIVE_CONN
        _POLL_ACTIVE_CONN = None
    _close_conn(c)
    _abort_conn(c_active)
    while True:
        try:
            c2 = _API_POOL.get_nowait()
        except queue.Empty:
            break
        _close_conn(c2)


def _open_direct_tg_conn(handshake_timeout=10.0):
    conn = _IPv4HTTPSConnection(TG_HOST, 443, timeout=handshake_timeout, context=_SSL_CTX)
    conn.connect()
    conn._via_proxy = False
    return conn


def _open_tg_conn(handshake_timeout=10.0, use_proxy=True, allow_direct=True):
    if use_proxy and TG_PROXY_HOST and TG_PROXY_PORT:
        pconn = None
        try:
            pconn = _ProxyHTTPSConnection(
                TG_PROXY_HOST, TG_PROXY_PORT, TG_HOST, 443,
                timeout=handshake_timeout, context=_SSL_CTX,
            )
            pconn.connect()
            pconn._via_proxy = True
            return pconn
        except Exception:
            _close_conn(pconn)
            if not allow_direct:
                raise
    if not allow_direct:
        raise RuntimeError("Прямое соединение запрещено в режиме Xray-All")
    return _open_direct_tg_conn(handshake_timeout=handshake_timeout)


def _do_tg_post(conn, path, body_bytes, read_timeout):
    conn.timeout = read_timeout
    if conn.sock is not None:
        conn.sock.settimeout(read_timeout)
    headers = {"Connection": "keep-alive"}
    if body_bytes is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request("POST", path, body=body_bytes, headers=headers)
    resp = conn.getresponse()
    data = resp.read(1048577)
    truncated = len(data) > 1048576
    if truncated:
        data = data[:1048576]
    raw = data.decode("utf-8", errors="replace")
    return resp.status, (bool(resp.will_close) or truncated), raw


def _mask_tok(text):
    s = str(text)
    if not TOK:
        return s
    return (
        s.replace(TOK, "***")
        .replace(TOK.replace(":", "%3A"), "***")
        .replace(TOK.replace(":", "%3a"), "***")
    )


def api(m, d=None):
    """Выполняет POST-запрос к Telegram Bot API через Keep-Alive пул (Xray HTTP-прокси или wg0)."""
    path = f"/bot{TOK}/{m}"
    body = urllib.parse.urlencode(d).encode() if d else b""
    is_poll = (m == "getUpdates")

    if is_poll:
        global _POLL_CONN, _POLL_ACTIVE_CONN
        read_to = float((d.get("timeout", 25) + 10) if (d and "timeout" in d) else 35)
        last_err = None
        force_direct = False
        for attempt in range(3):
            xall = bot_ext.xray_all_get_mode()
            want_proxy = (bot_ext.tg_get_mode() != "wg0" or xall)
            allow_direct = not xall
            try_proxy = False if (force_direct and allow_direct) else want_proxy
            with _POLL_LOCK:
                poll_epoch = _POLL_EPOCH
                conn = _POLL_CONN
                _POLL_CONN = None
            from_pool = False
            if conn is not None and getattr(conn, "_via_proxy", None) != try_proxy:
                _close_conn(conn)
                conn = None
            try:
                if conn is None or conn.sock is None:
                    _close_conn(conn)
                    conn = _open_tg_conn(handshake_timeout=10.0, use_proxy=try_proxy, allow_direct=allow_direct)
                else:
                    from_pool = True
                with _POLL_LOCK:
                    if _POLL_EPOCH != poll_epoch:
                        raise OSError("Маршрут Telegram изменён во время подключения getUpdates")
                    _POLL_ACTIVE_CONN = conn
                try:
                    status, will_close, raw = _do_tg_post(conn, path, body, read_to)
                finally:
                    with _POLL_LOCK:
                        if _POLL_ACTIVE_CONN is conn:
                            _POLL_ACTIVE_CONN = None
                keep = False
                if not will_close and getattr(conn, "_via_proxy", None) == want_proxy:
                    with _POLL_LOCK:
                        if _POLL_EPOCH == poll_epoch and _POLL_CONN is None:
                            _POLL_CONN = conn
                            keep = True
                if not keep:
                    _close_conn(conn)
                return _parse_api_response(m, status, raw)
            except Exception as e:
                with _POLL_LOCK:
                    epoch_changed = (_POLL_EPOCH != poll_epoch)
                if epoch_changed:
                    force_direct = False
                elif getattr(conn, "_via_proxy", False) and not from_pool and allow_direct:
                    force_direct = True
                _close_conn(conn)
                last_err = e
                if attempt < 2:
                    time.sleep(0.15)
        sys.stderr.write(f"[api] Метод {m} завершился с ошибкой: {_mask_tok(last_err)}\n")
        return {}

    xall = bot_ext.xray_all_get_mode()
    want_proxy = (bot_ext.tg_get_mode() != "wg0" or xall)
    allow_direct = not xall
    read_to = 10.0
    last_err = None
    try_proxy = want_proxy
    for attempt in range(3):
        conn = None
        from_pool = False
        with _POLL_LOCK:
            api_epoch = _API_EPOCH
        try:
            while True:
                try:
                    cand = _API_POOL.get_nowait()
                except queue.Empty:
                    break
                if getattr(cand, "_via_proxy", None) == try_proxy and cand.sock is not None:
                    conn = cand
                    from_pool = True
                    break
                _close_conn(cand)
            if conn is None:
                conn = _open_tg_conn(handshake_timeout=10.0, use_proxy=try_proxy, allow_direct=allow_direct)
            status, will_close, raw = _do_tg_post(conn, path, body, read_to)
            keep = False
            if not will_close and getattr(conn, "_via_proxy", None) == want_proxy:
                with _POLL_LOCK:
                    if _API_EPOCH == api_epoch:
                        try:
                            _API_POOL.put_nowait(conn)
                            keep = True
                        except queue.Full:
                            pass
            if not keep:
                _close_conn(conn)
            return _parse_api_response(m, status, raw)
        except Exception as e:
            if getattr(conn, "_via_proxy", False) and not from_pool and allow_direct:
                try_proxy = False
            _close_conn(conn)
            last_err = e
            if attempt < 2:
                time.sleep(0.15)
    sys.stderr.write(f"[api] Метод {m} завершился с ошибкой: {_mask_tok(last_err)}\n")
    return {}


_BENIGN_400_BY_METHOD = {
    "deleteMessage": ("message to delete not found", "message can't be deleted"),
    "editMessageReplyMarkup": ("message to edit not found", "message can't be edited", "message is not modified"),
    "editMessageText": ("message to edit not found", "message is not modified"),
}


def _is_benign_api_400(method, status, desc):
    if status != 400:
        return False
    low = (desc or "").lower()
    if "not modified" in low:
        return True
    return any(pat in low for pat in _BENIGN_400_BY_METHOD.get(method, ()))


def _parse_api_response(m, status, raw):
    try:
        parsed = json.loads(raw) if raw else {}
    except Exception:
        parsed = None
    if status >= 400:
        if isinstance(parsed, dict):
            desc = str(parsed.get("description", ""))
            if not _is_benign_api_400(m, status, desc):
                err = _mask_tok(f"HTTP {status}: {desc or raw[:512]}")
                sys.stderr.write(f"[api] Метод {m} завершился с ошибкой: {err}\n")
            return parsed
        err = _mask_tok(f"HTTP {status}: {str(raw)[:512]}")
        sys.stderr.write(f"[api] Метод {m} завершился с ошибкой: {err}\n")
        return {}
    return parsed if isinstance(parsed, dict) else {}


HUB_MID_FILE = "/run/tg-hub.mid"
_hub_lock = threading.Lock()
_hub_send_lock = threading.Lock()
_hub_mid = None


def _get_hub_mid():
    """Возвращает сохранённый message_id постоянного хаба «Статус» (из памяти или /run/tg-hub.mid)."""
    global _hub_mid
    with _hub_lock:
        if _hub_mid is not None and _hub_mid > 0:
            return _hub_mid
        try:
            with open(HUB_MID_FILE, encoding="utf-8") as f:
                val = int(f.read().strip())
            if val > 0:
                _hub_mid = val
                return val
        except FileNotFoundError:
            pass
        except OSError as e:
            if e.errno != errno.ENOENT:
                sys.stderr.write(f"[hub] Ошибка чтения {HUB_MID_FILE}: {e}\n")
        except Exception as e:
            sys.stderr.write(f"[hub] Ошибка разбора {HUB_MID_FILE}: {e}\n")
        return None


def _set_hub_mid(mid):
    """Сохраняет message_id постоянного хаба «Статус» в память и /run/tg-hub.mid (0600)."""
    global _hub_mid
    try:
        mid_int = int(mid) if mid else 0
    except (TypeError, ValueError):
        mid_int = 0
    val = mid_int if mid_int > 0 else None
    with _hub_lock:
        _hub_mid = val
        try:
            if val is not None:
                bot_ext._atomic_write(HUB_MID_FILE, f"{val}{N}", mode=0o600, root_own=True)
            else:
                try:
                    os.unlink(HUB_MID_FILE)
                except FileNotFoundError:
                    pass
        except OSError as e:
            if e.errno != errno.ENOENT:
                sys.stderr.write(f"[hub] Ошибка записи {HUB_MID_FILE}: {e}\n")
        except Exception as e:
            sys.stderr.write(f"[hub] Ошибка сохранения {HUB_MID_FILE}: {e}\n")


def _is_hub_mid(mid):
    try:
        mid_int = int(mid)
    except (TypeError, ValueError):
        return False
    hub = _get_hub_mid()
    return hub is not None and mid_int == hub


# Единый фоновый поток для отложенного удаления сообщений через min-heap
del_heap = []
del_deadlines = {}
del_seq = 0
del_cv = threading.Condition()
_DEL_HEAP_MAX = 256
_DEL_RETRY_DELAYS = (30, 60, 120, 300)


def _is_too_old_for_delete(sent_ts, now_ts=None):
    if sent_ts is None:
        return False
    now_val = time.time() if now_ts is None else float(now_ts)
    return (now_val - float(sent_ts)) >= bot_ext.TG_DELETE_MAX_AGE_SEC


def _delete_one_message(mid, tries=0, sent_ts=None):
    """Удаляет сообщение в Telegram с проверкой 48ч-лимита, 429 retry_after и тихой очисткой 400."""
    if not mid:
        return
    if _is_too_old_for_delete(sent_ts):
        bot_ext.remove_tg_alerts([mid])
        return
    r = api("deleteMessage", {"chat_id": ADM, "message_id": mid})
    if isinstance(r, dict) and r.get("ok"):
        bot_ext.remove_tg_alerts([mid])
        return
    if isinstance(r, dict) and r.get("error_code") == 400:
        bot_ext.remove_tg_alerts([mid])
        return
    if isinstance(r, dict) and r.get("error_code") == 429:
        if tries < len(_DEL_RETRY_DELAYS):
            try:
                retry_after = int((r.get("parameters") or {}).get("retry_after") or 10)
            except (TypeError, ValueError):
                retry_after = 10
            retry_after = max(1, min(300, retry_after))
            dl(mid, delay=retry_after + 1, tries=tries + 1, sent_ts=sent_ts)
        else:
            bot_ext.remove_tg_alerts([mid])
        return
    if tries < len(_DEL_RETRY_DELAYS):
        dl(mid, delay=_DEL_RETRY_DELAYS[tries], tries=tries + 1, sent_ts=sent_ts)
    else:
        bot_ext.remove_tg_alerts([mid])


def dl_worker():
    """Фоновый воркер отложенного удаления временных сообщений бота."""
    while True:
        mid = None
        tries = 0
        sent_ts = None
        try:
            with del_cv:
                while not del_heap:
                    del_cv.wait()
                delete_at, seq, mid, tries = del_heap[0]
                cur = del_deadlines.get(mid)
                if cur is None or cur[1] != seq:
                    heapq.heappop(del_heap)
                    continue
                wait_sec = delete_at - time.monotonic()
                if wait_sec > 0:
                    del_cv.wait(timeout=wait_sec)
                    continue
                heapq.heappop(del_heap)
                del_deadlines.pop(mid, None)
                sent_ts = cur[2]
            _delete_one_message(mid, tries=tries, sent_ts=sent_ts)
        except Exception as e:
            sys.stderr.write(f"[dl_worker] Ошибка удаления сообщения {mid}: {e}\n")


def cancel_dl(mid):
    """Отменяет запланированное удаление сообщения mid."""
    if not mid:
        return
    try:
        mid_int = int(mid)
    except (TypeError, ValueError):
        return
    with del_cv:
        del_deadlines.pop(mid_int, None)
        del_cv.notify()


def dl(mid, delay=300, tries=0, sent_ts=None):
    """Планирует удаление сообщения mid через delay секунд с дедупликацией по message_id."""
    global del_seq
    if not mid:
        return
    try:
        mid_int = int(mid)
    except (TypeError, ValueError):
        return
    if mid_int <= 0:
        return
    hub = _get_hub_mid()
    if hub is not None and mid_int == hub:
        return
    delay_sec = max(0.0, float(delay))
    delete_at = time.monotonic() + delay_sec
    expired = False
    with del_cv:
        prev = del_deadlines.get(mid_int)
        if sent_ts is None and prev is not None:
            sent_ts = prev[2]
        if _is_too_old_for_delete(sent_ts):
            del_deadlines.pop(mid_int, None)
            expired = True
        else:
            if prev is not None and tries == 0 and prev[0] >= delete_at - 5.0:
                return
            if len(del_heap) >= _DEL_HEAP_MAX:
                del_heap[:] = [
                    item for item in del_heap
                    if del_deadlines.get(item[2], (None, None))[1] == item[1]
                ]
                heapq.heapify(del_heap)
                if len(del_heap) >= _DEL_HEAP_MAX:
                    evicted = heapq.heappop(del_heap)
                    ev_mid = evicted[2]
                    if del_deadlines.get(ev_mid, (None, None))[1] == evicted[1]:
                        del_deadlines.pop(ev_mid, None)
                    sys.stderr.write(f"[dl] Переполнение очереди удаления ({_DEL_HEAP_MAX}), вытеснена запись {ev_mid}\n")
            del_seq += 1
            del_deadlines[mid_int] = (delete_at, del_seq, sent_ts)
            heapq.heappush(del_heap, (delete_at, del_seq, mid_int, tries))
            del_cv.notify()
    if expired:
        bot_ext.remove_tg_alerts([mid_int])


def _strip_ack_markup(mid, base_kb):
    r = api(
        "editMessageReplyMarkup",
        {
            "chat_id": ADM,
            "message_id": mid,
            "reply_markup": json.dumps({"inline_keyboard": base_kb or []}),
        },
    )
    if isinstance(r, dict) and r.get("error_code") == 400:
        desc = str(r.get("description", "")).lower()
        if "message to edit not found" in desc:
            bot_ext.remove_tg_alerts([mid])
            cancel_dl(mid)


def _strip_ack_buttons_for_alerts(items):
    for item in items:
        try:
            _strip_ack_markup(item["mid"], item.get("base_kb") or [])
        except Exception as e:
            sys.stderr.write(f"[alerts] Ошибка снятия кнопки с {item.get('mid')}: {e}\n")


def _ack_single_alert(cq_id, cq_mid, cq_msg=None):
    """Отмечает конкретное уведомление прочитанным, снимает кнопку и ставит удаление через 5 минут."""
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"{chr(0x2705)} Прочитано · удалится через 5 мин"})
    try:
        mid_int = int(cq_mid)
    except (TypeError, ValueError):
        return
    if mid_int <= 0:
        return
    acked = bot_ext.ack_tg_alerts(mids=[mid_int])
    if acked:
        item = acked[0]
        base_kb = item.get("base_kb") or []
        sent_ts = item.get("sent_ts")
        has_btn = item.get("has_btn", True)
    else:
        msg_obj = cq_msg if isinstance(cq_msg, dict) else {}
        markup_obj = msg_obj.get("reply_markup") if isinstance(msg_obj.get("reply_markup"), dict) else {}
        raw_kb = markup_obj.get("inline_keyboard")
        base_kb = bot_ext.strip_alert_ack_from_kb(raw_kb)
        sent_ts = msg_obj.get("date")
        has_btn = raw_kb is not None
    dl(mid_int, delay=bot_ext.TG_ALERT_TTL_SEC, sent_ts=sent_ts)
    if has_btn:
        _strip_ack_markup(mid_int, base_kb)


def _ack_alerts_on_interaction(skip_markup_mid=None):
    """Запускает 5-минутное удаление всех непрочитанных уведомлений при любом действии админа."""
    acked = bot_ext.ack_tg_alerts()
    if not acked:
        return
    to_strip = []
    for item in acked:
        dl(item["mid"], delay=bot_ext.TG_ALERT_TTL_SEC, sent_ts=item.get("sent_ts"))
        if item.get("has_btn") and item["mid"] != skip_markup_mid:
            to_strip.append(item)
    if to_strip:
        _ui(_strip_ack_buttons_for_alerts, to_strip)


def _init_alerts_tracker():
    """Восстанавливает таймеры удаления прочитанных уведомлений после перезапуска бота."""
    now_ts = time.time()
    for item in bot_ext.get_pending_read_alerts(now_ts=now_ts):
        delay = max(1.0, float(item["delete_ts"] - now_ts))
        dl(item["mid"], delay=delay, sent_ts=item["sent_ts"])


_EPHEMERAL_DEFAULT_TTL_SEC = 300
_LONG_REPLY_TTL_SEC = 1800


def _send_tail_chunks(chunks, inline_kb=None, parse_mode="HTML", auto_dl=True, dl_delay=None):
    """Отправляет дополнительные чанки уже разбитого сообщения, ставя inline_kb строго на финальный чанк."""
    last_mid = None
    sent_ts = int(time.time())
    eff_delay = _EPHEMERAL_DEFAULT_TTL_SEC if dl_delay is None else dl_delay
    for idx, ch in enumerate(chunks):
        is_last = idx == len(chunks) - 1
        d = {"chat_id": ADM, "text": ch}
        if parse_mode:
            d["parse_mode"] = parse_mode
        if is_last and inline_kb is not None:
            d["reply_markup"] = json.dumps({"inline_keyboard": inline_kb})
        r = api("sendMessage", d)
        res_obj = r.get("result") if isinstance(r, dict) else None
        mid = res_obj.get("message_id") if (isinstance(r, dict) and r.get("ok") and isinstance(res_obj, dict)) else None
        if mid:
            if auto_dl or not is_last:
                dl(mid, delay=eff_delay, sent_ts=sent_ts)
            last_mid = mid
    return last_mid


def msg(t, k=False, inline_kb=None, silent=False, alert=None, remove_kb=False, dl_delay=None):
    """Отправляет HTML-сообщение администратору с безопасной разбивкой чанков, трекером алертов и автоудалением."""
    try:
        is_alert = bool(k and inline_kb is not None) if alert is None else bool(alert)
        eff_delay = _EPHEMERAL_DEFAULT_TTL_SEC if dl_delay is None else dl_delay
        chunks = bot_ext._split_tg_chunks(t)
        last_mid = None
        sent_ts = int(time.time())
        for idx, chunk in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            d = {"chat_id": ADM, "text": chunk, "parse_mode": "HTML"}
            if is_last and is_alert:
                d["reply_markup"] = json.dumps({"inline_keyboard": bot_ext.build_alert_inline_kb(inline_kb)})
            elif is_last and inline_kb:
                d["reply_markup"] = json.dumps({"inline_keyboard": inline_kb})
            elif is_last and (remove_kb or k):
                d["reply_markup"] = REMOVE_KB
            if silent:
                d["disable_notification"] = True
            r = api("sendMessage", d)
            res_obj = r.get("result") if isinstance(r, dict) else None
            mid = res_obj.get("message_id") if (isinstance(r, dict) and r.get("ok") and isinstance(res_obj, dict)) else None
            if mid:
                if is_alert:
                    bot_ext.register_tg_alert(mid, base_kb=inline_kb if is_last else None, has_btn=is_last, sent_ts=sent_ts)
                elif not k:
                    dl(mid, delay=eff_delay, sent_ts=sent_ts)
                if is_last and inline_kb:
                    _track_confirm_kb(mid, inline_kb)
                last_mid = mid
        return last_mid
    except Exception as e:
        sys.stderr.write(f"[msg] Ошибка отправки сообщения: {_mask_tok(e)}\n")
        return None


def send_alert(t, k=True, inline_kb=None, silent=False, is_html=False):
    """Отправляет фоновое уведомление/алерт с HTML-экранированием, кнопкой «✅ Прочитано» и TTL 5 мин."""
    body = t if is_html else esc(t)
    return msg(body, k=k, inline_kb=inline_kb, silent=silent, alert=True)


def edit_msg(mid, t, inline_kb=None, is_html=True, dl_delay=None):
    """Редактирует HTML-сообщение mid, хранит вечный хаб, делает plain fallback при 400 parse error и не плодит дубли."""
    body = t if is_html else esc(t)
    eff_delay = _EPHEMERAL_DEFAULT_TTL_SEC if dl_delay is None else dl_delay
    if not mid:
        return msg(body, inline_kb=inline_kb, dl_delay=eff_delay)
    is_hub = _is_hub_mid(mid)
    try:
        chunks = bot_ext._split_tg_chunks(body)
        first = chunks[0]
        d = {"chat_id": ADM, "message_id": mid, "text": first, "parse_mode": "HTML"}
        if inline_kb is not None and (len(chunks) == 1 or is_hub):
            d["reply_markup"] = json.dumps({"inline_keyboard": inline_kb})
        r = api("editMessageText", d)
        r_dict = r if isinstance(r, dict) else {}
        desc = str(r_dict.get("description") or "").lower()
        if r_dict.get("ok") or "not modified" in desc:
            bot_ext.ack_tg_alerts(mids=[mid])
            _track_confirm_kb(mid, inline_kb)
            if is_hub:
                cancel_dl(mid)
            else:
                dl(mid, delay=eff_delay)
            if len(chunks) > 1:
                _send_tail_chunks(
                    chunks[1:],
                    inline_kb=None if is_hub else inline_kb,
                    parse_mode="HTML",
                    auto_dl=True,
                    dl_delay=eff_delay,
                )
            return
        if r_dict.get("error_code") == 400 and "can't parse entities" in desc:
            d_plain = {"chat_id": ADM, "message_id": mid, "text": first}
            if inline_kb is not None and (len(chunks) == 1 or is_hub):
                d_plain["reply_markup"] = json.dumps({"inline_keyboard": inline_kb})
            r_plain = api("editMessageText", d_plain)
            rp_dict = r_plain if isinstance(r_plain, dict) else {}
            rp_desc = str(rp_dict.get("description") or "").lower()
            if rp_dict.get("ok") or "not modified" in rp_desc:
                bot_ext.ack_tg_alerts(mids=[mid])
                _track_confirm_kb(mid, inline_kb)
                if is_hub:
                    cancel_dl(mid)
                else:
                    dl(mid, delay=eff_delay)
                if len(chunks) > 1:
                    _send_tail_chunks(
                        chunks[1:],
                        inline_kb=None if is_hub else inline_kb,
                        parse_mode=None,
                        auto_dl=True,
                        dl_delay=eff_delay,
                    )
                return
            if rp_dict and rp_dict.get("error_code") != 429:
                cancel_dl(mid)
                bot_ext.remove_tg_alerts([mid])
                new_mid = _send_tail_chunks(chunks, inline_kb=inline_kb, parse_mode=None, auto_dl=not is_hub, dl_delay=eff_delay)
                if is_hub and new_mid:
                    cancel_dl(new_mid)
                    _set_hub_mid(new_mid)
            return
        # При сетевом сбое/таймауте api() возвращает {} и при 429 не плодим дубликаты в чат
        if r_dict and r_dict.get("error_code") != 429:
            cancel_dl(mid)
            bot_ext.remove_tg_alerts([mid])
            if is_hub:
                new_mid = msg(body, k=True, inline_kb=inline_kb, alert=False)
                if new_mid:
                    cancel_dl(new_mid)
                    _set_hub_mid(new_mid)
            else:
                msg(body, inline_kb=inline_kb, dl_delay=eff_delay)
    except Exception as e:
        sys.stderr.write(f"[edit_msg] Ошибка редактирования сообщения: {_mask_tok(e)}\n")


def _safe_msg(t, *args, **kwargs):
    """Адаптер для функций bot_ext, возвращающих plain text."""
    return msg(esc(t), *args, **kwargs)


def _safe_edit(mid, t, *args, **kwargs):
    """Адаптер редактирования для функций bot_ext, возвращающих plain text."""
    return edit_msg(mid, esc(t), *args, **kwargs)


def _send_or_replace_status_hub(remove_kb=False):
    """Удаляет старый хаб «Статус» (если есть), отправляет новый без постановки в dl() и сохраняет hub_mid."""
    with _hub_send_lock:
        old_mid = _get_hub_mid()
        if old_mid:
            cancel_dl(old_mid)
            try:
                api("deleteMessage", {"chat_id": ADM, "message_id": old_mid})
            except Exception:
                pass
        if remove_kb:
            rm_mid = msg(
                esc("✅ Пульт шлюза обновлён. Нижняя клавиатура отключена — всё управление в меню ниже."),
                k=False,
                remove_kb=True,
            )
            if rm_mid:
                dl(rm_mid, delay=15)
        new_mid = msg(get_status_text(), k=True, inline_kb=status_kb(), alert=False)
        if new_mid:
            _set_hub_mid(new_mid)
            cancel_dl(new_mid)
        return new_mid


def _send_start_hub():
    """Снимает устаревшую нижнюю клавиатуру и выводит постоянный HTML-хаб «Статус»."""
    return _send_or_replace_status_hub(remove_kb=True)


def status_kb():
    """Возвращает inline-клавиатуру главного хаба «Статус»."""
    return [
        [{"text": "🌐 VPN и DNS", "callback_data": "net:menu"}, {"text": "⚡ Узлы Xray", "callback_data": "ai:node:status"}],
        [{"text": "📱 Устройства", "callback_data": "devmac:page:1"}, {"text": "📜 Правила", "callback_data": "rule:list:1"}],
        [{"text": "🩺 Диагностика", "callback_data": "st:diag"}, {"text": "🖥️ Система", "callback_data": "sys:manage"}],
        [{"text": "🔄 Обновить", "callback_data": "st:refresh"}, {"text": "ℹ️ Справка", "callback_data": "nav:help"}],
    ]


def _ag_pause_remaining_sec():
    with _ag_pause_cv:
        until = ag_pause_until
        until_mono = ag_pause_until_mono
    if until > 0 and until_mono > 0:
        return int(until_mono - time.monotonic())
    return int(until - time.time())


def net_menu_data():
    """Формирует HTML-текст и клавиатуру меню «VPN и DNS»."""
    rem = _ag_pause_remaining_sec()
    if rem > 0:
        mins = max(1, (rem + 59) // 60)
        ag_line = f"{chr(0x1f6e1)}{chr(0xfe0f)} AdGuard: {chr(0x23f8)}{chr(0xfe0f)} На паузе (<code>~{mins} мин</code>)"
        ag_btn = {"text": "▶️ Вкл. AdGuard", "callback_data": "ag:resume"}
    else:
        ag_line = f"{chr(0x1f6e1)}{chr(0xfe0f)} AdGuard: {chr(0x1f7e2)} Активен"
        ag_btn = {"text": "⏸️ Пауза AdGuard", "callback_data": "ag:menu"}
    xall = bot_ext.xray_all_get_mode()
    xall_auto = bot_ext.xray_all_is_auto() if xall else False
    if xall and xall_auto:
        xall_line = "🌐 Сеть: <b>🚨 Всё через Xray (авто)</b>"
    elif xall:
        xall_line = "🌐 Сеть: <b>🚨 Всё через Xray (вручную)</b>"
    else:
        xall_line = "🌐 Сеть: <b>🛡️ Штатный (WG)</b>"
    fast_lbl = "Fast" if xall else "Fast (резерв)"
    fast_line = f"⚡ {fast_lbl}: <code>{esc(bot_ext.ai_fast_summary())}</code>"
    xall_btn = {"text": "🛡️ Вернуть WG" if xall else "🚨 Всё через Xray", "callback_data": "vpn:xall:toggle"}
    p2p_on = bot_ext.p2p_block_enabled()
    p2p_line = f"🚫 Блок торрентов: <code>{'ВКЛ' if p2p_on else 'ВЫКЛ'}</code>"
    p2p_btn = {"text": f"🚫 Блок торрентов: {'ВКЛ' if p2p_on else 'ВЫКЛ'}", "callback_data": "p2p:toggle"}
    txt = (
        f"<b>🌐 VPN и DNS</b>{N}"
        f"<blockquote>{xall_line}{N}{fast_line}{N}{ag_line}{N}{p2p_line}</blockquote>"
    )
    btns = [
        [xall_btn, {"text": "🛡️ Профили WG", "callback_data": "wg:profiles"}],
        [ag_btn, {"text": "🧹 Сброс DNS", "callback_data": "ag:flush"}],
        [p2p_btn, {"text": "🔄 Рестарт VPN", "callback_data": "vpn:ask"}],
        [{"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    return txt, btns


def manage_menu_data():
    """Формирует HTML-текст и клавиатуру меню «Система»."""
    txt = (
        f"<b>🖥️ Система</b>{N}"
        f"<blockquote>Логи, обновления, бэкапы, откат конфигов, управление службами и питанием.</blockquote>"
    )
    btns = [
        [{"text": "📋 Логи", "callback_data": "sys:logs:all"}, {"text": "🔄 Обновления", "callback_data": "act:updates"}],
        [{"text": "💾 Бэкап в чат", "callback_data": "sys:backup"}, {"text": "↩️ Откат конфига", "callback_data": "rb:menu"}],
        [{"text": "🔧 Службы и питание", "callback_data": "sys:svcmenu"}],
        [{"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    return txt, btns


def services_menu_data():
    """Формирует подменю управления всеми службами шлюза и питанием."""
    txt = (
        f"<b>🔧 Службы и питание</b>{N}"
        f"<blockquote>Точечный перезапуск служб и управление питанием шлюза.</blockquote>"
    )
    btns = [
        [
            {"text": "🔄 wg0", "callback_data": "svc:ask:wg-quick@wg0"},
            {"text": "🔄 AdGuard", "callback_data": "svc:ask:AdGuardHome"},
            {"text": "🔄 xray-ai", "callback_data": "svc:ask:xray-ai"},
        ],
        [
            {"text": "🔄 tg-bot", "callback_data": "svc:ask:tg-bot"},
            {"text": "🔄 Веб-панель", "callback_data": "svc:ask:pi-dash"},
        ],
        [
            {"text": "♻️ Ребут", "callback_data": "pi:ask"},
            {"text": "🔌 Выключить", "callback_data": "sys:poweroff"},
        ],
        [
            {"text": "◀️ Система", "callback_data": "sys:manage"},
            {"text": "◀️ Статус", "callback_data": "st:refresh"},
        ],
    ]
    return txt, btns


def wg_profiles_menu_data():
    """Формирует HTML-список профилей WireGuard для переключения в 1 клик."""
    info = bot_ext.wg_list_profiles()
    active = str(info.get("active") or "")
    profiles = list(info.get("profiles") or [])
    hint = f"{N}{chr(0x1f4a1)} Добавить профиль: отправьте <code>.conf</code> с подписью «<code>профиль имя</code>»"
    if not profiles:
        txt = (
            f"<b>🛡️ Профили WireGuard</b>{N}"
            f"<blockquote>Профилей пока нет.</blockquote>"
            f"{hint}"
        )
        btns = [
            [{"text": "🔄 Обновить", "callback_data": "wg:profiles"}],
            [{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
        ]
        return txt, btns
    act_lbl = active or "не выбран"
    txt = (
        f"<b>🛡️ Профили WireGuard</b>{N}"
        f"<blockquote>Активный: <code>{esc(act_lbl)}</code>{N}"
        f"Нажмите на профиль, чтобы переключиться. Если не поднимется — вернём прежний.</blockquote>"
        f"{hint}"
    )
    btns = []
    for name in profiles:
        is_act = (name == active)
        cb = f"wg:prof:{name}"
        if len(f"wg:prof:go:{name}".encode("utf-8")) > 64:
            continue
        btns.append([{"text": f"{'✅ ' if is_act else '• '}{name}", "callback_data": cb}])
    btns.append([{"text": "🔄 Обновить", "callback_data": "wg:profiles"}])
    btns.append([{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    return txt, btns


def net_top_data(limit=10, back="diag"):
    """Формирует HTML-сводку самых активных устройств в сети (conntrack)."""
    rows = bot_ext.get_net_top(limit=limit)
    if back == "probe":
        refresh_cb = "st:nettop:probe"
        back_btn = {"text": "◀️ Проверка связи", "callback_data": "st:probe"}
    else:
        refresh_cb = "st:nettop"
        back_btn = {"text": "◀️ Диагностика", "callback_data": "st:diag"}
    btns = [
        [{"text": "🔄 Обновить", "callback_data": refresh_cb}],
        [back_btn, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    if not rows:
        return (
            f"<b>📊 Кто шумит в сети</b>{N}"
            f"<blockquote>Активных подключений сейчас нет.</blockquote>",
            btns,
        )
    lines = []
    for idx, r in enumerate(rows, 1):
        nm = esc(r.get("name") or r.get("ip") or "?")
        ip = esc(r.get("ip") or "")
        byp = " · <i>мимо VPN</i>" if r.get("bypass") else ""
        p2p = int(r.get("p2p") or 0)
        p2p_tag = f" · <b>P2P: {p2p}</b>" if p2p > 0 else ""
        lines.append(
            f"{idx}. <b>{nm}</b> (<code>{ip}</code>){byp}{N}"
            f"   Всего: <code>{int(r.get('total') or 0)}</code> · TCP <code>{int(r.get('tcp') or 0)}</code> · UDP <code>{int(r.get('udp') or 0)}</code> · Прочие UDP: <code>{int(r.get('nonstd') or 0)}</code>{p2p_tag}"
        )
    return (
        f"<b>📊 Кто шумит в сети (топ-{len(rows)})</b>{N}"
        f"<blockquote>{N.join(lines)}</blockquote>",
        btns,
    )


_LOG_FILTERS = (
    ("all", "Все"),
    ("wg-quick@wg0", "wg0"),
    ("AdGuardHome", "AdGuard"),
    ("xray-ai", "xray-ai"),
    ("tg-bot", "tg-bot"),
    ("pi-dash", "Веб-панель"),
    ("tailscaled", "Tailscale"),
    ("ru-zone", "База РФ"),
    ("vpnpi-cert", "TLS"),
)
_LOG_FILTER_SET = frozenset(u for u, _ in _LOG_FILTERS)
_LOG_UNIT_SHORT = dict(_LOG_FILTERS)
_LOG_LEVEL_SET = frozenset(("warn", "info"))
_LOG_SINCE_SET = frozenset(("1h", "12h", "24h", "boot", "all"))
_LOG_SINCE_TITLE = {
    "1h": "за 1 ч",
    "12h": "за 12 ч",
    "24h": "за 24 ч",
    "boot": "с загрузки",
    "all": "за всё время",
}
_LOG_SINCE_BTN = {
    "1h": "🕒 1ч",
    "12h": "🕒 12ч",
    "24h": "🕒 24ч",
    "boot": "🕒 Запуск",
    "all": "🕒 Всё",
}
_LOG_SINCE_NEXT = {
    "24h": "boot",
    "boot": "all",
    "all": "24h",
    "1h": "24h",
    "12h": "24h",
}


def _format_journal_entries_text(entries):
    lines = []
    for e in reversed(entries):
        ts = int(e.get("ts") or 0)
        ts_s = time.strftime("%d.%m %H:%M:%S", time.localtime(ts)) if ts > 0 else "--:--:--"
        unit_s = _LOG_UNIT_SHORT.get(e.get("unit"), e.get("unit") or "sys")
        lv_s = str(e.get("level") or "info").upper()
        msg_s = str(e.get("msg") or "")
        lines.append(f"{ts_s} [{unit_s}/{lv_s}] {msg_s}")
    return N.join(lines)


def logs_menu_data(unit="all", level="warn", since=None):
    """Формирует HTML-хвост последних записей служб с фильтром по юниту, уровнем warn+/все, окном свежести и маскировкой секретов."""
    unit_s = unit if unit in _LOG_FILTER_SET else "all"
    level_s = level if level in _LOG_LEVEL_SET else "warn"
    default_since = "24h" if level_s == "warn" else "all"
    if since is None:
        since_s = default_since
    else:
        since_cand = since.strip().lower() if isinstance(since, str) else ""
        since_s = since_cand if since_cand in _LOG_SINCE_SET else default_since
    ok, entries, err = bot_ext.get_journal_entries(
        unit=unit_s, level=level_s, limit=20, extra_secrets=(TOK,), since=since_s,
    )

    def _fbtn(key, lbl):
        mark = "✅ " if unit_s == key else ""
        return {"text": f"{mark}{lbl}", "callback_data": f"sys:logs:{key}:{level_s}:{since_s}"}

    next_lv = "info" if level_s == "warn" else "warn"
    lv_lbl = "→ Все логи" if level_s == "warn" else "→ Только важные"
    lv_title = "важные" if level_s == "warn" else "все логи"
    since_title = _LOG_SINCE_TITLE[since_s]
    since_lbl = _LOG_SINCE_BTN[since_s]
    next_since = _LOG_SINCE_NEXT[since_s]
    btns = [
        [_fbtn("all", "Все")],
        [_fbtn("wg-quick@wg0", "wg0"), _fbtn("AdGuardHome", "AdGuard")],
        [_fbtn("xray-ai", "xray-ai"), _fbtn("tg-bot", "tg-bot")],
        [_fbtn("pi-dash", "Веб-панель"), _fbtn("tailscaled", "Tailscale")],
        [_fbtn("ru-zone", "База РФ"), _fbtn("vpnpi-cert", "TLS")],
        [
            {"text": lv_lbl, "callback_data": f"sys:logs:{unit_s}:{next_lv}:{since_s}"},
            {"text": since_lbl, "callback_data": f"sys:logs:{unit_s}:{level_s}:{next_since}"},
            {"text": "🔄 Обновить", "callback_data": f"sys:logs:{unit_s}:{level_s}:{since_s}"},
        ],
        [{"text": "◀️ Система", "callback_data": "sys:manage"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    unit_lbl = _LOG_UNIT_SHORT.get(unit_s, unit_s)
    title = f"<b>📋 Логи ({esc(unit_lbl)}, {lv_title}, {since_title})</b>"
    if not ok:
        return f"{title}{N}<blockquote>❌ Не удалось прочитать журнал: <code>{esc(err)}</code></blockquote>", btns
    if not entries:
        empty_msg = (
            f"Ошибок и предупреждений {since_title} нет."
            if level_s == "warn"
            else f"Записей в журнале {since_title} нет."
        )
        return f"{title}{N}<blockquote>🟢 {empty_msg}</blockquote>", btns
    raw = _format_journal_entries_text(entries)
    header = f"<b>📋 Логи ({esc(unit_lbl)}, {lv_title}, {since_title}, последние {len(entries)})</b>{N}"
    prefix_txt = "<i>(показаны самые свежие строки)</i>" + N
    wrapper_txt = "<blockquote expandable><code></code></blockquote>"
    wrapper_overhead = bot_ext._utf16_len(header) + bot_ext._utf16_len(prefix_txt) + bot_ext._utf16_len(wrapper_txt) + 16
    budget = max(100, 3950 - wrapper_overhead)
    lines = raw.splitlines()
    kept = []
    used = 0
    truncated = False
    for ln in reversed(lines):
        enc_len = bot_ext._utf16_len(esc(ln)) + 1
        if kept and used + enc_len > budget:
            truncated = True
            break
        kept.append(ln)
        used += enc_len
    kept.reverse()
    tail_raw = N.join(kept)
    if bot_ext._utf16_len(esc(tail_raw)) > budget:
        truncated = True
        while tail_raw and bot_ext._utf16_len(esc(tail_raw)) > budget:
            over = bot_ext._utf16_len(esc(tail_raw)) - budget
            drop = max(1, (over + 1) // 2)
            tail_raw = tail_raw[drop:]
    body = esc(tail_raw)
    prefix = prefix_txt if truncated else ""
    return f"{header}{prefix}<blockquote expandable><code>{body}</code></blockquote>", btns


def rollback_menu_data():
    """Формирует HTML-подменю ручного отката конфигов WG и Xray из .bak."""
    st = bot_ext.rollback_status()

    def _fmt_bak(meta, label):
        if not meta.get("exists"):
            return f"• {label}: <code>резервная копия не найдена</code>"
        ts_str = time.strftime("%d.%m %H:%M", time.localtime(int(meta.get("mtime") or 0)))
        kb_sz = max(1, (int(meta.get("size") or 0) + 1023) // 1024)
        return f"• {label}: <code>{ts_str}</code> (<code>{kb_sz} КБ</code>)"

    txt = (
        f"<b>↩️ Откат конфигов</b>{N}"
        f"<blockquote>{_fmt_bak(st['wg'], 'wg0.conf.bak')}{N}"
        f"{_fmt_bak(st['xray'], 'config.json.bak')}</blockquote>{N}"
        "Перед запуском конфиг проверяется. При сбое вернём рабочий."
    )
    row = []
    if st["wg"].get("exists"):
        row.append({"text": "↩️ Откатить WG", "callback_data": "rb:ask:wg"})
    if st["xray"].get("exists"):
        row.append({"text": "↩️ Откатить Xray", "callback_data": "rb:ask:xray"})
    btns = []
    if row:
        btns.append(row)
    btns.append([{"text": "🔄 Обновить", "callback_data": "rb:menu"}])
    btns.append([{"text": "◀️ Система", "callback_data": "sys:manage"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    return txt, btns


def smoke_probe_data():
    """Выполняет Smoke Probe (5 контуров + 4 проверки маршрутизации) и возвращает HTML-отчёт."""
    results = bot_ext.smoke_probe()
    circuits = [x for x in results if not str(x.get("id", "")).startswith("route_")]
    routes = [x for x in results if str(x.get("id", "")).startswith("route_")]
    lines = []
    ok_cnt = 0
    for item in circuits:
        if item["ok"]:
            ok_cnt += 1
        is_warn = (item.get("status") == "warn" or item.get("code") == "WARN")
        icon = "🟡" if is_warn else ("🟢" if item["ok"] else "🔴")
        det = f" — {esc(item['detail'])}" if item.get("detail") else ""
        lines.append(f"{icon} {esc(item['name'])}: <code>{int(item['ms'])} мс</code> (<code>{esc(item['code'])}</code>){det}")
    route_lines = []
    r_ok = 0
    for item in routes:
        if item["ok"]:
            r_ok += 1
        st_r = item.get("status")
        is_warn = (st_r == "warn" or item.get("code") == "WARN")
        icon = "🟡" if is_warn else ("🟢" if item["ok"] else "🔴")
        det = f" — {esc(item['detail'])}" if item.get("detail") else ""
        route_lines.append(f"{icon} {esc(item['name'])}{det}")
    ok_total = ok_cnt + r_ok
    txt = (
        f"<b>🧪 Проверка связи</b> · <code>{ok_total}/{len(results)}</code>{N}"
        f"<blockquote>{N.join(lines)}</blockquote>"
    )
    if route_lines:
        txt += f"{N}<b>🧭 Маршруты</b> · <code>{r_ok}/{len(routes)}</code>{N}<blockquote>{N.join(route_lines)}</blockquote>"
    btns = [
        [{"text": "🔄 Повторить", "callback_data": "st:probe"}],
        [{"text": "◀️ Диагностика", "callback_data": "st:diag"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    return txt, btns


def help_menu_data():
    """Формирует HTML-текст и клавиатуру меню «Справка»."""
    txt = f"<b>{esc(BTN_HELP)} по шлюзу NetGate</b>{N}<blockquote>Выберите раздел:</blockquote>"
    btns = [
        [{"text": "📖 Инструкция", "callback_data": "info:guide"}, {"text": "⚡ Возможности", "callback_data": "info:features"}],
        [{"text": "🔗 Полезные ссылки", "callback_data": "info:links"}],
        [{"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    return txt, btns


def _read_uptime():
    return bot_ext.read_uptime()


def _read_mem_mb():
    try:
        mt, _mf, _ma, _bc, mu, _st, _su, _sf, _mp = bot_ext.read_mem_metrics()
        return str(mu), str(mt)
    except Exception:
        return "0", "0"


def _format_ai_status_line():
    mode = bot_ext.ai_get_mode()
    if mode == "best":
        best_exists = bot_ext.ai_best_exists()
        best_rem = bot_ext.ai_best_label() if best_exists else ""
        if best_rem:
            lim = " ⚠️ лимит" if bot_ext.ai_best_is_limited() else ""
            return f"Xray ({best_rem[:24]}){lim}"
        return "Xray (не выбран)"
    if not mode or mode == "unknown":
        return "не настроен"
    return bot_ext.AI_MODES.get(mode, mode)


def _format_tg_status_line():
    tg_mode = bot_ext.tg_get_mode()
    if tg_mode != "xray":
        return "🛡️ Напрямую (wg0)"
    tg_meta = bot_ext.ai_tg_meta()
    tg_names = [tg_meta[t]["remark"] for t in bot_ext.TG_NODE_TAGS if t in tg_meta and tg_meta[t].get("remark")]
    if tg_names:
        tg_lim = " ⚠️ лимит" if any(tg_meta[t].get("limited") for t in bot_ext.TG_NODE_TAGS if t in tg_meta) else ""
        return f"✈️ Xray ({', '.join(tg_names)}){tg_lim}"
    return "✈️ Xray (tg1/tg2)"


def get_status_text():
    """Собирает HTML-сводку «Статус» (2 blockquote: контуры + службы 6/6 и железо)."""
    tval = bot_ext.read_cpu_temp_c()
    tp = "--" if tval is None else tval
    up = _read_uptime()
    mu, mt = _read_mem_mb()
    wg = _read_wg_and_ru()
    xall = bot_ext.xray_all_get_mode()
    if wg["active"]:
        wg_block = (
            f"{chr(0x1f6e1)}{chr(0xfe0f)} WireGuard: {chr(0x1f7e2)} Работает (<code>{esc(wg['hs'])}</code>){N}"
            f"{chr(0x1f4ca)} Трафик: <code>↓ {esc(wg['rx'])} / ↑ {esc(wg['tx'])}</code>"
        )
    elif xall:
        wg_block = f"{chr(0x1f6e1)}{chr(0xfe0f)} WireGuard: 🟡 выключен (идёт Xray)"
    else:
        wg_block = f"{chr(0x1f6e1)}{chr(0xfe0f)} WireGuard: {chr(0x1f534)} Не активен"
    if xall:
        kind = "авто" if bot_ext.xray_all_is_auto() else "вручную"
        net_line = f"🚨 Всё через Xray (<code>{kind}</code>)"
    else:
        net_line = "🛡️ Штатный (WG)"
    fast_lbl = "Fast" if xall else "Fast (резерв)"
    fast_line = f"⚡ {fast_lbl}: <code>{esc(bot_ext.ai_fast_summary())}</code>{N}" if (xall or bot_ext.ai_fast_exists()) else ""
    svc_active, svc_total, svc_down, _ = bot_ext.get_services_status()
    if svc_down:
        svc_note = f"{chr(0x1f534)} сбой: <code>{esc(', '.join(svc_down))}</code>"
    else:
        svc_note = f"{chr(0x1f7e2)} все работают"
    extra_flags = []
    ag_rem = _ag_pause_remaining_sec()
    if ag_rem > 0:
        ag_mins = max(1, (ag_rem + 59) // 60)
        extra_flags.append(f"⏸️ AdGuard на паузе (<code>~{ag_mins} мин</code>)")
    if bot_ext.p2p_block_enabled():
        extra_flags.append("🚫 Блок торрентов: <code>ВКЛ</code>")
    try:
        wp_info = bot_ext.wg_list_profiles()
        wp_list = list(wp_info.get("profiles") or [])
        wp_act = str(wp_info.get("active") or "")
        if len(wp_list) > 1 and wp_act:
            extra_flags.append(f"🛡️ Профиль WG: <code>{esc(wp_act)}</code>")
    except Exception:
        pass
    if bot_ext.new_devices_muted():
        extra_flags.append("🔕 Новые устройства: <code>ВЫКЛ</code>")
    disk_line = ""
    try:
        dk = bot_ext.get_disk_usage("/")
        if isinstance(dk, dict) and float(dk.get("free_pct", 100.0)) < 15.0:
            disk_line = f"{N}⚠️ Диск: свободно <code>{float(dk['free_pct']):.1f}%</code> (<code>{float(dk['free_gb']):.1f} ГБ</code>)"
    except Exception:
        pass
    extra_block = (N + N.join(extra_flags)) if extra_flags else ""
    ai_dot = "🟢 " if bot_ext.ai_service_active() else "🔴 "
    block_contours = (
        f"🌐 Сеть: {net_line}{N}"
        f"{wg_block}{N}"
        f"⚡ ИИ (Xray): {ai_dot}{esc(_format_ai_status_line())}{N}"
        f"{fast_line}"
        f"✈️ Telegram: {esc(_format_tg_status_line())}{N}"
        f"🇷🇺 База РФ: <code>{esc(wg['ru'])}</code> сетей (<code>{esc(bot_ext.format_ru_zone_age(wg.get('ru_health')))}</code>)"
        f"{extra_block}"
    )
    block_hw = (
        f"🧩 Службы: <code>{svc_active}/{svc_total}</code> ({svc_note}){N}"
        f"{chr(0x1f321)}{chr(0xfe0f)} CPU: <code>{esc(tp)} °C</code> · RAM: <code>{esc(mu)}/{esc(mt)} МБ</code>{N}"
        f"{chr(0x23f1)} Аптайм: <code>{esc(up)}</code>{disk_line}"
    )
    return f"<b>{chr(0x1f4ca)} Статус шлюза NetGate</b>{N}<blockquote>{block_contours}</blockquote>{N}<blockquote>{block_hw}</blockquote>"


def get_rules_data(page=1):
    """Формирует HTML-страницу списка пользовательских правил маршрутизации с пагинацией."""
    rules = bot_ext.get_rules()
    if not rules:
        return (
            f"<b>📜 Правила</b> (<code>0</code>){N}<blockquote>Пользовательских правил нет.{N}"
            f"Добавить: <code>впн site.com</code> или <code>мимо site.com</code> · проверить сайт: просто отправьте домен в чат</blockquote>",
            [
                [{"text": "🔄 Обновить", "callback_data": "rule:list:1"}],
                [{"text": "◀️ Статус", "callback_data": "st:refresh"}],
            ],
        )
    page_size = 8
    total = len(rules)
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = max(1, min(int(page or 1), total_pages))
    start = (page - 1) * page_size
    page_rules = rules[start:start + page_size]

    hdr = (
        f"<b>📜 Правила</b> (<code>{total}</code>) · Стр. <code>{page}/{total_pages}</code>"
        if total_pages > 1
        else f"<b>📜 Правила</b> (<code>{total}</code>)"
    )
    rule_lines = []
    btns = []
    for i, (bd, mode) in enumerate(page_rules, start + 1):
        icon = f"{chr(0x1f7e2)} VPN" if mode == "впн" else f"{chr(0x26aa)} Мимо"
        rule_lines.append(f"{i}. <code>{esc(bd)}</code> — {icon}")
        if len(bd.encode("utf-8")) <= 48:
            next_mode = "мимо" if mode == "впн" else "впн"
            btn_icon = chr(0x1f7e2) if mode == "впн" else chr(0x26aa)
            sw_cb = f"rule:{next_mode}:{bd}:{page}"
            del_cb = f"rule:del:{bd}:{page}"
            if len(sw_cb.encode("utf-8")) <= 64 and len(del_cb.encode("utf-8")) <= 64:
                btns.append([
                    {"text": f"{btn_icon} {bd}", "callback_data": sw_cb},
                    {"text": "🗑️", "callback_data": del_cb},
                ])
    if total_pages > 1:
        prev_p = page - 1 if page > 1 else total_pages
        next_p = page + 1 if page < total_pages else 1
        btns.append([
            {"text": "◀️", "callback_data": f"rule:list:{prev_p}"},
            {"text": f"{page}/{total_pages}", "callback_data": "noop"},
            {"text": "▶️", "callback_data": f"rule:list:{next_p}"},
        ])
    btns.append([{"text": "🔄 Обновить", "callback_data": f"rule:list:{page}"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    txt = f"{hdr}{N}<blockquote>{N.join(rule_lines)}</blockquote>{N}Добавить: <code>впн site.com</code> или <code>мимо site.com</code> · проверить сайт: просто отправьте домен в чат"
    return txt, btns


def ai_menu_data():
    """Формирует HTML-текст и клавиатуру меню «ИИ-режим»."""
    mode = bot_ext.ai_get_mode()
    active = bot_ext.ai_service_active()
    st_str = f"{chr(0x1f7e2)} Работает" if active else f"{chr(0x1f534)} Остановлен"
    best_exists = bot_ext.ai_best_exists()
    best_rem = bot_ext.ai_best_label() if best_exists else ""
    best_lim = bot_ext.ai_best_is_limited() if (mode == "best" and best_exists and best_rem) else False
    mode_lbl = (
        f"⚡ Найденный ({best_rem[:24]}){' ⚠️ лимит' if best_lim else ''}"
        if (mode == "best" and best_rem)
        else ("не настроен" if (not mode or mode == "unknown") else bot_ext.AI_MODES.get(mode, mode))
    )
    sub_ok = bot_ext.ai_sub_configured()
    sub_st = bot_ext.ai_sub_status()
    if sub_ok:
        sub_desc = bot_ext.ai_sub_describe()
        ts_str = time.strftime("%d.%m %H:%M", time.localtime(int(sub_st["ts"]))) if sub_st.get("ts") else ""
        if sub_st.get("ok") is False:
            when_s = f" <code>{ts_str}</code>" if ts_str else ""
            sub_line = f"⚠️ Настроена (ошибка последней проверки{when_s})"
            if sub_desc:
                sub_line += f" · {esc(sub_desc)}"
        else:
            sub_line = f"{chr(0x2705)} Настроена ({esc(sub_desc)})" if sub_desc else f"{chr(0x2705)} Настроена"
            if ts_str:
                sub_line += f", проверка <code>{ts_str}</code>"
    else:
        sub_line = f"{chr(0x26aa)} Не настроена (<code>подписка [доп] https://...</code>)"
    tg_mode = bot_ext.tg_get_mode()
    if tg_mode == "xray":
        tg_meta = bot_ext.ai_tg_meta()
        tg_names = [tg_meta[t]["remark"] for t in bot_ext.TG_NODE_TAGS if t in tg_meta and tg_meta[t].get("remark")]
        if tg_names:
            tg_lim = " ⚠️ лимит" if any(tg_meta[t].get("limited") for t in bot_ext.TG_NODE_TAGS if t in tg_meta) else ""
            tg_lbl = f"✈️ Xray ({esc(', '.join(tg_names))}){tg_lim}"
        else:
            tg_lbl = "✈️ Xray (<code>tg1/tg2</code>)"
    else:
        tg_lbl = "🛡️ Напрямую (<code>wg0</code>)"
    xall = bot_ext.xray_all_get_mode()
    if xall:
        kind = "авто" if bot_ext.xray_all_is_auto() else "вручную"
        xall_note = f"⚠️ Сейчас «Всё через Xray» (<code>{kind}</code>){N}"
    else:
        xall_note = ""
    fast_lbl = "Fast" if xall else "Fast (резерв)"
    fast_line = f"{fast_lbl}: <code>{esc(bot_ext.ai_fast_summary())}</code>"
    txt = (
        f"<b>⚡ Узлы Xray</b>: {st_str}{N}"
        f"<blockquote>{xall_note}"
        f"ИИ (best): {esc(mode_lbl)}{N}"
        f"{fast_line}{N}"
        f"Telegram: {tg_lbl}{N}"
        f"Подписка: {sub_line}</blockquote>{N}"
        f"Fast и TG подбирают и ставят лучший узел автоматически.{N}"
        f"{chr(0x1f4a1)} <code>подписка [доп] URL</code> · сброс: <code>подписка сброс подтвердить</code>"
    )

    if xall:
        tg_row = [{"text": "✈️ Найти TG", "callback_data": "ai:scan:tgfast"}]
    else:
        tg_toggle_btn = (
            {"text": "✈️ TG: Xray → wg0", "callback_data": "tg:mode:wg0"}
            if tg_mode == "xray"
            else {"text": "🛡️ TG: wg0 → Xray", "callback_data": "tg:mode:xray"}
        )
        tg_row = [{"text": "✈️ Найти TG", "callback_data": "ai:scan:tgfast"}, tg_toggle_btn]
    btns = [
        [{"text": "🔎 Найти ИИ", "callback_data": "ai:scan"}, {"text": "⚡ Найти Fast", "callback_data": "ai:scan:fast"}],
        tg_row,
        [{"text": "📡 Тест узлов", "callback_data": "ai:ping"}, {"text": "📥 Подписка", "callback_data": "ai:sub"}],
    ]
    if best_exists and mode != "best":
        short_rem = (best_rem[:18] + "…") if len(best_rem) > 19 else best_rem
        btns.append([{"text": f"⚡ Найденный ({short_rem})", "callback_data": "ai:node:best"}])
    btns.append([{"text": "🔄 Обновить", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    return txt, btns


def _format_ai_ping_report(ok, results, err):
    if not ok:
        return f"{N}<blockquote>❌ Пинг узлов: {esc(err)}</blockquote>"
    ai_items = [item for item in results if item.get("kind", "ai") != "tg"]
    tg_items = [item for item in results if item.get("kind") == "tg"]
    lines = ["<b>📡 Пинг ИИ-узла</b> (Google / ChatGPT / Claude):"]
    best_lbl = esc(f"⚡ Найденный ({bot_ext.ai_best_label()[:20]})")
    if not ai_items:
        lines.append("• ⚡ Найденный (best): не установлен — нажмите «🔎 Найти ИИ».")
    for item in ai_items:
        tag = item["tag"]
        lbl = best_lbl if tag == "best" else esc(bot_ext.AI_MODES.get(tag, tag))
        ms = item.get("ms", 0)
        ok_cnt = item.get("ok_count", 0)
        total = item.get("total", 1)
        status = item.get("status", "fail")
        gpt_mark = "✅" if item.get("chatgpt_ok") else ("CF" if item.get("chatgpt_status") == "cf" else "❌")
        cl_mark = "✅" if item.get("claude_ok") else "❌"
        extra = f"GPT {gpt_mark}, Claude {cl_mark}, <code>~{ms} мс</code>"
        if status == "clean":
            lines.append(f"• {lbl}: 🟢 Чистый (<code>{ok_cnt}/{total}</code>, {extra})")
        elif status == "ru_block":
            lines.append(f"• {lbl}: 🟠 RU-блок Google ({extra})")
        elif status == "captcha_cf":
            lines.append(f"• {lbl}: 🟠 Капча/CF ({extra})")
        elif status == "unstable":
            lines.append(f"• {lbl}: 🟡 Нестабильно (<code>{ok_cnt}/{total}</code>, {extra})")
        else:
            lines.append(f"• {lbl}: 🔴 СБОЙ (<code>{ok_cnt}/{total}</code>, <code>~{ms} мс</code>)")
    if tg_items:
        tg_meta = bot_ext.ai_tg_meta()
        lines.append("")
        lines.append("<b>✈️ Каналы Telegram</b> (<code>api.telegram.org</code>):")
        for item in tg_items:
            tag = item["tag"]
            meta = tg_meta.get(tag) or {}
            rem = meta.get("remark")
            lim_s = " ⚠️ лимит" if meta.get("limited") else ""
            tag_lbl = f"{esc(tag)} ({esc(rem)}{lim_s})" if rem else esc(tag)
            ms = item.get("ms", 0)
            code = esc(item.get("code", "000"))
            if item.get("ok"):
                lines.append(f"• {tag_lbl}: 🟢 OK (<code>~{ms} мс</code>, HTTP <code>{code}</code>)")
            else:
                lines.append(f"• {tag_lbl}: 🔴 СБОЙ (HTTP <code>{code}</code>, <code>~{ms} мс</code>)")
    return f"{N}<blockquote>{N.join(lines)}</blockquote>"


def _format_ai_scan_report(ok, info):
    if not ok:
        return (
            f"<blockquote>❌ Сканер узлов: {esc(info.get('err', 'неизвестная ошибка'))}</blockquote>",
            [[{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
        )
    top = info.get("top") or []
    tg_cands = info.get("tg_candidates") or []
    tested = info.get("unique_tested", 0)
    total_valid = info.get("total_valid", 0)
    alt_cnt = info.get("alt_only_count", 0)
    fetch_errs = info.get("fetch_errors") or []
    hdr = f"<b>🔎 Результаты сканирования</b> (<code>{tested}</code> уник. из <code>{total_valid}</code>)"
    body = []
    btns = []
    if top:
        pick_row = []
        for c in top:
            idx = c["idx"]
            gpt_mark = "✅" if c.get("chatgpt_ok") else ("CF" if c.get("chatgpt_status") == "cf" else "❌")
            cl_mark = "✅" if c.get("claude_ok") else "❌"
            g_mark = "Google ✅" if c.get("google_ok") else "NLM ⚠️ · Gem ✅"
            lim_s = " ⚠️ лимит" if c.get("limited") else ""
            body.append(f"{idx}. <b>{esc(c['remark'])}</b>{lim_s} [{esc(c['src_label'])}] (<code>{esc(c['transport'])}</code>)")
            body.append(f"   {g_mark} | GPT {gpt_mark} | Claude {cl_mark} | <code>{c['ms']} мс</code>")
            btn_lbl = f"⚡ #{idx} (лимит)" if c.get("limited") else f"⚡ #{idx}"
            pick_row.append({"text": btn_lbl, "callback_data": f"ai:pick:{idx}"})
            if len(pick_row) == 2:
                btns.append(pick_row)
                pick_row = []
        if pick_row:
            btns.append(pick_row)
        if alt_cnt:
            body.append(f"{N}ℹ️ Ещё <code>{alt_cnt}</code> узл. работают только для ChatGPT/Claude.")
    else:
        body.append("⚠️ Рабочих узлов для нейросетей не найдено.")
        if alt_cnt:
            body.append(f"ℹ️ Только ChatGPT/Claude: <code>{alt_cnt}</code> узл.")
        body.append("Активный узел не изменён.")
    if tg_cands:
        tg_names = ", ".join(esc(c["remark"]) for c in tg_cands)
        tg_kind = "⚠️ лимит" if any(c.get("limited") for c in tg_cands) else "безлимит"
        body.append(f"{N}✈️ TG-пул ({tg_kind}): {tg_names}")
        btns.append([{"text": "✈️ Обновить только TG", "callback_data": "ai:scan:tg"}])
    else:
        body.append(f"{N}✈️ TG-пул: подходящие узлы не найдены")
    if fetch_errs:
        body.append(f"{N}⚠️ Ошибки подписок: {esc('; '.join(str(e) for e in fetch_errs[:2]))}")
    btns.append([{"text": "🔄 Повторить поиск", "callback_data": "ai:scan"}])
    btns.append([{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    return f"{hdr}{N}<blockquote>{N.join(body)}</blockquote>", btns


def _run_ai_scan_and_reply(target_mid):
    last_edit = [0.0]

    def _on_progress(done, total, clean_cnt):
        now = time.monotonic()
        if done < total and (now - last_edit[0] < 1.5):
            return
        last_edit[0] = now
        edit_msg(target_mid, f"🔎 Сканирую узлы ИИ: <code>{done}/{total}</code> (подходящих: <code>{clean_cnt}</code>)...")

    ok, info = bot_ext.ai_scan_nodes(progress_cb=_on_progress)
    if not ok and info.get("busy"):
        edit_msg(
            target_mid,
            f"⏳ {esc(info['err'])}",
            inline_kb=[[{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
        )
        return
    txt, kb = _format_ai_scan_report(ok, info)
    if ok and isinstance(info, dict):
        _record_ai_scan_msg(target_mid, info.get("ts"))
    edit_msg(target_mid, txt, inline_kb=kb)


def _format_fast_scan_report(ok, info):
    if not ok:
        err = info.get("err", str(info)) if isinstance(info, dict) else str(info)
        return (
            f"<blockquote>❌ Поиск узла fast: {esc(err)}</blockquote>",
            [
                [{"text": "🔄 Повторить", "callback_data": "ai:scan:fast"}],
                [{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
            ],
        )
    ch = info.get("chosen") or {}
    lim = " ⚠️ лимит" if ch.get("limited") else ""
    no_ads = " · без рекламы YT" if ch.get("no_yt_ads") else ""
    fb_note = f"{N}⚠️ Безлимитных не нашлось — взят лимитный узел." if info.get("used_limited_fallback") else ""
    body = [
        f"• <b>{esc(ch.get('remark', 'fast'))}</b>{lim}{no_ads}",
        f"• Скорость: <code>{float(ch.get('mbps') or 0.0):.1f} Мбит/с</code> · пинг: <code>{int(ch.get('ms') or 0)} мс</code>",
        f"• Этап 1: <code>{info.get('passed_stage1', 0)}/{info.get('tested_stage1', 0)}</code> · тест скорости: <code>{info.get('tested_stage2', 0)}</code>",
    ]
    shortlist = (info.get("shortlist") or [])[:5]
    if shortlist:
        body.append("")
        body.append("Топ по замеру скорости:")
        for i, item in enumerate(shortlist, 1):
            ads_tag = " [без рекл.]" if item.get("no_yt_ads") else ""
            body.append(f"{i}. {esc(item.get('remark', '?'))}{ads_tag} — <code>{float(item.get('mbps') or 0.0):.1f} Мбит/с</code> · <code>{int(item.get('ms') or 0)} мс</code>")
    btns = [
        [{"text": "🔄 Повторить", "callback_data": "ai:scan:fast"}],
        [{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    return f"<b>✅ Слот fast обновлён</b> (<code>{esc(info.get('elapsed', 0))} с</code>){N}<blockquote>{N.join(body)}</blockquote>{fb_note}", btns


def _run_fast_scan_and_reply(target_mid):
    last_edit = [0.0]

    def _prog(stage, done, total, found):
        now = time.monotonic()
        if done < total and now - last_edit[0] < 3.0:
            return
        last_edit[0] = now
        if stage == "stage1":
            edit_msg(target_mid, f"⚡ Подбор fast — этап 1/2 (RTT+YT): <code>{done}/{total}</code> · живых: <code>{found}</code>")
        else:
            edit_msg(target_mid, f"⚡ Подбор fast — этап 2/2 (скорость): <code>{done}/{total}</code> · замерено: <code>{found}</code>")

    ok_f, info_f = bot_ext.ai_scan_fast_node(progress_cb=_prog)
    if not ok_f and isinstance(info_f, dict) and info_f.get("busy"):
        edit_msg(
            target_mid,
            f"⏳ {esc(info_f.get('err') or 'Сканирование уже выполняется...')}",
            inline_kb=[[{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
        )
        return
    txt, btns = _format_fast_scan_report(ok_f, info_f)
    edit_msg(target_mid, txt, inline_kb=btns)


def _run_tg_fast_scan_and_reply(target_mid):
    last_edit = [0.0]

    def _on_progress(done, total, found_cnt):
        now = time.monotonic()
        if done < total and (now - last_edit[0] < 1.5):
            return
        last_edit[0] = now
        edit_msg(target_mid, f"✈️ Ищу быстрые узлы TG: <code>{done}/{total}</code> (найдено: <code>{found_cnt}</code>)...")

    ok, summary, installed, elapsed = bot_ext.ai_scan_tg_fast(progress_cb=_on_progress)
    if ok:
        reset_tg_conn_pool()
        lines = [f"{chr(0x2705)} Каналы Telegram обновлены за <code>{elapsed:.1f} с</code>:"]
        for item in installed:
            lim_s = " ⚠️ лимит" if item.get("limited") else ""
            lines.append(f"• <code>{esc(item['tag'])}</code>: {esc(item['remark'])}{lim_s} (<code>~{item['tg_ms']} мс</code>)")
        if any(item.get("limited") for item in installed):
            lines.append("⚠️ Безлимитных узлов не найдено — выбран лимитный.")
        txt, kb = ai_menu_data()
        edit_msg(target_mid, f"{N.join(lines)}{N}{N}{txt}", inline_kb=kb)
        return
    if "уже выполняется" in str(summary):
        edit_msg(
            target_mid,
            f"⏳ {esc(summary)}",
            inline_kb=[[{"text": "◀️ Назад", "callback_data": "ai:node:status"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
        )
        return
    txt, kb = ai_menu_data()
    edit_msg(target_mid, f"❌ {esc(summary)}{N}{N}{txt}", inline_kb=kb)


def _switch_ai_mode_and_reply(mid, target):
    """Переключает режим ИИ и обновляет сообщение в боте."""
    ok, info = bot_ext.ai_set_mode(target)
    txt, kb = ai_menu_data()
    if not ok:
        txt = f"❌ {esc(info)}{N}{N}{txt}"
    edit_msg(mid, txt, inline_kb=kb)


def _switch_tg_mode_and_reply(mid, target):
    """Переключает канал Telegram (xray/wg0), сбрасывает пул соединений и обновляет меню ИИ-режима."""
    ok, info = bot_ext.tg_set_mode(target)
    if ok:
        reset_tg_conn_pool()
    txt, kb = ai_menu_data()
    prefix = f"{chr(0x2705)} {esc(info)}" if ok else f"❌ {esc(info)}"
    edit_msg(mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)


def _safe_ipv4_int(ip):
    if not ip:
        return 0
    try:
        return int(ipaddress.IPv4Address(ip))
    except (ValueError, ipaddress.AddressValueError):
        return 0


def devices_menu_data(page=1):
    """Формирует единый HTML-экран LAN-устройств с сортировкой онлайн сверху и пагинацией."""
    dhcp_on = bot_ext.get_dhcp_enabled()
    devs = list(bot_ext.get_lan_devices())
    devs.sort(key=lambda d: (
        0 if d.get("online") else 1,
        0 if d.get("ip") else 1,
        _safe_ipv4_int(d.get("ip")),
        d["mac"],
    ))
    dhcp_lbl = f"{chr(0x1f7e2)} Вкл" if dhcp_on else "роутер"
    total = len(devs)
    page_size = 10
    total_pages = max(1, (total + page_size - 1) // page_size)
    page = max(1, min(int(page or 1), total_pages))
    start = (page - 1) * page_size
    page_devs = devs[start:start + page_size]

    hdr = f"<b>{chr(0x1f4f1)} Устройства</b> (<code>{total}</code>) · DHCP: {dhcp_lbl}"
    if total_pages > 1:
        hdr += f" · Стр. <code>{page}/{total_pages}</code>"
    dev_lines = []
    btns = []
    if page_devs:
        name_counts = {}
        trunc_counts = {}
        for d in devs:
            nm_d = d["name"]
            name_counts[nm_d] = name_counts.get(nm_d, 0) + 1
            short_d = f"{nm_d[:9]}…" if len(nm_d) > 10 else nm_d
            trunc_counts[short_d] = trunc_counts.get(short_d, 0) + 1
        row = []
        for d in page_devs:
            on_icon = chr(0x1f7e2) if d.get("online") else chr(0x26aa)
            vpn_icon = chr(0x26aa) if d["bypass"] else chr(0x1f7e2)
            mode_txt = "Мимо" if d["bypass"] else "VPN"
            ip_val = d.get("ip") or ""
            if ip_val:
                if d["name"] != ip_val:
                    disp = f"{esc(d['name'])} (<code>{esc(ip_val)}</code>)"
                else:
                    disp = f"<code>{esc(ip_val)}</code> (<code>{esc(d['mac'][-8:])}</code>)"
            else:
                disp = esc(d["name"]) if d["name"] != d["mac"] else f"<code>{esc(d['mac'])}</code>"
            dev_lines.append(f"{on_icon} {disp} · {mode_txt}")

            lbl_name = d["name"]
            short_lbl = f"{lbl_name[:9]}…" if len(lbl_name) > 10 else lbl_name
            if (name_counts.get(lbl_name, 0) > 1 or trunc_counts.get(short_lbl, 0) > 1) and ip_val:
                oct_s = f".{ip_val.rsplit('.', 1)[-1]}"
                max_n = max(4, 10 - len(oct_s))
                lbl_name = f"{lbl_name[:max_n]} {oct_s}"
            else:
                lbl_name = short_lbl
            row.append({"text": f"{vpn_icon} {lbl_name} ({mode_txt})", "callback_data": f"devmac:swp:{page}:{d['mac']}"})
            if len(row) == 2:
                btns.append(row)
                row = []
        if row:
            btns.append(row)
    else:
        dev_lines.append("Устройства в локальной сети не найдены.")
    if total_pages > 1:
        prev_p = page - 1 if page > 1 else total_pages
        next_p = page + 1 if page < total_pages else 1
        btns.append([
            {"text": "◀️", "callback_data": f"devmac:page:{prev_p}"},
            {"text": f"{page}/{total_pages}", "callback_data": "noop"},
            {"text": "▶️", "callback_data": f"devmac:page:{next_p}"},
        ])
    muted = bot_ext.new_devices_muted()
    btns.append([{"text": f"🔔 Новые устр.: {'ВЫКЛ' if muted else 'ВКЛ'}", "callback_data": f"nd:mute:toggle:{page}"}])
    btns.append([{"text": "🔄 Обновить", "callback_data": f"devmac:page:{page}"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    txt = (
        f"{hdr}{N}<blockquote>{N.join(dev_lines)}</blockquote>{N}"
        f"Мимо VPN идёт через DNS роутера{N}"
        f"{chr(0x1f4a1)} <code>имя IP|MAC Название</code> · <code>удалить устр IP|MAC</code>"
    )
    return txt, btns


def format_wg_handshake(raw_hs):
    """Переводит строку давности handshake из wg show в короткий русский формат."""
    s = str(raw_hs or "").strip()
    if not s or s.lower() == "(none)":
        return "нет данных"
    if s.lower() == "now":
        return "только что"
    s = re.sub(r"\s+ago$", "", s, flags=re.I)
    for pat, repl in (
        (r"(\d+)\s+years?", r"\1г"),
        (r"(\d+)\s+months?", r"\1мес"),
        (r"(\d+)\s+weeks?", r"\1нед"),
        (r"(\d+)\s+days?", r"\1д"),
        (r"(\d+)\s+hours?", r"\1ч"),
        (r"(\d+)\s+minutes?", r"\1м"),
        (r"(\d+)\s+seconds?", r"\1с"),
    ):
        s = re.sub(pat, repl, s, flags=re.I)
    s = re.sub(r",\s*", " ", s).strip()
    return s if s.endswith("назад") else f"{s} назад"


def _read_wg_and_ru():
    try:
        w = subprocess.run(["wg", "show", "wg0"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5).stdout.strip()
    except Exception:
        w = ""
    ru = "0"
    try:
        for _set_name in ("ru_zone", "ru_ips"):
            ipset_out = subprocess.run(["ipset", "-t", "list", _set_name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5).stdout
            _val = ""
            for line in ipset_out.splitlines():
                if line.startswith("Number of entries:"):
                    _val = line.split(":", 1)[1].strip()
                    break
            if _val and _val != "0":
                ru = _val
                break
    except Exception:
        pass
    ru_health = bot_ext.ru_zone_health()
    if not w:
        return {"active": False, "hs": "нет данных", "rx": "0 B", "tx": "0 B", "ru": ru, "ru_health": ru_health}
    hs, rx, tx = "нет данных", "0 B", "0 B"
    for l in w.splitlines():
        l = l.strip()
        if l.startswith("latest handshake:") and ":" in l:
            hs = format_wg_handshake(l.split(":", 1)[1].strip())
        elif l.startswith("transfer:") and ":" in l:
            p = l.split(":", 1)[1].strip().split(", ")
            if len(p) >= 2:
                rx = p[0].split(" rec")[0].strip()
                tx = p[1].split(" sent")[0].strip()
    return {"active": True, "hs": hs, "rx": rx, "tx": tx, "ru": ru, "ru_health": ru_health}


def get_wg():
    """Формирует краткую сводку активности WireGuard и объёма базы РФ."""
    wg = _read_wg_and_ru()
    if not wg["active"]:
        return f"{chr(0x1f534)} Не активен"
    return (
        f"{chr(0x1f7e2)} Работает | {chr(0x23f1)} {wg['hs']}{N}"
        f"📊 Трафик: ↓ {wg['rx']} / ↑ {wg['tx']}{N}"
        f"{chr(0x1f6e1)}{chr(0xfe0f)} База РФ: {wg['ru']} сетей ({bot_ext.format_ru_zone_age(wg.get('ru_health'))})"
    )


def _ask_xray_all(target, mid=None):
    """Показывает экран подтверждения перед переключением режима «Всё через Xray» / WG."""
    if target:
        txt = (
            f"<b>🚨 Включить аварийный режим «Всё через Xray»?</b>{N}"
            "<blockquote>Весь зарубежный TCP-трафик пойдёт через Xray (слот fast) вместо WireGuard (wg0). "
            "Зарубежный UDP (кроме DNS и NTP) будет заблокирован. Активные соединения кратковременно переподключатся.</blockquote>"
        )
        confirm_btn = {"text": "✅ Да, включить", "callback_data": "vpn:xall:confirm:on"}
    else:
        txt = (
            f"<b>🛡️ Вернуть штатный режим WireGuard (wg0)?</b>{N}"
            "<blockquote>Зарубежный трафик вернётся в штатный режим через WireGuard (wg0). "
            "Активные соединения кратковременно переподключатся.</blockquote>"
        )
        confirm_btn = {"text": "✅ Да, выключить", "callback_data": "vpn:xall:confirm:off"}
    kb = [[
        confirm_btn,
        {"text": "❌ Отмена", "callback_data": "net:menu" if mid else "ui:cancel"},
    ]]
    if mid:
        edit_msg(mid, txt, inline_kb=kb)
    else:
        msg(txt, inline_kb=kb)


def _ask_poweroff(mid=None, cancel_cb=None):
    """Показывает экран подтверждения безопасного выключения шлюза."""
    txt = (
        f"<b>🔌 Точно выключить шлюз?</b>{N}"
        "<blockquote>Интернет и домашний DHCP остановятся. Включить обратно можно только по питанию.</blockquote>"
    )
    cb_cancel = cancel_cb if cancel_cb is not None else ("sys:svcmenu" if mid else "ui:cancel")
    kb = [[
        {"text": "✅ Да, выключить", "callback_data": "sys:poweroff:confirm"},
        {"text": "❌ Отмена", "callback_data": cb_cancel},
    ]]
    if mid:
        edit_msg(mid, txt, inline_kb=kb)
    else:
        msg(txt, inline_kb=kb)


def _heat_kb(tp=None):
    row = [{"text": "🔄 Перезагрузить", "callback_data": "pi:ask:alert"}]
    if tp is None or tp >= 70:
        row.append({"text": "🔌 Выключить", "callback_data": "sys:poweroff:alert"})
    return [row]


_ALERT_COOLDOWN = 43200
_PRESET_NAMES = {"p1": "Телефон", "p2": "Ноутбук", "p3": "SmartTV"}


def _format_new_dev_card(mac, info, bypass=False, saved_name="", ignored=False, finalized=False):
    hn = str(info.get("hostname") or "").strip()
    ip = str(info.get("ip") or "").strip() or "без IP"
    meta = bot_ext.describe_mac(mac)
    mac_line = f"MAC: <code>{esc(mac)}</code>" + (f" ({esc(meta)})" if meta else "")
    mode_line = f"Режим: {chr(0x26aa) + ' Мимо VPN' if bypass else chr(0x1f7e2) + ' Через VPN'}"
    title = f"<b>{chr(0x2705)} Устройство настроено</b>" if finalized else f"<b>{chr(0x1f195)} Новое устройство в сети</b>"
    body = []
    if saved_name:
        body.append(f"Имя: <b>{esc(saved_name)}</b>")
    elif ignored:
        body.append("Имя: без имени (запомнено)")
    if hn and hn != saved_name:
        body.append(f"Имя (DHCP): <code>{esc(hn)}</code>")
    body.append(f"IP: <code>{esc(ip)}</code>")
    body.append(mac_line)
    body.append(mode_line)
    tail = ""
    if not finalized and not ignored:
        tail = f"{N}Можно переименовать: <code>имя {esc(mac)} Название</code>"
    return f"{title}{N}<blockquote>{N.join(body)}</blockquote>{tail}"


def _new_dev_kb(mac, hostname="", include_route=True, include_name=True):
    mac12 = mac.replace(":", "")
    btns = []
    if include_route:
        btns.append([
            {"text": f"{chr(0x26aa)} Мимо VPN", "callback_data": f"nd:byp:{mac12}"},
            {"text": f"{chr(0x1f7e2)} Через VPN", "callback_data": f"nd:vpn:{mac12}"},
        ])
    if include_name:
        btns.append([
            {"text": "📱 Телефон", "callback_data": f"nd:p1:{mac12}"},
            {"text": "💻 Ноутбук", "callback_data": f"nd:p2:{mac12}"},
            {"text": "📺 ТВ", "callback_data": f"nd:p3:{mac12}"},
        ])
        btns.append([{"text": "🔇 Запомнить без имени", "callback_data": f"nd:ign:{mac12}"}])
    return btns or None


_ai_sub_tick_lock = threading.Lock()
_ai_sub_retry_lock = threading.Lock()


def _run_ai_sub_tick_bg():
    if not _ai_sub_tick_lock.acquire(blocking=False):
        return
    try:
        bot_ext.ai_sub_tick(send_alert)
    finally:
        _ai_sub_tick_lock.release()


def _run_ai_sub_retry(cq_mid, _lock_held=False):
    """Повторно обновляет подписки по кнопке под уведомлением об ошибке и редактирует его."""
    if not _lock_held and not _ai_sub_retry_lock.acquire(blocking=False):
        return
    try:
        edit_msg(cq_mid, "⏳ Повторно проверяю подписки Xray...")
        ok, changed, info = bot_ext.ai_sub_update()
        if changed:
            reset_tg_conn_pool()
        now_ts = time.time()
        ts_str = time.strftime("%d.%m %H:%M:%S", time.localtime(now_ts))
        if ok:
            with bot_ext._ai_state_lock:
                bot_ext._ai_sub_err_ts = 0.0
            clean_info = bot_ext._redact_sub_secrets(info)
            edit_msg(cq_mid, f"{chr(0x2705)} Подписки ИИ обновлены (<code>{ts_str}</code>).{N}{esc(clean_info)}", inline_kb=[])
        else:
            edit_msg(cq_mid, esc(bot_ext.format_ai_sub_error_alert(info, attempt_ts=now_ts)), inline_kb=bot_ext.AI_SUB_RETRY_KB)
    finally:
        _ai_sub_retry_lock.release()


def _check_new_devices(first_tick, last_alert_mem, notify_fn=None, now_int=None, now_m=None):
    """Проверяет новые устройства в LAN и отправляет карточки (кроме случайных MAC и при mute)."""
    notify_fn = notify_fn or send_alert
    dv = load_devices()
    leases = bot_ext._read_agh_leases(include_gateway=False)
    live = {}
    for mac, lease in leases.items():
        live[mac] = {"mac": mac, "ip": lease["ip"], "hostname": lease["hostname"]}
    for n in bot_ext.read_ip_neigh(include_gateway=False, states=("REACHABLE", "DELAY", "STALE")):
        mac = n["mac"]
        entry = live.setdefault(mac, {"mac": mac, "ip": n["ip"], "hostname": ""})
        entry["ip"] = n["ip"]

    now_int = int(time.time()) if now_int is None else int(now_int)
    now_m = time.monotonic() if now_m is None else float(now_m)
    with _last_alert_mem_lock:
        _prune_last_alert_mem_unlocked(last_alert_mem, now_m=now_m)
    muted = bot_ext.new_devices_muted()
    updates = {}
    new_alerts = []
    working_devices = {k: dict(v) for k, v in dv.items()} if isinstance(dv, dict) else {}
    for mac, info in sorted(live.items()):
        rec = dv.get(mac)
        hn = info["hostname"] or (rec or {}).get("hostname", "")
        is_rand = bot_ext.is_random_mac(mac)
        auto_name = ""
        if not is_rand:
            auto_name = bot_ext.auto_name_device(mac, info["ip"], hn, working_devices)
            if auto_name:
                w_rec = dict(working_devices.get(mac) or {})
                w_rec["name"] = auto_name
                working_devices[mac] = w_rec

        if rec and rec.get("known"):
            if first_tick or rec.get("ip") != info["ip"] or (hn and rec.get("hostname") != hn) or auto_name:
                patch = {"ip": info["ip"], "hostname": hn, "last_seen": now_int}
                if auto_name:
                    patch["name"] = auto_name
                updates[mac] = patch
            continue

        if muted or is_rand:
            if (not rec) or (rec.get("ip") != info["ip"]) or (hn and (rec.get("hostname") != hn)) or auto_name:
                patch = {
                    "ip": info["ip"],
                    "hostname": hn,
                    "first_seen": (rec or {}).get("first_seen") or now_int,
                    "last_seen": now_int,
                    "known": False,
                    "ignored": bool((rec or {}).get("ignored", False)),
                }
                if auto_name:
                    patch["name"] = auto_name
                updates[mac] = patch
            continue

        rec_alert = int((rec or {}).get("last_alert") or 0)
        with _last_alert_mem_lock:
            mem_alert = last_alert_mem.get(mac)
        cooldown_ok = (
            (not rec_alert or (now_int - rec_alert >= _ALERT_COOLDOWN))
            and (mem_alert is None or (now_m - mem_alert >= _ALERT_COOLDOWN))
        )
        if cooldown_ok:
            info_card = dict(info)
            if auto_name:
                info_card["auto_name"] = auto_name
            elif rec and rec.get("name"):
                info_card["auto_name"] = rec.get("name")
            new_alerts.append((mac, info_card))
            patch = {
                "ip": info["ip"],
                "hostname": hn,
                "first_seen": (rec or {}).get("first_seen") or now_int,
                "last_seen": now_int,
                "last_alert": now_int,
                "known": False,
                "ignored": bool((rec or {}).get("ignored", False)),
            }
            if auto_name:
                patch["name"] = auto_name
            updates[mac] = patch
        elif (rec or {}).get("ip") != info["ip"] or (hn and (rec or {}).get("hostname") != hn) or auto_name:
            patch = {"ip": info["ip"], "hostname": hn, "last_seen": now_int}
            if auto_name:
                patch["name"] = auto_name
            updates[mac] = patch

    if updates:
        bot_ext.save_devices_updates(updates)

    if new_alerts:
        with _last_alert_mem_lock:
            for mac, _ in new_alerts:
                last_alert_mem[mac] = now_m
            _prune_last_alert_mem_unlocked(last_alert_mem, now_m=now_m)
        if len(new_alerts) >= 3:
            lines = [f"<b>{chr(0x1f195)} Новых устройств в сети: {len(new_alerts)}</b>"]
            items = []
            for mac, info in new_alerts[:15]:
                lbl = info.get("auto_name") or info["hostname"] or info["ip"] or mac
                meta = bot_ext.describe_mac(mac)
                extra = f", {esc(meta)}" if meta else ""
                ip_disp = esc(info["ip"] or "без IP")
                items.append(f"• <b>{esc(lbl)}</b> — <code>{ip_disp}</code> (<code>{esc(mac)}</code>{extra})")
            if len(new_alerts) > 15:
                items.append(f"<i>(и ещё {len(new_alerts) - 15})</i>")
            lines.append(f"<blockquote>{N.join(items)}</blockquote>")
            btns = [[
                {"text": f"{chr(0x1f4f1)} Открыть Устройства", "callback_data": "devmac:page:1"},
                {"text": "🔕 Не беспокоить", "callback_data": "nd:mute:toggle:1"},
            ]]
            if notify_fn is msg:
                notify_fn(N.join(lines), k=True, inline_kb=btns, alert=True)
            else:
                notify_fn(N.join(lines), k=True, inline_kb=btns, is_html=True)
        else:
            bypass_macs = bot_ext.get_bypass_macs()
            for mac, info in new_alerts:
                card_html = _format_new_dev_card(mac, info, bypass=mac in bypass_macs, saved_name=info.get("auto_name", ""))
                if notify_fn is msg:
                    notify_fn(card_html, k=True, inline_kb=_new_dev_kb(mac), alert=True)
                else:
                    notify_fn(card_html, k=True, inline_kb=_new_dev_kb(mac), is_html=True)
    return new_alerts


_WG_GUARD_INTERVAL = 20.0
_COLD_BOOT_UPTIME_SEC = 90.0
_WG_GUARD_BOOT_DELAY = 45.0
_AI_WATCHDOG_BOOT_DELAY = 35.0
_DNS_WAIT_BOOT_SEC = 6.0


def _read_uptime_sec():
    """Читает uptime ядра в секундах из /proc/uptime (или None при ошибке)."""
    try:
        with open("/proc/uptime", encoding="utf-8") as f:
            raw = f.read(64).strip().split()
        if not raw:
            return None
        val = float(raw[0])
        return val if math.isfinite(val) and val >= 0.0 else None
    except Exception:
        return None


def _cold_boot_delay(normal_delay, boot_delay, uptime_threshold=_COLD_BOOT_UPTIME_SEC):
    """Возвращает увеличенную стартовую паузу на холодном старте (uptime < threshold)."""
    up = _read_uptime_sec()
    if up is not None and up < float(uptime_threshold):
        return float(boot_delay)
    return float(normal_delay)


def _wait_for_local_dns(host="127.0.0.1", port=53, timeout=_DNS_WAIT_BOOT_SEC):
    """Короткое ожидание готовности локального DNS на холодном старте (<= timeout с)."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        try:
            with socket.create_connection((host, int(port)), timeout=0.5):
                return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.25)


_WG_RESTART_FAIL = 2
_WG_RETRY_RESTART_FAIL = 6
_WG_FAILOVER_FAIL = 10
_WG_RETRY_RESTART_EVERY = 45
_WG_AUTO_RECOVER_STREAK = 18
_WG_AUTO_BACKOFF_STEPS = (600.0, 1800.0, 3600.0)
_WG_AUTO_STABLE_RESET_SEC = 3600.0
_WG_AUTO_RETRY_TICKS = 90
_WG_FAILOVER_COOLDOWN_SEC = 600.0
_WG_RESTART_COOLDOWN_SEC = 120.0
_WG_RESTART_ALERT_COOLDOWN_SEC = 600.0
_WG_HANDSHAKE_STALE_SEC = 180


_WG_AUTO_RECOVER_ERR_COOLDOWN_SEC = 600.0
_WG_ISP_RECOVER_ALERT_COOLDOWN_SEC = 300.0


def _format_downtime_ru(sec):
    s = max(0, int(round(sec)))
    hrs, rem = divmod(s, 3600)
    mins, secs = divmod(rem, 60)
    parts = []
    if hrs:
        parts.append(f"{hrs} ч")
    if mins:
        parts.append(f"{mins} мин")
    if secs or not parts:
        parts.append(f"{secs} сек")
    return " ".join(parts)


def _wg_auto_min_wait_sec(state):
    lvl = max(0, min(int(state.get("auto_backoff_level", 0)), len(_WG_AUTO_BACKOFF_STEPS) - 1))
    return float(_WG_AUTO_BACKOFF_STEPS[lvl])


def _new_wg_guard_state():
    return {
        "fail": 0,
        "wg_ok_streak": 0,
        "auto_down_ticks": 0,
        "auto_since": 0.0,
        "auto_backoff_level": 0,
        "last_auto_recover_ts": 0.0,
        "wg_stable_since": 0.0,
        "isp_down_since": 0.0,
        "last_restart_ts": -_WG_RESTART_COOLDOWN_SEC,
        "last_failover_try": -_WG_FAILOVER_COOLDOWN_SEC,
        "last_restart_alert": -_WG_RESTART_ALERT_COOLDOWN_SEC,
        "last_recover_err_ts": -_WG_AUTO_RECOVER_ERR_COOLDOWN_SEC,
        "last_hs_warn": -_WG_RESTART_ALERT_COOLDOWN_SEC,
        "last_isp_recover_alert": -_WG_ISP_RECOVER_ALERT_COOLDOWN_SEC,
    }


def _reset_wg_guard_auto_state(state, reset_backoff=False):
    state["fail"] = 0
    state["wg_ok_streak"] = 0
    state["auto_down_ticks"] = 0
    state["auto_since"] = 0.0
    if reset_backoff:
        state["auto_backoff_level"] = 0
        state["last_auto_recover_ts"] = 0.0
        state["wg_stable_since"] = 0.0


def _emit_alert_with_kb(notify_fn, text, k=True, inline_kb=None):
    fn = notify_fn or send_alert
    if inline_kb and (fn is send_alert or getattr(fn, "_accepts_kb", False)):
        return fn(text, k=k, inline_kb=inline_kb)
    if fn is send_alert:
        return fn(text, k=k)
    try:
        return fn(text)
    except TypeError:
        return fn(text, k=k)


def _restart_wg_with_alert(state, now_m, notify_fn, reason=""):
    if now_m - state.get("last_restart_ts", -_WG_RESTART_COOLDOWN_SEC) < _WG_RESTART_COOLDOWN_SEC:
        return "cooldown"
    suffix = f" ({reason})" if reason else ""
    with bot_ext._try_wg_file_lock() as got_lock:
        if not got_lock:
            return None
        if bot_ext.xray_all_get_mode():
            return "xray_all_active"
        state["last_restart_ts"] = now_m
        try:
            res = subprocess.run(
                ["systemctl", "restart", "wg-quick@wg0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35,
            )
            ok = (res.returncode == 0)
            err_detail = (res.stderr or "").strip()[:160] or f"код {res.returncode}"
        except (subprocess.TimeoutExpired, OSError) as e:
            ok = False
            err_detail = str(e)[:160]
    diag_kb = [[{"text": "🩺 Диагностика", "callback_data": "st:diag"}]]
    if ok:
        reset_tg_conn_pool()
        print(f"[wg_guard] restart wg-quick@wg0{suffix}", flush=True)
        if now_m - state.get("last_restart_alert", -_WG_RESTART_ALERT_COOLDOWN_SEC) >= _WG_RESTART_ALERT_COOLDOWN_SEC:
            state["last_restart_alert"] = now_m
            reason_txt = f" ({reason})" if reason else ""
            _emit_alert_with_kb(notify_fn, f"Авто-сторож: VPN перезапущен!{reason_txt}", inline_kb=diag_kb)
        return True
    sys.stderr.write(f"[wg_guard] restart wg-quick@wg0 FAILED{suffix}: {err_detail}\n")
    if now_m - state.get("last_restart_alert", -_WG_RESTART_ALERT_COOLDOWN_SEC) >= _WG_RESTART_ALERT_COOLDOWN_SEC:
        state["last_restart_alert"] = now_m
        _emit_alert_with_kb(notify_fn, f"{chr(0x26a0)} Авто-сторож: не удалось перезапустить wg-quick@wg0 ({err_detail})", inline_kb=diag_kb)
    return False


def _guard_wg_step(state, now_m, notify_fn=None):
    """Один шаг быстрого сторожа wg0 (тик 20 с): гистерезис fail, cooldown рестарта 120 с, TOCTOU-защита."""
    if notify_fn is None:
        notify_fn = send_alert
    with bot_ext._try_wg_file_lock() as got_lock:
        if not got_lock:
            return "wg_busy"
    xall = bot_ext.xray_all_get_mode()
    xall_auto = bot_ext.xray_all_is_auto() if xall else False

    if xall and not xall_auto:
        _reset_wg_guard_auto_state(state, reset_backoff=True)
        state["isp_down_since"] = 0.0
        return "manual_xray_all"

    if xall and xall_auto:
        if not state.get("auto_since"):
            state["auto_since"] = now_m
        down_ticks = state.get("auto_down_ticks", 0)
        # Во время auto_waiting не гоняем dig + wg set каждые 20 с (проверяем раз в 3 тика = 60 с)
        if down_ticks > 0 and state.get("wg_ok_streak", 0) == 0 and (down_ticks + 1) < _WG_AUTO_RETRY_TICKS and (down_ticks % 3 != 0):
            if bot_ext.gateway_ok():
                state["auto_down_ticks"] = down_ticks + 1
            return "auto_waiting"
        if bot_ext.wg_ok():
            state["wg_ok_streak"] = state.get("wg_ok_streak", 0) + 1
            state["auto_down_ticks"] = 0
            min_wait_sec = _wg_auto_min_wait_sec(state)
            if state["wg_ok_streak"] >= _WG_AUTO_RECOVER_STREAK and (now_m - state["auto_since"] >= min_wait_sec):
                with bot_ext._try_wg_file_lock() as got_lock:
                    if not got_lock:
                        return "wg_busy"
                    cur_xall = bot_ext.xray_all_get_mode()
                    cur_auto = bot_ext.xray_all_is_auto() if cur_xall else False
                    if not cur_xall:
                        _reset_wg_guard_auto_state(state)
                        return "wg_ok"
                    if not cur_auto:
                        _reset_wg_guard_auto_state(state, reset_backoff=True)
                        return "manual_xray_all"
                    ok_off, info_off = bot_ext.xray_all_set_mode(False, auto=True)
                if ok_off:
                    reset_tg_conn_pool()
                    _reset_wg_guard_auto_state(state, reset_backoff=False)
                    state["last_auto_recover_ts"] = now_m
                    state["wg_stable_since"] = now_m
                    wait_min = int(round(min_wait_sec / 60.0))
                    notify_fn(f"{chr(0x1f6e1)}{chr(0xfe0f)} Авто-возврат: wg0 стабилен ({_WG_AUTO_RECOVER_STREAK}/{_WG_AUTO_RECOVER_STREAK}, выдержка {wait_min} мин).{N}{info_off}")
                    return "auto_recovered"
                if "включён вручную" in str(info_off):
                    _reset_wg_guard_auto_state(state, reset_backoff=True)
                    return "manual_xray_all"
                if now_m - state.get("last_recover_err_ts", -_WG_AUTO_RECOVER_ERR_COOLDOWN_SEC) >= _WG_AUTO_RECOVER_ERR_COOLDOWN_SEC:
                    state["last_recover_err_ts"] = now_m
                    notify_fn(f"{chr(0x26a0)} Авто-сторож: wg0 ожил, но возврат из «Всё через Xray» не удался ({info_off})")
                return "auto_recover_failed"
            return "auto_recovering"

        state["wg_ok_streak"] = 0
        if bot_ext.gateway_ok():
            state["auto_down_ticks"] = state.get("auto_down_ticks", 0) + 1
            if state["auto_down_ticks"] >= _WG_AUTO_RETRY_TICKS:
                with bot_ext._try_wg_file_lock() as got_lock:
                    if not got_lock:
                        return "wg_busy"
                    cur_xall = bot_ext.xray_all_get_mode()
                    cur_auto = bot_ext.xray_all_is_auto() if cur_xall else False
                    if not cur_xall:
                        _reset_wg_guard_auto_state(state)
                        return "wg_ok"
                    if not cur_auto:
                        _reset_wg_guard_auto_state(state, reset_backoff=True)
                        return "manual_xray_all"
                    if now_m - state.get("last_restart_ts", -_WG_RESTART_COOLDOWN_SEC) < _WG_RESTART_COOLDOWN_SEC:
                        return "auto_waiting"
                    state["auto_down_ticks"] = 0
                    state["last_restart_ts"] = now_m
                    try:
                        res = subprocess.run(
                            ["systemctl", "restart", "wg-quick@wg0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35,
                        )
                        if res.returncode != 0:
                            sys.stderr.write(f"[wg_guard] auto_wg_retry failed rc={res.returncode}: {(res.stderr or '').strip()[:160]}\n")
                    except (subprocess.TimeoutExpired, OSError) as e:
                        sys.stderr.write(f"[wg_guard] auto_wg_retry error: {e}\n")
                return "auto_wg_retry"
        return "auto_waiting"

    state["wg_ok_streak"] = 0
    state["auto_down_ticks"] = 0
    state["auto_since"] = 0.0
    if bot_ext.wg_ok():
        if state.get("isp_down_since", 0.0) > 0.0:
            dur = max(0.0, now_m - state["isp_down_since"])
            state["isp_down_since"] = 0.0
            if now_m - state.get("last_isp_recover_alert", -_WG_ISP_RECOVER_ALERT_COOLDOWN_SEC) >= _WG_ISP_RECOVER_ALERT_COOLDOWN_SEC:
                state["last_isp_recover_alert"] = now_m
                notify_fn(f"🌐 Провайдер ожил (лежал {_format_downtime_ru(dur)}). Канал восстанавливается.")
        state["fail"] = max(0, state.get("fail", 0) - 2)
        if state["fail"] == 0 and state.get("auto_backoff_level", 0) > 0:
            if state.get("wg_stable_since", 0.0) <= 0.0:
                state["wg_stable_since"] = now_m
            elif now_m - state["wg_stable_since"] >= _WG_AUTO_STABLE_RESET_SEC:
                state["auto_backoff_level"] = 0
                state["last_auto_recover_ts"] = 0.0
                state["wg_stable_since"] = 0.0
        hs_age = bot_ext.wg_handshake_age_sec()
        if hs_age is not None and hs_age > _WG_HANDSHAKE_STALE_SEC:
            if now_m - state.get("last_hs_warn", -_WG_RESTART_ALERT_COOLDOWN_SEC) >= _WG_RESTART_ALERT_COOLDOWN_SEC:
                state["last_hs_warn"] = now_m
                print(f"[wg_guard] wg_ok passed, handshake age={hs_age}s (> {_WG_HANDSHAKE_STALE_SEC}s)", flush=True)
        return "wg_ok"
    if not bot_ext.gateway_ok():
        state["fail"] = 0
        state["wg_stable_since"] = 0.0
        return "no_gateway"

    if not bot_ext.isp_direct_ok():
        if not state.get("isp_down_since"):
            state["isp_down_since"] = now_m
            print("[wg_guard] ISP direct check failed — pausing WG fail counter", flush=True)
        return "isp_down"

    if state.get("isp_down_since", 0.0) > 0.0:
        dur = max(0.0, now_m - state["isp_down_since"])
        state["isp_down_since"] = 0.0
        if now_m - state.get("last_isp_recover_alert", -_WG_ISP_RECOVER_ALERT_COOLDOWN_SEC) >= _WG_ISP_RECOVER_ALERT_COOLDOWN_SEC:
            state["last_isp_recover_alert"] = now_m
            notify_fn(f"🌐 Провайдер ожил (лежал {_format_downtime_ru(dur)}). Канал восстанавливается.")

    state["wg_stable_since"] = 0.0
    state["fail"] = state.get("fail", 0) + 1
    fail = state["fail"]
    hs_age = bot_ext.wg_handshake_age_sec()
    hs_info = f"hs_age={hs_age}s" if hs_age is not None else "hs_age=n/a"
    print(f"[wg_guard] wg_ok failed fail={fail} {hs_info}", flush=True)

    if fail in (_WG_RESTART_FAIL, _WG_RETRY_RESTART_FAIL):
        rk = _restart_wg_with_alert(state, now_m, notify_fn, reason=f"fail={fail}, {hs_info}")
        if rk is None:
            return "wg_busy"
        if rk == "cooldown":
            return "wg_restart_cooldown"
        if rk == "xray_all_active":
            return "manual_xray_all" if not bot_ext.xray_all_is_auto() else "auto_waiting"
        return "wg_restarted" if rk else "wg_restart_failed"
    if fail >= _WG_FAILOVER_FAIL:
        if now_m - state.get("last_failover_try", -_WG_FAILOVER_COOLDOWN_SEC) >= _WG_FAILOVER_COOLDOWN_SEC:
            if bot_ext.xray_all_candidate_ready(non_blocking_probe=True):
                with bot_ext._try_wg_file_lock() as got_lock:
                    if not got_lock:
                        return "wg_busy"
                    cur_xall = bot_ext.xray_all_get_mode()
                    cur_auto = bot_ext.xray_all_is_auto() if cur_xall else False
                    if cur_xall and not cur_auto:
                        _reset_wg_guard_auto_state(state, reset_backoff=True)
                        return "manual_xray_all"
                    if cur_xall and cur_auto:
                        state["fail"] = 0
                        if not state.get("auto_since"):
                            state["auto_since"] = now_m
                        return "auto_waiting"
                    state["last_failover_try"] = now_m
                    ok_x, info_x = bot_ext.xray_all_set_mode(True, auto=True)
                if ok_x:
                    reset_tg_conn_pool()
                    if state.get("last_auto_recover_ts", 0.0) > 0.0 and (now_m - state["last_auto_recover_ts"] < _WG_AUTO_STABLE_RESET_SEC):
                        state["auto_backoff_level"] = min(
                            int(state.get("auto_backoff_level", 0)) + 1,
                            len(_WG_AUTO_BACKOFF_STEPS) - 1,
                        )
                    else:
                        state["auto_backoff_level"] = 0
                    state["last_auto_recover_ts"] = 0.0
                    state["wg_stable_since"] = 0.0
                    state["fail"] = 0
                    state["wg_ok_streak"] = 0
                    state["auto_down_ticks"] = 0
                    state["auto_since"] = now_m
                    wait_min = int(round(_wg_auto_min_wait_sec(state) / 60.0))
                    slot_info = (
                        f"fast: {bot_ext.ai_fast_summary()}"
                        if bot_ext.ai_fast_exists()
                        else f"fallback best: {bot_ext.ai_best_label()}"
                    )
                    notify_fn(
                        f"{chr(0x1f6a8)} Автопереход: wg0 не отвечает → включён «Всё через Xray» ({slot_info}).{N}"
                        f"Вернёмся на wg0 после >= {wait_min} мин и {_WG_AUTO_RECOVER_STREAK} проверок подряд."
                    )
                    return "auto_failover_on"
                if "включён вручную" in str(info_x):
                    _reset_wg_guard_auto_state(state, reset_backoff=True)
                    return "manual_xray_all"
                notify_fn(f"{chr(0x26a0)} Авто-failover: не удалось включить «Всё через Xray» ({info_x})")
                return "auto_failover_failed"
            state["last_failover_try"] = now_m
        if (fail - _WG_FAILOVER_FAIL) > 0 and (fail - _WG_FAILOVER_FAIL) % _WG_RETRY_RESTART_EVERY == 0:
            rk = _restart_wg_with_alert(state, now_m, notify_fn, reason=f"periodic fail={fail}, {hs_info}")
            if rk is None:
                return "wg_busy"
            if rk == "cooldown":
                return "wg_restart_cooldown"
            if rk == "xray_all_active":
                return "manual_xray_all" if not bot_ext.xray_all_is_auto() else "auto_waiting"
            return "wg_restarted" if rk else "wg_restart_failed"
    return "wg_degraded"


def wg_watchdog_loop():
    """Отдельный лёгкий поток мониторинга wg0 с тиком 20 секунд (и увеличенной стартовой паузой на холодном старте)."""
    wg_state = _new_wg_guard_state()
    next_tick = time.monotonic() + _cold_boot_delay(_WG_GUARD_INTERVAL, _WG_GUARD_BOOT_DELAY)

    def _notify_async(text, k=True, inline_kb=None):
        _ui(send_alert, text, k=k, inline_kb=inline_kb)

    _notify_async._accepts_kb = True

    while True:
        rem = next_tick - time.monotonic()
        if rem > 0:
            time.sleep(rem)
        try:
            _guard_wg_step(wg_state, time.monotonic(), notify_fn=_notify_async)
        except Exception as e:
            sys.stderr.write(f"[wg_guard] Ошибка сторожа wg0: {e}\n")
        next_tick = max(next_tick + _WG_GUARD_INTERVAL, time.monotonic() + 1.0)


_LAST_ALERT_MEM_MAX = 512
_last_alert_mem_lock = threading.Lock()
_last_alert_mem = {}


def _prune_last_alert_mem_unlocked(cache, now_m=None, max_items=_LAST_ALERT_MEM_MAX):
    """Удаляет протухшие записи старше _ALERT_COOLDOWN и ограничивает размер кэша сверху."""
    cur_m = time.monotonic() if now_m is None else float(now_m)
    expired = [k for k, ts in cache.items() if (cur_m - float(ts)) >= _ALERT_COOLDOWN]
    for k in expired:
        cache.pop(k, None)
    cap = max(1, int(max_items))
    if len(cache) > cap:
        oldest = sorted(cache.items(), key=lambda kv: float(kv[1]))
        for k, _ in oldest[:len(cache) - cap]:
            cache.pop(k, None)


def _prune_last_alert_mem(cache=None, now_m=None, max_items=_LAST_ALERT_MEM_MAX):
    target = _last_alert_mem if cache is None else cache
    with _last_alert_mem_lock:
        _prune_last_alert_mem_unlocked(target, now_m=now_m, max_items=max_items)


def _is_ascii_digits(s):
    return isinstance(s, str) and bool(s) and s.isascii() and s.isdigit()


def guard():
    """Основной 2-минутный цикл мониторинга устройств, подписок и нагрева CPU."""
    first_tick = True
    last_warm_alert = -1800.0
    last_heat_alert = -1800.0
    warm_alert_active = False
    last_prune = -21600.0
    while True:
        time.sleep(120)
        try:
            now_m = time.monotonic()
            _check_new_devices(first_tick, _last_alert_mem, notify_fn=send_alert)
            first_tick = False
            if now_m - last_prune >= 21600:
                last_prune = now_m
                pruned = bot_ext.prune_stale_devices(7)
                if pruned:
                    sys.stdout.write(f"[devices] pruned {len(pruned)} stale: {', '.join(pruned)}\n")
                    sys.stdout.flush()
            bot_ext.ai_check(send_alert)
            _heavy(_run_ai_sub_tick_bg)
            tval = bot_ext.read_cpu_temp_c()
            if tval is not None:
                tp = int(tval)
                if tp < 55:
                    warm_alert_active = False
                if tp > 70 and (now_m - last_heat_alert >= 1800):
                    last_heat_alert = now_m
                    last_warm_alert = now_m
                    warm_alert_active = True
                    send_alert(f"{chr(0x1f525)} Перегрев CPU: {tp} °C!", inline_kb=_heat_kb(tp))
                elif tp >= 60 and not warm_alert_active and (now_m - last_warm_alert >= 1800):
                    last_warm_alert = now_m
                    warm_alert_active = True
                    send_alert(f"{chr(0x1f321)}{chr(0xfe0f)} Температура CPU достигла {tp} °C!", inline_kb=_heat_kb(tp))
        except Exception as e:
            sys.stderr.write(f"[guard] Ошибка сторожа: {e}\n")


_AI_WATCHDOG_INTERVAL = 43200.0
_TG_HEALTH_INTERVAL = 21600.0
_TG_FAIL_ALERT_COOLDOWN = 21600.0
_RU_ZONE_CHECK_INTERVAL = 43200.0
_RU_ZONE_ALERT_COOLDOWN = 86400.0
_BIN_UPDATES_FIRST_DELAY = 720.0
_BIN_UPDATES_CHECK_INTERVAL = 86400.0
_tg_fail_alert_ts = 0.0
_ru_zone_alert_ts = 0.0


def _check_ru_zone_alert(notify_fn=None):
    """Проверяет свежесть и статус обновления ru.zone и шлёт алерт с cooldown 24 ч при сбое или протухании > 14 дн."""
    global _ru_zone_alert_ts
    health = bot_ext.ru_zone_health()
    if health.get("ok"):
        _ru_zone_alert_ts = 0.0
        return "ok"
    now_m = time.monotonic()
    if _ru_zone_alert_ts and (now_m - _ru_zone_alert_ts < _RU_ZONE_ALERT_COOLDOWN):
        return "cooldown"
    _ru_zone_alert_ts = now_m
    age_txt = bot_ext.format_ru_zone_age(health)
    status = health.get("status") or "неизвестен"
    fn = notify_fn or send_alert
    ru_txt = (
        f"{chr(0x26a0)} Проблема с базой подсетей РФ (ru.zone): {age_txt}.{N}"
        f"Статус последнего обновления: {status}. Проверьте логи и сеть."
    )
    ru_kb = [[{"text": "📋 Логи ru-zone", "callback_data": "sys:logs:ru-zone:warn:24h"}]]
    if fn is send_alert or getattr(fn, "_accepts_kb", False):
        fn(ru_txt, k=True, inline_kb=ru_kb)
    else:
        fn(ru_txt, k=True)
    return "alerted"


def _run_tg_health_check():
    """Проверяет tg1/tg2, сбрасывает пул при автолечении и шлёт алерт только при провале."""
    global _tg_fail_alert_ts
    status, info = bot_ext.ai_tg_health_step()
    if status == "ok":
        _tg_fail_alert_ts = 0.0
    elif status == "healed":
        _tg_fail_alert_ts = 0.0
        reset_tg_conn_pool()
        print(f"[tg_health] Автолечение TG: {info}", flush=True)
    elif status == "fail":
        now_m = time.monotonic()
        if not _tg_fail_alert_ts or (now_m - _tg_fail_alert_ts >= _TG_FAIL_ALERT_COOLDOWN):
            _tg_fail_alert_ts = now_m
            kb = [
                [{"text": "✈️ Найти узлы TG", "callback_data": "ai:scan:tgfast"}],
                [{"text": "✈️ Telegram → wg0", "callback_data": "tg:mode:wg0"}],
            ]
            msg(f"{chr(0x26a0)} Автолечение каналов Telegram не удалось.{N}{esc(info)}", k=True, inline_kb=kb)
    return status, info


def _check_self_update_result():
    """Отправляет итог отвязанного самообновления проекта, если он готов в /run."""
    try:
        report_html = bot_ext.pop_self_update_result()
        if report_html:
            send_alert(report_html, is_html=True)
    except Exception as e:
        sys.stderr.write(f"[self_update] Ошибка отправки итога обновления: {_mask_tok(e)}\n")


def _updates_kb(proj_res=None):
    """Клавиатура экрана обновлений: кнопка подготовки появляется при наличии обновления проекта."""
    kb = []
    if isinstance(proj_res, dict) and proj_res.get("configured") and proj_res.get("status") == "update_available":
        kb.append([{"text": "⬇️ Подготовить обновление", "callback_data": "act:selfupd:prep"}])
    kb.append([{"text": "🔄 Проверить снова", "callback_data": "act:updates:force"}])
    kb.append([{"text": "◀️ Система", "callback_data": "sys:manage"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}])
    return kb


def ai_watchdog_loop():
    """Независимые монотонные циклы: 6 ч автолечение TG и 12 ч сторож ИИ-узла."""
    try:
        time.sleep(_cold_boot_delay(15.0, _AI_WATCHDOG_BOOT_DELAY))
        if not os.path.exists(bot_ext.AI_SUB_FP_FILE) and bot_ext.ai_sub_configured():
            bot_ext.refresh_sub_fingerprint()
    except Exception as e:
        sys.stderr.write(f"[ai_watchdog] Ошибка инициализации отпечатка: {e}\n")

    now_m = time.monotonic()
    next_ai = now_m + _AI_WATCHDOG_INTERVAL
    next_tg = now_m + _TG_HEALTH_INTERVAL
    next_ru = now_m + _RU_ZONE_CHECK_INTERVAL
    next_upd = now_m + _BIN_UPDATES_FIRST_DELAY
    while True:
        _check_self_update_result()
        ran = False
        if time.monotonic() >= next_tg:
            next_tg = time.monotonic() + _TG_HEALTH_INTERVAL
            ran = True
            try:
                _run_tg_health_check()
            except Exception as e:
                sys.stderr.write(f"[tg_health] Ошибка проверки TG: {e}\n")
        if time.monotonic() >= next_ai:
            next_ai = time.monotonic() + _AI_WATCHDOG_INTERVAL
            ran = True
            try:
                if bot_ext.ai_watchdog_step(send_alert) == "auto_replaced":
                    reset_tg_conn_pool()
            except Exception as e:
                sys.stderr.write(f"[ai_watchdog] Ошибка сторожа ИИ: {e}\n")
        if time.monotonic() >= next_ru:
            next_ru = time.monotonic() + _RU_ZONE_CHECK_INTERVAL
            ran = True
            try:
                _check_ru_zone_alert(send_alert)
            except Exception as e:
                sys.stderr.write(f"[ru_zone] Ошибка проверки ru.zone: {e}\n")
        if time.monotonic() >= next_upd:
            next_upd = time.monotonic() + _BIN_UPDATES_CHECK_INTERVAL
            ran = True
            try:
                alert_html = bot_ext.bin_updates_tick()
                if alert_html:
                    send_alert(
                        alert_html,
                        is_html=True,
                        inline_kb=[[{"text": "🔄 Обновления", "callback_data": "act:updates"}]],
                    )
            except Exception as e:
                sys.stderr.write(f"[bin_updates] Ошибка проверки обновлений: {_mask_tok(e)}\n")
        if not ran:
            rem = min(next_ai, next_tg, next_ru, next_upd) - time.monotonic()
            if rem > 0:
                time.sleep(min(60.0, rem))


def _pick_xray_all_socks_proxy():
    """Возвращает (proxy_url, slot_label) для замера скорости в xray-all (:10810 fast или fallback :10808 best)."""
    fast_port = int(getattr(bot_ext, "FAST_SOCKS_PORT", 10810))
    try:
        with socket.create_connection(("127.0.0.1", fast_port), timeout=0.5):
            slot = "fast" if bot_ext.ai_fast_exists() else "fallback best"
            return getattr(bot_ext, "AI_FAST_SOCKS", f"socks5h://127.0.0.1:{fast_port}"), slot
    except OSError:
        return bot_ext.AI_SOCKS, "fallback best"


def speed(mid=None, reply_ttl=None):
    """Замеряет внешний IP, задержку и скорость скачивания (через wg0 или fast/fallback best в режиме Xray-All)."""
    xall = bot_ext.xray_all_get_mode()
    if xall:
        proxy_url, slot_lbl = _pick_xray_all_socks_proxy()
        lbl = f"Всё через Xray ({slot_lbl})"
        curl_route = ["--proxy", proxy_url]
    else:
        lbl = "VPN (wg0)"
        curl_route = ["--interface", "wg0"]
    loading_txt = f"{chr(0x23f3)} Замеряю скорость {esc(lbl)} (5 сек)..."
    if mid:
        edit_msg(mid, loading_txt, dl_delay=reply_ttl)
    else:
        mid = msg(loading_txt, dl_delay=reply_ttl)
    info = {}
    try:
        res_ip = subprocess.run(
            ["curl", "-4s", *curl_route, "-m", "5", "http://ip-api.com/json/?lang=ru"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=7
        )
        raw_info = res_ip.stdout.strip()
        parsed_info = json.loads(raw_info) if raw_info else {}
        info = parsed_info if isinstance(parsed_info, dict) else {}
    except Exception as e:
        sys.stderr.write(f"[speed] Ошибка ip-api: {e}\n")

    pg = "—"
    try:
        res_pg = subprocess.run(
            ["curl", "-4", *curl_route, "-sI", "-o", "/dev/null", "-w", "%{http_code} %{time_starttransfer}", "-m", "3", "https://dns.google"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=6,
        )
        if res_pg.returncode == 0:
            parts_pg = (res_pg.stdout or "").strip().split()
            code_pg = parts_pg[0] if parts_pg else ""
            if code_pg and code_pg != "000":
                t_val = float(parts_pg[1].replace(",", ".")) if len(parts_pg) > 1 else 0.0
                if t_val > 0:
                    pg = str(round(t_val * 1000))
    except Exception:
        pg = "—"

    # Скачивание в /dev/null без расхода диска/RAM в /tmp, замер скорости через вывод curl
    cmd = ["curl", "-4Ls", *curl_route, "-m", "5", "-o", "/dev/null", "-w", "%{http_code} %{speed_download}", "https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb"]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=8)
        parts_dl = (res.stdout or "").strip().split()
        code_dl = parts_dl[0] if len(parts_dl) >= 2 else ""
        bps_raw = parts_dl[1] if len(parts_dl) >= 2 else (parts_dl[0] if parts_dl else "0")
        if res.returncode in (0, 28) and code_dl in ("200", "206"):
            bps = float(bps_raw.replace(",", "."))
            mbps = round(bps * 8 / 1_000_000, 1) if bps > 0 else 0.0
        else:
            mbps = 0.0
    except Exception:
        mbps = 0.0

    btns = [
        [{"text": "🔄 Повторить", "callback_data": "st:speed"}],
        [{"text": "◀️ Диагностика", "callback_data": "st:diag"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
    ]
    out = (
        f"<b>{chr(0x1f30d)} {esc(lbl)}</b>{N}"
        f"<blockquote>IP: <code>{esc(info.get('query', '—'))}</code>{N}"
        f"Страна: {esc(info.get('country', '—'))} ({esc(info.get('city', '—'))}){N}"
        f"Отклик: <code>{esc(pg)} мс</code>{N}"
        f"{chr(0x1f680)} Скорость: <code>{esc(mbps)} Мбит/с</code></blockquote>"
    )
    edit_msg(mid, out, inline_kb=btns, dl_delay=reply_ttl)


AG_PAUSE_FILE = bot_ext.AG_PAUSE_FILE
ag_pause_until = 0
ag_pause_until_mono = 0.0
ag_pause_gen = 0
_ag_pause_cv = threading.Condition()
_ag_pause_timer_alive = False


_AG_PAUSE_MAX_SEC = 86400.0
_TG_FILE_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def _read_bot_info_file(path):
    """Безопасно читает текстовый файл справки /etc/bot-*.txt."""
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[info] Ошибка чтения {path}: {e}\n")
        return None


_DELAYED_LOCK_COOLDOWN_SEC = 10.0
_delayed_lock_gen = {}
_delayed_lock_mu = threading.Lock()


def _unlock_lock_safe(lock):
    with _delayed_lock_mu:
        _delayed_lock_gen[id(lock)] = _delayed_lock_gen.get(id(lock), 0) + 1
    try:
        if lock.locked():
            lock.release()
    except RuntimeError:
        pass


def _schedule_delayed_unlock(lock, delay_sec=_DELAYED_LOCK_COOLDOWN_SEC):
    with _delayed_lock_mu:
        gen = _delayed_lock_gen.get(id(lock), 0) + 1
        _delayed_lock_gen[id(lock)] = gen

    def _unlock():
        with _delayed_lock_mu:
            if _delayed_lock_gen.get(id(lock)) != gen:
                return
        try:
            if lock.locked():
                lock.release()
        except RuntimeError:
            pass

    t = threading.Timer(float(delay_sec), _unlock)
    t.daemon = True
    t.start()


def _make_delayed_lock_reaper(lock, cooldown_sec=_DELAYED_LOCK_COOLDOWN_SEC):
    def _on_done(rc):
        if isinstance(rc, int) and rc != 0:
            _unlock_lock_safe(lock)
        else:
            _schedule_delayed_unlock(lock, cooldown_sec)

    return _on_done


def _tail_esc_utf16(raw, max_units):
    """Экранирует HTML и безопасно обрезает хвост по UTF-16 без разрыва сущностей и суррогатов."""
    s = esc(raw)
    if bot_ext._utf16_len(s) <= max_units:
        return s
    part_rev, _ = bot_ext._slice_utf16(s[::-1], max_units)
    out = part_rev[::-1]
    semi = out.find(";")
    amp = out.find("&")
    if semi != -1 and semi <= 8 and (amp == -1 or semi < amp):
        out = out[semi + 1:]
    return out


def _spawn_power_cmd(cmd, on_done=None):
    """Запускает отложенную команду питания/рестарта (через systemd-run при наличии) и ждёт её без зомби."""
    sr = shutil.which("systemd-run")
    argv = [sr, "--no-block", "--collect", "--", "/bin/sh", "-c", cmd] if sr else ["sh", "-c", cmd]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )

    def _reap():
        rc = -1
        try:
            rc = proc.wait()
        except Exception:
            rc = -1
        finally:
            if on_done is not None:
                try:
                    on_done(rc)
                except Exception:
                    pass

    threading.Thread(target=_reap, name="power-reap", daemon=True).start()
    return proc


def _nat_pause_insert_pos():
    """Возвращает 1-based позицию в nat PREROUTING строго после BYPASS_MAC_DNS или None."""
    out = bot_ext._run_out(["iptables", "-w", "5", "-t", "nat", "-S", "PREROUTING"], timeout=8)
    rules = [l.strip() for l in out.splitlines() if l.strip().startswith("-A PREROUTING ")]
    for idx, line in enumerate(rules, 1):
        if "-j BYPASS_MAC_DNS" in line:
            return idx + 1
    return None


def _rollback_ag_pause_rules(inserted):
    for prev_spec in inserted:
        try:
            subprocess.run(
                ["iptables", "-w", "5", "-t", "nat", "-D", "PREROUTING", *prev_spec],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
            )
        except (subprocess.TimeoutExpired, OSError) as e:
            sys.stderr.write(f"[ag_pause] Ошибка отката правила iptables: {e}\n")


def _ensure_ag_pause_iptables(inserted_out=None):
    lan_if = bot_ext._lan_if_name()
    inserted = []
    for p in ("udp", "tcp"):
        rule_spec = ["-i", lan_if, "-p", p, "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8:53"]
        try:
            chk = subprocess.run(
                ["iptables", "-w", "5", "-t", "nat", "-C", "PREROUTING", *rule_spec],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
            )
        except (subprocess.TimeoutExpired, OSError) as e:
            _rollback_ag_pause_rules(inserted)
            return False, f"Ошибка проверки iptables nat ({p}): {e}"
        if chk.returncode != 0:
            try:
                pos = _nat_pause_insert_pos()
            except (subprocess.TimeoutExpired, OSError) as e:
                _rollback_ag_pause_rules(inserted)
                return False, f"Ошибка чтения nat PREROUTING: {e}"
            if pos is None:
                _rollback_ag_pause_rules(inserted)
                return False, "Не найдено правило BYPASS_MAC_DNS в nat PREROUTING — пауза не применена."
            try:
                res = subprocess.run(
                    ["iptables", "-w", "5", "-t", "nat", "-I", "PREROUTING", str(pos), *rule_spec],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=8,
                )
            except (subprocess.TimeoutExpired, OSError) as e:
                _rollback_ag_pause_rules(inserted)
                return False, f"Ошибка вставки iptables nat ({p}): {e}"
            if res.returncode != 0:
                _rollback_ag_pause_rules(inserted)
                return False, (res.stderr or "").strip() or f"Ошибка iptables nat ({p})"
            inserted.append(rule_spec)
    if inserted_out is not None:
        inserted_out.extend(inserted)
    return True, ""


def _has_ag_pause_rules():
    lan_if = bot_ext._lan_if_name()
    for iface_args in (["-i", lan_if], []):
        for p in ("udp", "tcp"):
            try:
                rc = subprocess.run(
                    ["iptables", "-w", "5", "-t", "nat", "-C", "PREROUTING", *iface_args, "-p", p, "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8:53"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                ).returncode
                if rc == 0:
                    return True
            except Exception:
                pass
    return False


_AG_RESUME_RETRY_SEC = 30.0
_AG_RESUME_ERR_ALERT_COOLDOWN_SEC = 600.0


def _ag_resume_timer_worker():
    global _ag_pause_timer_alive
    last_err_alert_ts = -_AG_RESUME_ERR_ALERT_COOLDOWN_SEC
    try:
        while True:
            with _ag_pause_cv:
                if ag_pause_until <= 0 and ag_pause_until_mono <= 0:
                    _ag_pause_timer_alive = False
                    return
                if ag_pause_until > 0 and ag_pause_until_mono > 0:
                    rem = ag_pause_until_mono - time.monotonic()
                else:
                    rem = ag_pause_until - time.time()
                gen = ag_pause_gen
                if rem > 0:
                    _ag_pause_cv.wait(timeout=min(rem, 3600.0))
                    continue
            try:
                now_m = time.monotonic()
                should_alert = (now_m - last_err_alert_ts) >= _AG_RESUME_ERR_ALERT_COOLDOWN_SEC
                ok = resume_ag(notify=should_alert, expected_gen=gen)
                if ok:
                    last_err_alert_ts = -_AG_RESUME_ERR_ALERT_COOLDOWN_SEC
                    continue
                with _ag_pause_cv:
                    still_active = (ag_pause_gen == gen and (ag_pause_until > 0 or ag_pause_until_mono > 0))
                    if still_active:
                        if should_alert:
                            last_err_alert_ts = now_m
                        _ag_pause_cv.wait(timeout=_AG_RESUME_RETRY_SEC)
            except Exception as e:
                sys.stderr.write(f"[ag_pause] Ошибка автовозобновления AdGuard: {_mask_tok(e)}\n")
                with _ag_pause_cv:
                    _ag_pause_cv.wait(timeout=_AG_RESUME_RETRY_SEC)
    finally:
        with _ag_pause_cv:
            _ag_pause_timer_alive = False


def _spawn_ag_resume_timer(delay=0.0, gen=None):
    global _ag_pause_timer_alive
    with _ag_pause_cv:
        if not _ag_pause_timer_alive:
            _ag_pause_timer_alive = True
            threading.Thread(target=_ag_resume_timer_worker, name="ag-pause-timer", daemon=True).start()
        else:
            _ag_pause_cv.notify_all()


def ag_menu(mid=None):
    """Показывает меню паузы (15м / 30м / 1ч) или статуса блокировщика AdGuard Home."""
    rem = _ag_pause_remaining_sec()
    if rem > 0:
        mins = max(1, (rem + 59) // 60)
        txt = f"<b>{chr(0x23f8)}{chr(0xfe0f)} Пауза AdGuard</b>{N}<blockquote>Защита приостановлена (осталось <code>~{mins} мин</code>).</blockquote>"
        btns = [
            [{"text": "▶️ Включить защиту сейчас", "callback_data": "ag:resume"}],
            [{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
        ]
    else:
        txt = f"<b>{chr(0x23f8)}{chr(0xfe0f)} Пауза AdGuard</b>{N}<blockquote>На сколько приостановить фильтрацию DNS?</blockquote>"
        btns = [
            [
                {"text": "⏸️ 15 мин", "callback_data": "ag:pause:900"},
                {"text": "⏸️ 30 мин", "callback_data": "ag:pause:1800"},
                {"text": "⏸️ 1 час", "callback_data": "ag:pause:3600"},
            ],
            [{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
        ]
    if mid:
        edit_msg(mid, txt, inline_kb=btns)
    else:
        msg(txt, inline_kb=btns)


def resume_ag(notify=True, mid=None, expected_gen=None):
    """Снимает временное перенаправление DNS на 8.8.8.8 и включает защиту AdGuard Home."""
    global ag_pause_until, ag_pause_until_mono, ag_pause_gen
    lan_if = bot_ext._lan_if_name()
    alert_kind = None
    with bot_ext.vpn_route_file_lock():
        with _ag_pause_cv:
            if expected_gen is not None and ag_pause_gen != expected_gen:
                return False
        for iface_args in (["-i", lan_if], []):
            for p in ("udp", "tcp"):
                try:
                    while subprocess.run(
                        ["iptables", "-w", "5", "-t", "nat", "-D", "PREROUTING", *iface_args, "-p", p, "--dport", "53", "-j", "DNAT", "--to-destination", "8.8.8.8:53"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                    ).returncode == 0:
                        pass
                except (subprocess.TimeoutExpired, OSError) as e:
                    sys.stderr.write(f"[resume_ag] Ошибка удаления правила iptables ({p}): {e}\n")
                    alert_kind = "err"
                    break
            if alert_kind == "err":
                break
        if alert_kind is None and _has_ag_pause_rules():
            sys.stderr.write("[resume_ag] Не удалось удалить правила паузы AdGuard из iptables — сохраняю ag-pause.ts\n")
            alert_kind = "err"
        if alert_kind is None:
            with _ag_pause_cv:
                ag_pause_until = 0
                ag_pause_until_mono = 0.0
                ag_pause_gen += 1
                _ag_pause_cv.notify_all()
            if os.path.exists(AG_PAUSE_FILE):
                try:
                    os.unlink(AG_PAUSE_FILE)
                except OSError:
                    pass
            alert_kind = "ok"
    if alert_kind == "err":
        if notify:
            err_txt = "⚠️ Не удалось снять правило паузы AdGuard в iptables — защита пока на паузе."
            if mid:
                edit_msg(
                    mid,
                    err_txt,
                    inline_kb=[
                        [{"text": "▶️ Включить защиту сейчас", "callback_data": "ag:resume"}],
                        [{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}],
                    ],
                )
            else:
                send_alert(err_txt)
        return False
    if notify:
        if mid:
            edit_msg(
                mid,
                f"{chr(0x1f6e1)}{chr(0xfe0f)} Защита AdGuard снова включена!",
                inline_kb=[[{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
            )
        else:
            send_alert(f"{chr(0x1f6e1)}{chr(0xfe0f)} Защита AdGuard снова включена!")
    return True


def _pause_ag_core(sec=300):
    """Ставит AdGuard на паузу на sec секунд; возвращает (ok, err_msg, until_ts)."""
    global ag_pause_until, ag_pause_until_mono, ag_pause_gen
    sec = max(1, min(int(sec), int(_AG_PAUSE_MAX_SEC)))
    with bot_ext.vpn_route_file_lock():
        inserted = []
        ok_ipt, err_ipt = _ensure_ag_pause_iptables(inserted_out=inserted)
        if not ok_ipt:
            return False, err_ipt, 0
        until_ts = int(time.time() + sec)
        try:
            bot_ext._atomic_write(AG_PAUSE_FILE, f"{until_ts}{N}", mode=0o644)
        except Exception as e:
            sys.stderr.write(f"[pause_ag] Ошибка записи {AG_PAUSE_FILE}: {e}\n")
            _rollback_ag_pause_rules(inserted)
            return False, f"Ошибка записи {AG_PAUSE_FILE}: {e}", 0
        with _ag_pause_cv:
            ag_pause_until = time.time() + sec
            ag_pause_until_mono = time.monotonic() + sec
            ag_pause_gen += 1
            gen = ag_pause_gen
            _ag_pause_cv.notify_all()
    _spawn_ag_resume_timer(sec, gen)
    return True, "", until_ts


def pause_ag(sec=300, mid=None):
    """Временно переводит DNS-трафик в обход AdGuard Home на sec секунд с автовозвратом."""
    ok, err_ipt, _ = _pause_ag_core(sec=sec)
    nav_row = [{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]
    if not ok:
        edit_msg(mid, f"❌ {esc(err_ipt)}", inline_kb=[nav_row])
        return False
    lbl = "1 час" if sec == 3600 else f"{sec // 60} мин"
    edit_msg(
        mid,
        f"{chr(0x23f8)}{chr(0xfe0f)} AdGuard на паузе ({lbl})!",
        inline_kb=[
            [{"text": "▶️ Включить защиту сейчас", "callback_data": "ag:resume"}],
            nav_row,
        ],
    )
    return True


def _init_ag_pause():
    global ag_pause_until, ag_pause_until_mono, ag_pause_gen
    until = 0.0
    if os.path.exists(AG_PAUSE_FILE):
        try:
            with open(AG_PAUSE_FILE, encoding="utf-8") as f:
                until = float(f.read().strip())
        except Exception:
            until = 0.0
    if not math.isfinite(until):
        until = 0.0
    now_ts = time.time()
    rem = until - now_ts
    if rem > _AG_PAUSE_MAX_SEC:
        rem = _AG_PAUSE_MAX_SEC
        until = now_ts + rem
    if rem > 1.0:
        try:
            with bot_ext.vpn_route_file_lock():
                ok_ipt, err_ipt = _ensure_ag_pause_iptables()
                if not ok_ipt:
                    sys.stderr.write(f"[init_ag_pause] {err_ipt}\n")
                    return
                with _ag_pause_cv:
                    ag_pause_until = until
                    ag_pause_until_mono = time.monotonic() + rem
                    ag_pause_gen += 1
                    gen = ag_pause_gen
                    _ag_pause_cv.notify_all()
            _spawn_ag_resume_timer(rem, gen)
        except Exception as e:
            sys.stderr.write(f"[init_ag_pause] Ошибка восстановления паузы AdGuard: {e}\n")
    else:
        if os.path.exists(AG_PAUSE_FILE) or _has_ag_pause_rules():
            try:
                resume_ag(notify=False)
            except Exception as e:
                sys.stderr.write(f"[init_ag_pause] Ошибка снятия просроченной паузы AdGuard: {e}\n")


def handle_document(doc, caption=""):
    """Принимает загруженный .conf-файл WireGuard для замены wg0.conf."""
    fsize = (doc or {}).get("file_size") or 0
    if fsize > 65536:
        msg("❌ Файл слишком большой (максимум 64 КБ).")
        return
    file_id = (doc or {}).get("file_id")
    if not file_id:
        msg("❌ Не удалось получить file_id от Telegram.")
        return
    file_info = api("getFile", {"file_id": file_id})
    fp = ((file_info or {}).get("result") or {}).get("file_path")
    if not fp:
        msg("❌ Не удалось получить файл от Telegram.")
        return
    if (
        not isinstance(fp, str)
        or not _TG_FILE_PATH_RE.fullmatch(fp)
        or fp.startswith("/")
        or ".." in fp.split("/")
    ):
        msg("❌ Некорректный путь файла от Telegram.")
        return
    last_err = None
    xall = bot_ext.xray_all_get_mode()
    want_proxy = (bot_ext.tg_get_mode() != "wg0" or xall)
    allow_direct = not xall
    for attempt in range(2):
        conn = None
        try:
            cur_proxy = want_proxy if (attempt == 0 or xall) else False
            conn = _open_tg_conn(handshake_timeout=10.0, use_proxy=cur_proxy, allow_direct=allow_direct)
            conn.timeout = 15.0
            if conn.sock is not None:
                conn.sock.settimeout(15.0)
            conn.request("GET", f"/file/bot{TOK}/{fp}", headers={"Connection": "close"})
            resp = conn.getresponse()
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status}")
            raw_bytes = resp.read(65537)
            break
        except Exception as e:
            last_err = e
            if attempt == 0:
                time.sleep(0.15)
        finally:
            _close_conn(conn)
    else:
        sys.stderr.write(f"[doc] Ошибка загрузки файла Telegram: {_mask_tok(last_err)}\n")
        msg("❌ Не удалось скачать файл от Telegram.")
        return
    if len(raw_bytes) > 65536:
        msg("❌ Файл слишком большой (максимум 64 КБ).")
        return
    try:
        raw = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        msg("❌ Файл должен быть текстовым (.conf в UTF-8).")
        return
    if "[interface]" not in raw.lower():
        msg("❌ В файле не найдена секция [Interface].")
        return
    cap = (caption or "").strip()
    m_prof = re.match(r"^(?:профиль|profile)(?:\s+(.*))?$", cap, re.I)
    if m_prof:
        prof_name = (m_prof.group(1) or "").strip()
        if not bot_ext._is_valid_wg_profile_name(prof_name):
            msg("❌ Некорректное имя профиля. Используйте: <code>профиль &lt;имя&gt;</code> (латиница, цифры, ._- до 40 символов).")
            return
        save_mid = msg(f"⏳ Проверяю и сохраняю профиль <code>{esc(prof_name)}</code>...")
        ok_p, info_p = bot_ext.wg_save_profile(prof_name, raw)
        kb = [[{"text": "🛡️ Профили WG", "callback_data": "wg:profiles"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]]
        if ok_p:
            edit_msg(save_mid, f"{chr(0x2705)} {esc(info_p)}{N}Активный <code>wg0.conf</code> не изменён.", inline_kb=kb)
        else:
            edit_msg(save_mid, f"❌ {esc(info_p)}", inline_kb=kb)
        return
    sw_mid = msg(chr(0x23f3) + " Проверяю новый VPN...")
    bot_ext.swap_wg(raw, _safe_msg, get_wg, _safe_edit, sw_mid)
    reset_tg_conn_pool()


def _restart_agh_and_wait(timeout=35):
    """Перезапускает AdGuardHome под agh.lock, проверяет код возврата и готовность порта 53."""
    with bot_ext.agh_file_lock():
        try:
            res = subprocess.run(["systemctl", "restart", "AdGuardHome"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=timeout)
        except Exception as e:
            return False, str(e)
        if res.returncode != 0:
            return False, (res.stderr or "").strip() or f"код {res.returncode}"
        if not bot_ext._wait_agh_port_53(timeout=12.0):
            return False, "порт 53 не поднялся за 12 с"
    return True, ""


def _run_backup_bg(notify_busy=None):
    """Запускает бэкап под неблокирующим _ctl_backup_lock (защита от дублей)."""
    if not _ctl_backup_lock.acquire(blocking=False):
        if notify_busy:
            notify_busy("⏳ Бэкап уже создаётся, подождите...")
        return False

    def _job():
        try:
            bot_ext.backup(TOK, ADM)
        finally:
            _ctl_backup_lock.release()

    try:
        if _heavy(_job) is False:
            _ctl_backup_lock.release()
            if notify_busy:
                notify_busy("⏳ Очередь задач переполнена, повторите чуть позже.")
            return False
        return True
    except Exception:
        _ctl_backup_lock.release()
        raise


_CQ_CONFIRM_TTL_SEC = 120
_CQ_CONFIRM_MONO_MAX = 64
_CQ_CONFIRM_MONO_LOCK = threading.Lock()
_CQ_CONFIRM_MONO = {}
_CQ_CONFIRM_EXACT = frozenset((
    "vpn:restart", "vpn:xall:confirm:on", "vpn:xall:confirm:off",
    "pi:reboot", "sys:poweroff:confirm",
))
_CQ_CONFIRM_PREFIXES = ("wg:prof:go:", "svc:restart:", "rb:do:", "rule:delok:", "ai:pick:")
_AI_SCAN_MSG_MAX = 32
_AI_SCAN_MSG_LOCK = threading.Lock()
_ai_scan_msg_ts = {}
_ai_scan_latest_mid = None


def _record_ai_scan_msg(mid, scan_ts):
    """Привязывает сообщение отчёта сканирования к актуальному ts скана."""
    global _ai_scan_latest_mid
    if isinstance(mid, bool) or not isinstance(mid, (int, float)):
        return
    try:
        ts_val = int(scan_ts or 0)
    except (TypeError, ValueError):
        ts_val = 0
    if ts_val <= 0:
        return
    key = int(mid)
    with _AI_SCAN_MSG_LOCK:
        _ai_scan_msg_ts[key] = ts_val
        _ai_scan_latest_mid = key
        while len(_ai_scan_msg_ts) > _AI_SCAN_MSG_MAX:
            oldest = min(_ai_scan_msg_ts, key=_ai_scan_msg_ts.get)
            _ai_scan_msg_ts.pop(oldest, None)


def _is_ai_pick_valid(cq_msg):
    """Проверяет свежесть сообщения скана и привязку к актуальному скану."""
    if not _is_cq_fresh(cq_msg, ttl=bot_ext._AI_SCAN_TTL):
        return False, "⏳ Результаты сканирования устарели — запустите поиск заново."
    mid = cq_msg.get("message_id") if isinstance(cq_msg, dict) else None
    if isinstance(mid, bool) or not isinstance(mid, (int, float)):
        return True, ""
    key = int(mid)
    with _AI_SCAN_MSG_LOCK:
        latest_mid = _ai_scan_latest_mid
        expected_ts = _ai_scan_msg_ts.get(key)
    if latest_mid is not None and key != latest_mid:
        return False, "⏳ Результаты сканирования устарели — выберите узел из последнего отчёта."
    if expected_ts is not None:
        ok_p, payload, _err = bot_ext.ai_load_scan_payload()
        if not ok_p or int(payload.get("ts") or 0) != int(expected_ts):
            return False, "⏳ Список узлов обновился после этого скана — выберите узел из последнего отчёта."
    return True, ""


def _kb_has_confirm_cb(inline_kb):
    if not isinstance(inline_kb, list):
        return False
    for row in inline_kb:
        if not isinstance(row, list):
            continue
        for btn in row:
            if not isinstance(btn, dict):
                continue
            cb = btn.get("callback_data")
            if isinstance(cb, str) and (cb in _CQ_CONFIRM_EXACT or cb.startswith(_CQ_CONFIRM_PREFIXES)):
                return True
    return False


def _mark_cq_confirm(mid, now_m=None):
    """Запоминает monotonic-метку показа экрана подтверждения (защита от скачка NTP)."""
    if isinstance(mid, bool) or not isinstance(mid, (int, float)):
        return
    key = int(mid)
    ts_m = time.monotonic() if now_m is None else float(now_m)
    ttl_f = float(_CQ_CONFIRM_TTL_SEC)
    ai_ttl_f = float(getattr(bot_ext, "_AI_SCAN_TTL", 1800))
    with _AI_SCAN_MSG_LOCK:
        ai_mids = set(_ai_scan_msg_ts)
    with _CQ_CONFIRM_MONO_LOCK:
        _CQ_CONFIRM_MONO[key] = ts_m
        if len(_CQ_CONFIRM_MONO) > _CQ_CONFIRM_MONO_MAX:
            stale = [
                k for k, t_val in _CQ_CONFIRM_MONO.items()
                if (ts_m - t_val) > (ai_ttl_f if k in ai_mids else ttl_f)
                or (t_val - ts_m) > (ai_ttl_f if k in ai_mids else ttl_f)
            ]
            for k in stale:
                _CQ_CONFIRM_MONO.pop(k, None)
            while len(_CQ_CONFIRM_MONO) > _CQ_CONFIRM_MONO_MAX:
                non_ai = [k for k in _CQ_CONFIRM_MONO if k not in ai_mids]
                pool = non_ai if non_ai else list(_CQ_CONFIRM_MONO)
                oldest = min(pool, key=_CQ_CONFIRM_MONO.get)
                _CQ_CONFIRM_MONO.pop(oldest, None)


def _clear_cq_confirm(mid):
    """Удаляет monotonic-метку экрана подтверждения при переходе на другой экран."""
    if isinstance(mid, bool) or not isinstance(mid, (int, float)):
        return
    with _CQ_CONFIRM_MONO_LOCK:
        _CQ_CONFIRM_MONO.pop(int(mid), None)


def _track_confirm_kb(mid, inline_kb):
    if _kb_has_confirm_cb(inline_kb):
        _mark_cq_confirm(mid)
    else:
        _clear_cq_confirm(mid)


def _is_cq_fresh(cq_msg, ttl=_CQ_CONFIRM_TTL_SEC):
    """Проверяет свежесть кнопки подтверждения: сначала monotonic-метка показа, затем edit_date/date."""
    if not isinstance(cq_msg, dict):
        return False
    ttl_f = float(ttl)
    cq_mid = cq_msg.get("message_id")
    if not isinstance(cq_mid, bool) and isinstance(cq_mid, (int, float)):
        key = int(cq_mid)
        now_m = time.monotonic()
        with _CQ_CONFIRM_MONO_LOCK:
            shown_m = _CQ_CONFIRM_MONO.get(key)
            if shown_m is not None:
                age_m = now_m - shown_m
                if 0.0 <= age_m <= ttl_f:
                    return True
                _CQ_CONFIRM_MONO.pop(key, None)
    msg_date = cq_msg.get("edit_date")
    if isinstance(msg_date, bool) or not isinstance(msg_date, (int, float)):
        msg_date = cq_msg.get("date")
    if isinstance(msg_date, bool) or not isinstance(msg_date, (int, float)):
        return False
    age = time.time() - float(msg_date)
    return -30.0 <= age <= ttl_f


def _svc_lock_for(svc):
    """Возвращает lock точечного перезапуска для одной из 5 служб."""
    if svc == "wg-quick@wg0":
        return _ctl_restart_lock
    if svc == "AdGuardHome":
        return _ctl_dns_lock
    return _ctl_svc_lock


def _run_svc_restart_cb(svc, cq_id, cq_mid):
    """Обрабатывает svc:restart:<svc> для всех 5 служб (с отложенным рестартом tg-bot)."""
    lock = _svc_lock_for(svc)
    svc_lbl = _BOT_SERVICE_LABELS.get(svc, svc)
    if not lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"⏳ Перезапуск «{svc_lbl}» уже выполняется..."})
        return
    if svc == "tg-bot":
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Перезапускаю «{svc_lbl}»..."})
        edit_msg(cq_mid, f"🔄 Перезапускаю <b>{esc(svc_lbl)}</b>... Бот вернётся через пару секунд.")
        try:
            _spawn_power_cmd("sleep 1 && systemctl restart tg-bot", on_done=_make_delayed_lock_reaper(lock))
        except Exception:
            _unlock_lock_safe(lock)
            raise
        return
    try:
        def _svc_r():
            try:
                edit_msg(cq_mid, f"⏳ Перезапускаю <b>{esc(svc_lbl)}</b>...")
                if svc == "wg-quick@wg0":
                    try:
                        with bot_ext._try_wg_file_lock() as got_lock:
                            if not got_lock:
                                ok_s, info_s = False, "WireGuard сейчас занят другой операцией — повторите через несколько секунд."
                            else:
                                res = subprocess.run(["systemctl", "restart", "wg-quick@wg0"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35)
                                if res.returncode == 0:
                                    ok_s, info_s = True, f"Служба {svc_lbl} перезапущена."
                                    reset_tg_conn_pool()
                                else:
                                    err_s = (res.stderr or "").strip() or f"код {res.returncode}"
                                    ok_s, info_s = False, f"Ошибка рестарта {svc_lbl}: {err_s}"
                    except Exception as e:
                        ok_s, info_s = False, f"Ошибка рестарта {svc_lbl}: {e}"
                elif svc == "AdGuardHome":
                    ok_s, err_d = _restart_agh_and_wait()
                    info_s = f"Служба {svc_lbl} перезапущена." if ok_s else f"Ошибка перезапуска {svc_lbl}: {err_d}"
                else:
                    ok_s, info_s = bot_ext.restart_service(svc)
                    if ok_s and svc == "xray-ai":
                        reset_tg_conn_pool()
            finally:
                lock.release()
            txt, kb = services_menu_data()
            prefix = f"{chr(0x2705)} {esc(info_s)}" if ok_s else f"❌ {esc(info_s)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_svc_r) is False:
            lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Перезапускаю «{svc_lbl}»..."})
    except Exception:
        lock.release()
        raise


def _callback_will_edit_msg(data, cq_msg):
    """Определяет, отредактирует ли callback текущее сообщение cq_msg."""
    _svc_rst_target = data.split(":", 2)[2].strip() if data.startswith("svc:restart:") and data.count(":") >= 2 else ""
    _ag_p_raw = data.split(":", 2)[2] if data.startswith("ag:pause:") and data.count(":") >= 2 else ""
    _ai_n_raw = data.split(":", 2)[2] if data.startswith("ai:node:") and data.count(":") >= 2 else ""
    _ai_p_raw = data.split(":", 2)[2] if data.startswith("ai:pick:") and data.count(":") >= 2 else ""
    _rule_del_parts = data.split(":") if data.startswith("rule:del:") else ()
    _rule_del_dom = _rule_del_parts[2] if len(_rule_del_parts) >= 3 else ""
    _rule_del_page = int(_rule_del_parts[3]) if len(_rule_del_parts) >= 4 and _is_ascii_digits(_rule_del_parts[3]) else 1
    _rule_del_ok = (
        bool(_rule_del_dom)
        and bool(bot_ext.parse_domain(_rule_del_dom))
        and len(f"rule:delok:{_rule_del_dom}:{_rule_del_page}".encode("utf-8")) <= 64
    )
    _is_nd_mute = (data == "nd:mute:toggle" or data.startswith("nd:mute:toggle:"))
    return (
        data in (
            "net:menu", "vpn:ask", "wg:profiles",
            "pi:ask", "pi:ask:alert", "sys:poweroff", "sys:poweroff:alert", "ui:cancel",
            "sys:manage", "sys:svcmenu", "sys:logs", "rb:menu", "nav:help", "ag:menu",
            "st:refresh", "st:diag", "st:probe",
            "st:nettop", "st:nettop:diag", "st:nettop:probe",
            "rule:list", "ai:ping", "ai:sub",
            "info:guide", "info:features", "info:links",
        )
        or (data == "vpn:xall:toggle" and not _ctl_xray_all_lock.locked())
        or (_is_nd_mute and not _ctl_nd_mute_lock.locked())
        or (data == "st:speed" and not _ctl_speed_lock.locked())
        or (data == "vpn:restart" and _is_cq_fresh(cq_msg) and not _ctl_restart_lock.locked())
        or (data in ("vpn:xall:confirm:on", "vpn:xall:confirm:off") and _is_cq_fresh(cq_msg) and not _ctl_xray_all_lock.locked())
        or (data == "p2p:toggle" and not _ctl_p2p_lock.locked())
        or (data == "ag:flush" and not _ctl_dns_lock.locked())
        or (data == "ag:resume" and not _ctl_ag_pause_lock.locked())
        or (data.startswith("ag:pause:") and _is_ascii_digits(_ag_p_raw) and 1 <= int(_ag_p_raw) <= 86400 and not _ctl_ag_pause_lock.locked())
        or (data in ("pi:reboot", "sys:poweroff:confirm") and _is_cq_fresh(cq_msg) and not _ctl_power_lock.locked())
        or (data in ("act:updates", "act:updates:force") and not _ctl_updates_lock.locked())
        or (data in ("act:selfupd:prep", "act:selfupd:cancel") and not _ctl_selfupd_lock.locked())
        or (data.startswith(("act:selfupd:apply:code:", "act:selfupd:apply:bins:")) and not _ctl_selfupd_lock.locked())
        or (data.startswith("wg:prof:go:") and _is_cq_fresh(cq_msg) and not _ctl_wg_profile_lock.locked())
        or (data.startswith("wg:prof:") and not data.startswith("wg:prof:go:"))
        or (_svc_rst_target in _BOT_RESTART_SERVICES and _is_cq_fresh(cq_msg) and not _svc_lock_for(_svc_rst_target).locked())
        or (data.startswith("svc:ask:"))
        or (data == "rb:ask:wg" and os.path.exists(bot_ext.WG_CONF + ".bak"))
        or (data == "rb:ask:xray" and os.path.exists(bot_ext.XRAY_CFG + ".bak"))
        or (data.startswith("rb:do:") and _is_cq_fresh(cq_msg) and not _ctl_rollback_lock.locked())
        or (data.startswith("rule:del:") and _rule_del_ok)
        or (data.startswith("rule:delok:") and _is_cq_fresh(cq_msg))
        or (data == "ai:scan:tg" and _is_ai_pick_valid(cq_msg)[0])
        or (data.startswith("ai:pick:") and _is_ascii_digits(_ai_p_raw) and _is_ai_pick_valid(cq_msg)[0])
        or (data.startswith("rule:") and not data.startswith(("rule:delok:", "rule:del:")))
        or (data.startswith("ai:node:") and (_ai_n_raw == "status" or (_ai_n_raw in bot_ext.AI_MODES and (_ai_n_raw != "best" or bot_ext.ai_best_exists()))))
        or data.startswith(("tg:mode:", "devmac:page:", "sys:logs:"))
        or (data.startswith("nd:") and not _is_nd_mute)
        or (data.startswith("devmac:swp:") and not _ctl_devmac_lock.locked())
        or (data in ("ai:scan", "ai:scan:tgfast", "ai:scan:fast") and not bot_ext._ai_scan_lock.locked() and not _ctl_ai_scan_lock.locked())
        or (data == bot_ext.AI_SUB_RETRY_CB and not _ai_sub_retry_lock.locked())
    )


# --- Callback handlers: routing / rules / ag ---

def _cb_route(cq_id, cq_mid, cq_msg, data):
    if data.count(":") < 2:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректные параметры", "show_alert": True})
        return
    _, mode, domain = data.split(":", 2)
    if mode not in ("впн", "мимо") or not bot_ext.parse_domain(domain):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректные параметры", "show_alert": True})
        return
    if _heavy(bot_ext.route_cmd, f"{mode} {domain}", _safe_msg) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Переключаю {domain} -> {mode.upper()}..."})


def _cb_rule_list(cq_id, cq_mid, cq_msg, data):
    raw_p = data.split(":", 2)[2] if data.count(":") >= 2 else "1"
    page = int(raw_p) if _is_ascii_digits(raw_p) else 1

    def _rl_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю правила..."})
        txt, kb = get_rules_data(page=page)
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_rl_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_rule_delok(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Подтверждение устарело — откройте правила заново.", "show_alert": True})
        return
    parts = data.split(":")
    domain = parts[2]
    page = int(parts[3]) if len(parts) >= 4 and _is_ascii_digits(parts[3]) else 1
    if not bot_ext.parse_domain(domain):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное правило", "show_alert": True})
        return

    def _del_r():
        try:
            ok_del = bot_ext.del_rule(domain)
            note = (
                f"{chr(0x2705)} Удалено правило: <code>{esc(domain)}</code>"
                if ok_del
                else f"⚠️ Не удалось удалить правило <code>{esc(domain)}</code> (защищено, отсутствует или откат AdGuard)."
            )
        except Exception as e:
            note = f"❌ Ошибка удаления правила <code>{esc(domain)}</code>: {esc(e)}"
        txt, kb = get_rules_data(page=page)
        edit_msg(cq_mid, f"{note}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_del_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Удаляю {domain}..."})


def _cb_rule_del(cq_id, cq_mid, cq_msg, data):
    parts = data.split(":")
    domain = parts[2]
    page = int(parts[3]) if len(parts) >= 4 and _is_ascii_digits(parts[3]) else 1
    if not bot_ext.parse_domain(domain):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное правило", "show_alert": True})
        return
    delok_cb = f"rule:delok:{domain}:{page}"
    if len(delok_cb.encode("utf-8")) > 64:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Домен слишком длинный для кнопки подтверждения", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    txt = (
        f"<b>🗑️ Удалить правило?</b>{N}"
        f"<blockquote>Домен: <code>{esc(domain)}</code></blockquote>{N}"
        "После удаления домен будет маршрутизироваться по общим правилам."
    )
    kb = [
        [
            {"text": "🗑️ Удалить", "callback_data": delok_cb},
            {"text": "Отмена", "callback_data": f"rule:list:{page}"},
        ],
    ]
    edit_msg(cq_mid, txt, inline_kb=kb)


def _cb_rule_switch(cq_id, cq_mid, cq_msg, data):
    if data.count(":") < 2:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное правило", "show_alert": True})
        return
    parts = data.split(":")
    mode, domain = parts[1], parts[2]
    page = int(parts[3]) if len(parts) >= 4 and _is_ascii_digits(parts[3]) else 1
    if mode not in ("впн", "мимо") or not bot_ext.parse_domain(domain):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное правило", "show_alert": True})
        return

    def _sw_r():
        out_msgs = []
        try:
            bot_ext.route_cmd(f"{mode} {domain}", out_msgs.append)
            note = esc(out_msgs[-1]) if out_msgs else f"⚠️ Нет ответа при изменении правила <code>{esc(domain)}</code>."
        except Exception as e:
            note = f"❌ Ошибка переключения правила <code>{esc(domain)}</code>: {esc(e)}"
        txt, kb = get_rules_data(page=page)
        edit_msg(cq_mid, f"{note}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_sw_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Переключаю {domain} -> {mode.upper()}..."})


def _cb_p2p_toggle(cq_id, cq_mid, cq_msg, data):
    if not _ctl_p2p_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Обновление P2P-правила уже выполняется..."})
        return
    try:
        def _p2p_cb():
            edit_msg(cq_mid, "⏳ Обновляю блокировку P2P на wg0...")
            try:
                target_p2p = not bot_ext.p2p_block_enabled()
                ok_p2p, info_p2p = bot_ext.p2p_block_set(target_p2p)
            finally:
                _ctl_p2p_lock.release()
            txt, kb = net_menu_data()
            prefix = f"{chr(0x2705)} {esc(info_p2p)}" if ok_p2p else f"❌ {esc(info_p2p)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_p2p_cb) is False:
            _ctl_p2p_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Применяю правило P2P..."})
    except Exception:
        _ctl_p2p_lock.release()
        raise


def _cb_ag_menu(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    ag_menu(mid=cq_mid)


def _cb_ag_flush(cq_id, cq_mid, cq_msg, data):
    if not _ctl_dns_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Перезапуск AdGuard уже выполняется..."})
        return
    try:
        def _ag_fl():
            edit_msg(cq_mid, "⏳ Сбрасываю кэш DNS и перезапускаю AdGuard...")
            try:
                ok_fl, err_fl = _restart_agh_and_wait()
            finally:
                _ctl_dns_lock.release()
            txt, kb = net_menu_data()
            prefix = f"{chr(0x2705)} Кэш AdGuard очищен!" if ok_fl else f"❌ Ошибка перезапуска AdGuard: {esc(err_fl)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_ag_fl) is False:
            _ctl_dns_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Сбрасываю кэш DNS..."})
    except Exception:
        _ctl_dns_lock.release()
        raise


def _cb_ag_pause(cq_id, cq_mid, cq_msg, data):
    raw_sec = data.split(":", 2)[2]
    if not _is_ascii_digits(raw_sec):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный интервал", "show_alert": True})
        return
    sec = int(raw_sec)
    if sec <= 0 or sec > 86400:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный интервал", "show_alert": True})
        return
    if not _ctl_ag_pause_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Обновление паузы AdGuard уже выполняется..."})
        return
    try:
        lbl_p = "1 час" if sec == 3600 else f"{sec // 60} мин"

        def _ag_p():
            edit_msg(cq_mid, f"⏳ Ставлю AdGuard на паузу ({lbl_p})...")
            try:
                pause_ag(sec, cq_mid)
            finally:
                _ctl_ag_pause_lock.release()

        if _heavy(_ag_p) is False:
            _ctl_ag_pause_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Включаю паузу..."})
    except Exception:
        _ctl_ag_pause_lock.release()
        raise


def _cb_ag_resume(cq_id, cq_mid, cq_msg, data):
    if not _ctl_ag_pause_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Обновление паузы AdGuard уже выполняется..."})
        return
    try:
        def _ag_res():
            edit_msg(cq_mid, "⏳ Снимаю паузу и включаю защиту AdGuard...")
            try:
                ok_r = resume_ag(notify=False)
            finally:
                _ctl_ag_pause_lock.release()
            txt, kb = net_menu_data()
            if ok_r:
                prefix = f"{chr(0x1f6e1)}{chr(0xfe0f)} Защита AdGuard снова включена!"
            else:
                prefix = "⚠️ Не удалось снять правило паузы AdGuard в iptables — защита пока на паузе."
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_ag_res) is False:
            _ctl_ag_pause_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Включаю защиту..."})
    except Exception:
        _ctl_ag_pause_lock.release()
        raise


# --- Callback handlers: wg / net / xray_all ---

def _cb_net_menu(cq_id, cq_mid, cq_msg, data):
    def _net_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = net_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_net_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_vpn_ask(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    edit_msg(
        cq_mid,
        f"<b>🔄 Перезапустить WireGuard VPN?</b>{N}<blockquote>Туннель кратковременно переподключится (~3–5 сек).</blockquote>",
        inline_kb=[[
            {"text": "✅ Да, перезапустить", "callback_data": "vpn:restart"},
            {"text": "❌ Отмена", "callback_data": "net:menu"},
        ]],
    )


def _cb_vpn_restart(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте меню заново", "show_alert": True})
        return
    if not _ctl_restart_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Перезапуск VPN уже выполняется..."})
        return
    try:
        def _vpn_r():
            edit_msg(cq_mid, "⏳ Перезапускаю VPN...")
            try:
                with bot_ext._try_wg_file_lock() as got_lock:
                    if not got_lock:
                        _ctl_restart_lock.release()
                        txt, kb = net_menu_data()
                        edit_msg(cq_mid, f"⏳ WireGuard сейчас занят другой операцией — повторите через несколько секунд.{N}{N}{txt}", inline_kb=kb)
                        return
                    res = subprocess.run(["systemctl", "restart", "wg-quick@wg0"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35)
            except Exception as e:
                _ctl_restart_lock.release()
                edit_msg(
                    cq_mid,
                    f"❌ Ошибка перезапуска VPN: {esc(e)}",
                    inline_kb=[[{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
                )
                return
            if res.returncode != 0:
                _ctl_restart_lock.release()
                err_s = (res.stderr or "").strip() or f"код {res.returncode}"
                edit_msg(
                    cq_mid,
                    f"❌ Ошибка перезапуска VPN: {esc(err_s)}",
                    inline_kb=[[{"text": "◀️ VPN и DNS", "callback_data": "net:menu"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
                )
                return
            _ctl_restart_lock.release()
            reset_tg_conn_pool()
            time.sleep(3)
            txt, kb = net_menu_data()
            edit_msg(cq_mid, f"{chr(0x2705)} VPN перезапущен!{N}<blockquote>{esc(get_wg())}</blockquote>{N}{txt}", inline_kb=kb)

        if _heavy(_vpn_r) is False:
            _ctl_restart_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Перезапускаю VPN..."})
    except Exception:
        _ctl_restart_lock.release()
        raise


def _cb_wg_profiles(cq_id, cq_mid, cq_msg, data):
    def _wgp_m():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = wg_profiles_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_wgp_m) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_wg_prof_go(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте список профилей заново", "show_alert": True})
        return
    prof_name = data[11:].strip()
    if not bot_ext._is_valid_wg_profile_name(prof_name):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное имя профиля", "show_alert": True})
        return
    if not _ctl_wg_profile_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Переключение профиля уже выполняется..."})
        return
    try:
        def _wgp_sw():
            edit_msg(cq_mid, f"⏳ Переключаю WireGuard на профиль <code>{esc(prof_name)}</code>...")
            try:
                ok_p, info_p = bot_ext.wg_switch_profile(prof_name)
                if ok_p:
                    reset_tg_conn_pool()
            finally:
                _ctl_wg_profile_lock.release()
            txt, kb = wg_profiles_menu_data()
            prefix = f"{chr(0x2705)} {esc(info_p)}" if ok_p else f"❌ {esc(info_p)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_wgp_sw) is False:
            _ctl_wg_profile_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Переключаю на {prof_name}..."})
    except Exception:
        _ctl_wg_profile_lock.release()
        raise


def _cb_wg_prof_ask(cq_id, cq_mid, cq_msg, data):
    prof_name = data[8:].strip()
    if not bot_ext._is_valid_wg_profile_name(prof_name):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректное имя профиля", "show_alert": True})
        return
    if len(f"wg:prof:go:{prof_name}".encode("utf-8")) > 64:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Слишком длинное имя профиля", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    edit_msg(
        cq_mid,
        f"<b>🛡️ Переключить WireGuard на <code>{esc(prof_name)}</code>?</b>{N}"
        f"<blockquote>Туннель кратковременно переподключится (~3–5 сек). При сбое вернётся прежний профиль.</blockquote>",
        inline_kb=[[
            {"text": "✅ Да, переключить", "callback_data": f"wg:prof:go:{prof_name}"},
            {"text": "❌ Отмена", "callback_data": "wg:profiles"},
        ]],
    )


def _cb_vpn_xall_toggle(cq_id, cq_mid, cq_msg, data):
    if _ctl_xray_all_lock.locked():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Переключение режима уже выполняется..."})
        return
    target = not bot_ext.xray_all_get_mode()
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    _ask_xray_all(target, mid=cq_mid)


def _cb_vpn_xall_confirm(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте меню заново", "show_alert": True})
        return
    target = (data == "vpn:xall:confirm:on")
    if target and bot_ext.xray_all_get_mode():
        kind = "авто" if bot_ext.xray_all_is_auto() else "вручную"
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Режим уже включён"})
        txt, kb = net_menu_data()
        edit_msg(cq_mid, f"ℹ️ Режим «Всё через Xray» уже активен ({kind}).{N}{N}{txt}", inline_kb=kb)
        return
    if not _ctl_xray_all_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Переключение режима уже выполняется..."})
        return
    try:
        def _xall_cb():
            edit_msg(cq_mid, f"⏳ {'Включаю аварийный режим «Всё через Xray»' if target else 'Возвращаю штатный режим WG'}...")
            try:
                ok, info = bot_ext.xray_all_set_mode(target)
                if ok:
                    reset_tg_conn_pool()
            finally:
                _ctl_xray_all_lock.release()
            txt, kb = net_menu_data()
            prefix = esc(info) if ok else f"❌ {esc(info)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_xall_cb) is False:
            _ctl_xray_all_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Переключаю режим сети..."})
    except Exception:
        _ctl_xray_all_lock.release()
        raise


# --- Callback handlers: xray / ai / tg_nodes ---

def _cb_xray(cq_id, cq_mid, cq_msg, data):
    _, domain = data.split(":", 1)
    if not bot_ext.parse_domain(domain):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный домен", "show_alert": True})
        return
    if _heavy(bot_ext.xray, domain, _safe_msg, _safe_edit) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Тестирую {domain}..."})


def _cb_ai_node(cq_id, cq_mid, cq_msg, data):
    target = data.split(":", 2)[2]
    if target == "status":
        def _ai_st():
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю статус Xray..."})
            txt, kb = ai_menu_data()
            edit_msg(cq_mid, txt, inline_kb=kb)

        if _ui(_ai_st) is False:
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})
        return
    if target not in bot_ext.AI_MODES:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Неизвестный узел", "show_alert": True})
        return
    if target == "best" and not bot_ext.ai_best_exists():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Слот best пуст — запустите поиск", "show_alert": True})
        return

    def _ai_sw():
        edit_msg(cq_mid, f"⏳ Переключаю ИИ-узел на {bot_ext.AI_MODES[target]}...")
        _switch_ai_mode_and_reply(cq_mid, target)

    if _heavy(_ai_sw) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Переключаю на {bot_ext.AI_MODES[target]}..."})


def _cb_tg_mode(cq_id, cq_mid, cq_msg, data):
    target = data.split(":", 2)[2]
    lbl = "Xray (bal-tg)" if target == "xray" else "wg0 напрямую"

    def _tg_sw():
        edit_msg(cq_mid, f"⏳ Переключаю канал Telegram на {lbl}...")
        _switch_tg_mode_and_reply(cq_mid, target)

    if _heavy(_tg_sw) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Переключаю Telegram -> {lbl}..."})


def _cb_ai_scan(cq_id, cq_mid, cq_msg, data):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Сканирование уже выполняется..."})
        return
    try:
        def _ai_sc():
            edit_msg(cq_mid, "🔎 Загружаю подписки и начинаю сканирование узлов...")
            try:
                _run_ai_scan_and_reply(cq_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_ai_sc) is False:
            _ctl_ai_scan_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Запускаю поиск живого узла..."})
    except Exception:
        _ctl_ai_scan_lock.release()
        raise


def _cb_ai_pick(cq_id, cq_mid, cq_msg, data):
    raw_idx = data.split(":", 2)[2]
    if not _is_ascii_digits(raw_idx):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный номер", "show_alert": True})
        return
    ok_pick, pick_err = _is_ai_pick_valid(cq_msg)
    if not ok_pick:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": pick_err, "show_alert": True})
        return

    def _ai_pick():
        edit_msg(cq_mid, f"⏳ Проверяю и устанавливаю выбранный узел #{raw_idx}...")
        ok_p, info_p = bot_ext.ai_install_best_candidate(int(raw_idx))
        if ok_p:
            reset_tg_conn_pool()
        txt, kb = ai_menu_data()
        prefix = f"{chr(0x2705)} {esc(info_p)}" if ok_p else f"❌ {esc(info_p)}"
        edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_ai_pick) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"Устанавливаю узел #{raw_idx}..."})


def _cb_ai_scan_tg(cq_id, cq_mid, cq_msg, data):
    ok_pick, pick_err = _is_ai_pick_valid(cq_msg)
    if not ok_pick:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": pick_err, "show_alert": True})
        return

    def _ai_scan_tg():
        edit_msg(cq_mid, "⏳ Обновляю каналы Telegram (tg1/tg2)...")
        ok_t, info_t = bot_ext.ai_install_tg_from_scan()
        if ok_t:
            reset_tg_conn_pool()
        txt, kb = ai_menu_data()
        prefix = f"{chr(0x2705)} {esc(info_t)}" if ok_t else f"❌ {esc(info_t)}"
        edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_ai_scan_tg) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю TG-пул..."})


def _cb_ai_scan_fast(cq_id, cq_mid, cq_msg, data):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Сканирование уже выполняется..."})
        return
    try:
        def _ai_scf():
            edit_msg(cq_mid, "⚡ Загружаю подписки и ищу быстрый безлимитный узел fast — автоматически поставит лучший...")
            try:
                _run_fast_scan_and_reply(cq_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_ai_scf) is False:
            _ctl_ai_scan_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Ищу быстрый узел fast..."})
    except Exception:
        _ctl_ai_scan_lock.release()
        raise


def _cb_ai_scan_tgfast(cq_id, cq_mid, cq_msg, data):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Сканирование уже выполняется..."})
        return
    try:
        def _ai_sctg():
            edit_msg(cq_mid, "✈️ Загружаю подписки и ищу быстрые узлы Telegram — автоматически поставит лучший...")
            try:
                _run_tg_fast_scan_and_reply(cq_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_ai_sctg) is False:
            _ctl_ai_scan_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Ищу быстрые узлы TG..."})
    except Exception:
        _ctl_ai_scan_lock.release()
        raise


def _cb_ai_ping(cq_id, cq_mid, cq_msg, data):
    def _ai_p():
        edit_msg(cq_mid, "⏳ Пингую узлы (best и tg1/tg2) через временный Xray...")
        ok, results, err = bot_ext.ai_probe_all_nodes(timeout=7)
        txt, kb = ai_menu_data()
        edit_msg(cq_mid, txt + _format_ai_ping_report(ok, results, err), inline_kb=kb)

    if _heavy(_ai_p) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Пингую узлы..."})


def _cb_ai_sub_retry(cq_id, cq_mid, cq_msg, data):
    if not _ai_sub_retry_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновление уже выполняется..."})
        return
    try:
        if _heavy(_run_ai_sub_retry, cq_mid, True) is False:
            _ai_sub_retry_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю подписки..."})
    except Exception:
        _ai_sub_retry_lock.release()
        raise


def _cb_ai_sub(cq_id, cq_mid, cq_msg, data):
    if not bot_ext.ai_sub_configured():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Подписка не настроена", "show_alert": True})
        txt, kb = ai_menu_data()
        edit_msg(cq_mid, f"💡 Отправьте в чат: <code>подписка https://...</code> или <code>подписка доп https://...</code>{N}{N}{txt}", inline_kb=kb)
        return

    def _ai_sub():
        edit_msg(cq_mid, "⏳ Проверяю обновление подписки Xray...")
        ok, changed, info = bot_ext.ai_sub_update()
        if changed:
            reset_tg_conn_pool()
        txt, kb = ai_menu_data()
        icon = chr(0x2705) if ok else "❌"
        edit_msg(cq_mid, f"{icon} {esc(info)}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_ai_sub) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Проверяю подписку..."})


# --- Callback handlers: devices / bypass ---

def _cb_nd_mute_toggle(cq_id, cq_mid, cq_msg, data):
    raw_p = data.split(":", 3)[3] if data.count(":") >= 3 else "1"
    page = int(raw_p) if _is_ascii_digits(raw_p) else 1
    if not _ctl_nd_mute_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Переключение уже выполняется..."})
        return
    try:
        def _nd_mute():
            try:
                new_muted = bot_ext.set_new_devices_muted(not bot_ext.new_devices_muted())
            finally:
                _ctl_nd_mute_lock.release()
            toast = "🔕 Уведомления о новых устройствах выкл" if new_muted else "🔔 Уведомления о новых устройствах вкл"
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": toast[:64]})
            txt, kb = devices_menu_data(page=page)
            edit_msg(cq_mid, txt, inline_kb=kb)

        if _ui(_nd_mute) is False:
            _ctl_nd_mute_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
    except Exception:
        _ctl_nd_mute_lock.release()
        raise


def _cb_devmac_page(cq_id, cq_mid, cq_msg, data):
    raw_p = data.split(":", 2)[2] if data.count(":") >= 2 else "1"
    page = int(raw_p) if _is_ascii_digits(raw_p) else 1

    def _dm_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю список..."})
        txt, kb = devices_menu_data(page=page)
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_dm_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_devmac_swp(cq_id, cq_mid, cq_msg, data):
    if data.count(":") < 3:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный MAC", "show_alert": True})
        return
    _, _, raw_p, raw_mac = data.split(":", 3)
    page = int(raw_p) if _is_ascii_digits(raw_p) else 1
    mac = bot_ext.norm_mac(raw_mac)
    if not mac:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректный MAC", "show_alert": True})
        return
    if not _ctl_devmac_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Переключение устройства уже выполняется..."})
        return
    try:
        def _sw_devmac_p():
            edit_msg(cq_mid, "⏳ Переключаю режим устройства...")
            try:
                ok, bypassed, info = bot_ext.toggle_bypass_mac(mac)
            finally:
                _ctl_devmac_lock.release()
            toast = (f"{chr(0x26aa)} Напрямую (мимо VPN)" if bypassed else f"{chr(0x1f7e2)} Через VPN") if ok else f"❌ {info}"
            cb_payload = {"callback_query_id": cq_id, "text": toast[:64]}
            if not ok:
                cb_payload["show_alert"] = True
            api("answerCallbackQuery", cb_payload)
            txt, kb = devices_menu_data(page=page)
            if not ok:
                txt = f"❌ {esc(info)}{N}{N}{txt}"
            edit_msg(cq_mid, txt, inline_kb=kb)

        if _heavy(_sw_devmac_p) is False:
            _ctl_devmac_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
    except Exception:
        _ctl_devmac_lock.release()
        raise


def _cb_nd_action(cq_id, cq_mid, cq_msg, data):
    if data.count(":") < 2:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректные параметры", "show_alert": True})
        return
    _, action, mac12 = data.split(":", 2)
    mac = bot_ext.mac_from_hex12(mac12)
    if not mac or action not in ("byp", "vpn", "p1", "p2", "p3", "ign"):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Некорректные параметры", "show_alert": True})
        return

    def _nd_act():
        dv = load_devices()
        leases = bot_ext._read_agh_leases(include_gateway=False)
        rec = dv.get(mac, {})
        lease = leases.get(mac, {})
        ip = rec.get("ip") or lease.get("ip") or ""
        hn = rec.get("hostname") or lease.get("hostname") or ""
        bypass_macs = bot_ext.get_bypass_macs()
        is_bypass = mac in bypass_macs
        now_int = int(time.time())
        toast = "Готово"

        if action == "byp":
            ok, is_bypass, err = bot_ext.set_bypass_mac(mac, True)
            if not ok:
                api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"❌ {err}"[:64], "show_alert": True})
                return
            bot_ext.save_device_record(mac, ip=ip or None, hostname=hn or None, known=True, last_seen=now_int)
            toast = f"{chr(0x26aa)} Мимо VPN"
        elif action == "vpn":
            ok, is_bypass, err = bot_ext.set_bypass_mac(mac, False)
            if not ok:
                api("answerCallbackQuery", {"callback_query_id": cq_id, "text": f"❌ {err}"[:64], "show_alert": True})
                return
            bot_ext.save_device_record(mac, ip=ip or None, hostname=hn or None, known=True, last_seen=now_int)
            toast = f"{chr(0x1f7e2)} Через VPN"
        elif action in _PRESET_NAMES:
            new_name = _PRESET_NAMES[action]
            bot_ext.save_device_record(mac, name=new_name, ip=ip or None, hostname=hn or None, known=True, ignored=False, manual=True, last_seen=now_int)
            toast = f"{chr(0x2705)} {new_name}"
        elif action == "ign":
            ign_patch = {"ip": ip or None, "hostname": hn or None, "known": True, "ignored": True, "last_seen": now_int}
            if not rec.get("manual"):
                ign_patch["name"] = ""
            bot_ext.save_device_record(mac, **ign_patch)
            toast = f"{chr(0x1f507)} Запомнено без имени"

        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": toast[:64]})
        rec_now = load_devices().get(mac, {})
        is_bypass_now = mac in bot_ext.get_bypass_macs()
        saved_name = rec_now.get("name", "")
        is_ignored = bool(rec_now.get("ignored"))
        cur_ip = rec_now.get("ip") or ip
        cur_hn = rec_now.get("hostname") or hn
        keep_naming = (action in ("byp", "vpn")) and not (saved_name and rec_now.get("manual")) and not is_ignored
        if action in _PRESET_NAMES:
            kb = _new_dev_kb(mac, cur_hn, include_route=True, include_name=False)
            finalized = False
        elif keep_naming:
            kb = _new_dev_kb(mac, cur_hn, include_route=False, include_name=True)
            finalized = False
        else:
            kb = None
            finalized = True
        edit_msg(
            cq_mid,
            _format_new_dev_card(
                mac,
                {"ip": cur_ip, "hostname": cur_hn},
                bypass=is_bypass_now,
                saved_name=saved_name,
                ignored=is_ignored,
                finalized=finalized,
            ),
            inline_kb=kb,
        )

    if action in ("byp", "vpn"):
        if _heavy(_nd_act) is False:
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
    else:
        if _ui(_nd_act) is False:
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


# --- Callback handlers: updates / selfupd ---

def _cb_updates(cq_id, cq_mid, cq_msg, data):
    is_force = (data == "act:updates:force")
    if not _ctl_updates_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Проверка обновлений уже выполняется..."})
        return
    try:
        def _upd_cb():
            edit_msg(cq_mid, "⏳ Проверяю обновления проекта, AdGuard Home и Xray-core...")
            try:
                res = dict(bot_ext.check_bin_updates(force=is_force))
                proj = bot_ext.check_project_update(force=is_force)
                res["project"] = proj
                txt = bot_ext.format_bin_updates_html(res)
            finally:
                _ctl_updates_lock.release()
            edit_msg(cq_mid, txt, inline_kb=_updates_kb(proj))

        if _heavy(_upd_cb) is False:
            _ctl_updates_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Проверяю обновления..."})
    except Exception:
        _ctl_updates_lock.release()
        raise


def _cb_selfupd_prep(cq_id, cq_mid, cq_msg, data):
    if not _ctl_selfupd_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Подготовка обновления уже выполняется..."})
        return
    try:
        def _prep_cb():
            edit_msg(cq_mid, "⏳ Скачиваю обновление и запускаю <code>update.sh --dry-run</code>...")
            try:
                res = bot_ext.prepare_project_update()
            finally:
                _ctl_selfupd_lock.release()
            if not res.get("ok"):
                err_txt = esc(res.get("error") or "Ошибка подготовки обновления")
                prev = str(res.get("preview") or "").strip()
                body = f"<b>❌ Не удалось подготовить обновление</b>{N}<blockquote>{err_txt}</blockquote>"
                if prev:
                    body += f"{N}<blockquote expandable><pre>{_tail_esc_utf16(prev, 1600)}</pre></blockquote>"
                edit_msg(
                    cq_mid,
                    body,
                    inline_kb=[[{"text": "◀️ К обновлениям", "callback_data": "act:updates"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
                )
                return
            raw_ver = str(res.get("version") or "").strip()
            raw_sha = str(res.get("sha") or "").strip()
            raw_ref = str(res.get("ref") or "").strip()
            tgt = raw_ver or (raw_sha[:12] if raw_sha else (raw_ref or "проект"))
            prep_ts = int(res.get("prepared_at") or 0)
            bins_note = (
                f"{N}⚠️ В <code>versions.env</code> есть изменения бинарников: <code>{esc(res.get('bins_summary') or 'см. лог')}</code>"
                if res.get("bins_changed")
                else f"{N}Бинарники AdGuard Home / Xray-core не изменились."
            )
            prev = str(res.get("preview") or "").strip()
            txt = (
                f"<b>📦 План обновления: <code>{esc(tgt)}</code></b>{N}"
                f"<blockquote>Предпросмотр <code>update.sh --dry-run</code> выполнен успешно.{bins_note}{N}"
                f"Подтвердите установку (пакет хранится 15 мин):</blockquote>"
            )
            if prev:
                txt += f"{N}<blockquote expandable><pre>{_tail_esc_utf16(prev, 1800)}</pre></blockquote>"
            kb = [
                [{"text": "✅ Установить (код)", "callback_data": f"act:selfupd:apply:code:{prep_ts}"}],
            ]
            if res.get("bins_changed"):
                kb.append([{"text": "⚠️ Код + бинарники", "callback_data": f"act:selfupd:apply:bins:{prep_ts}"}])
            kb.append([{"text": "❌ Отмена", "callback_data": "act:selfupd:cancel"}])
            edit_msg(cq_mid, txt, inline_kb=kb)

        if _heavy(_prep_cb) is False:
            _ctl_selfupd_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Готовлю пакет обновления..."})
    except Exception:
        _ctl_selfupd_lock.release()
        raise


def _cb_selfupd_apply(cq_id, cq_mid, cq_msg, data):
    parts = data.split(":")
    if len(parts) != 5 or not _is_ascii_digits(parts[4]):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — подготовьте обновление заново", "show_alert": True})
        return
    if not _ctl_selfupd_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Операция обновления уже выполняется..."})
        return
    upgrade_bins = (parts[3] == "bins")
    expected_ts = int(parts[4])
    try:
        def _apply_cb():
            edit_msg(cq_mid, "⏳ Передаю установку в фоновый юнит <code>systemd-run</code>...")
            try:
                res = bot_ext.apply_prepared_project_update(upgrade_bins=upgrade_bins, expected_prepared_at=expected_ts)
            finally:
                _ctl_selfupd_lock.release()
            if not res.get("ok"):
                edit_msg(
                    cq_mid,
                    f"<b>❌ Не удалось запустить обновление</b>{N}<blockquote>{esc(res.get('error') or 'ошибка')}</blockquote>",
                    inline_kb=[[{"text": "◀️ К обновлениям", "callback_data": "act:updates"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]],
                )
                return
            mode_lbl = "код + бинарники" if upgrade_bins else "код"
            r_ver = str(res.get("version") or "").strip()
            r_sha = str(res.get("sha") or "").strip()
            tgt = r_ver or (r_sha[:12] if r_sha else "проект")
            edit_msg(
                cq_mid,
                f"<b>🚀 Обновление запущено</b>{N}"
                f"<blockquote>Цель: <code>{esc(tgt)}</code> ({esc(mode_lbl)}){N}"
                f"Бот может кратковременно перезапуститься — после завершения пришлю отчёт.</blockquote>",
                inline_kb=[[{"text": "◀️ Статус", "callback_data": "st:refresh"}]],
            )

        if _heavy(_apply_cb) is False:
            _ctl_selfupd_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Запускаю установку..."})
    except Exception:
        _ctl_selfupd_lock.release()
        raise


def _cb_selfupd_cancel(cq_id, cq_mid, cq_msg, data):
    if not _ctl_selfupd_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Операция обновления уже выполняется..."})
        return
    try:
        cancelled = bot_ext.cancel_prepared_project_update()
    finally:
        _ctl_selfupd_lock.release()
    if not cancelled:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Обновление уже выполняется — отмена невозможна", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновление отменено"})
    edit_msg(
        cq_mid,
        "<b>❌ Подготовленное обновление отменено</b>" + N + "Временные файлы удалены.",
        inline_kb=[[{"text": "◀️ К обновлениям", "callback_data": "act:updates"}], [{"text": "◀️ Статус", "callback_data": "st:refresh"}]],
    )


# --- Callback handlers: system / svc / logs / power ---

def _cb_sys_manage(cq_id, cq_mid, cq_msg, data):
    def _mgr_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = manage_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_mgr_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_sys_svcmenu(cq_id, cq_mid, cq_msg, data):
    def _svc_m():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = services_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_svc_m) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_svc_ask(cq_id, cq_mid, cq_msg, data):
    svc = data.split(":", 2)[2].strip()
    if svc not in _BOT_RESTART_SERVICES:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Недоступная служба", "show_alert": True})
        return
    svc_lbl = _BOT_SERVICE_LABELS.get(svc, svc)
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    edit_msg(
        cq_mid,
        f"<b>🔄 Перезапустить {esc(svc_lbl)}?</b>{N}<blockquote>Короткий простой (~1–3 сек).</blockquote>",
        inline_kb=[[
            {"text": "✅ Да, перезапустить", "callback_data": f"svc:restart:{svc}"},
            {"text": "❌ Отмена", "callback_data": "sys:svcmenu"},
        ]],
    )


def _cb_svc_restart(cq_id, cq_mid, cq_msg, data):
    svc = data.split(":", 2)[2].strip()
    if svc not in _BOT_RESTART_SERVICES:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Недоступная служба", "show_alert": True})
        return
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте меню служб заново", "show_alert": True})
        return
    _run_svc_restart_cb(svc, cq_id, cq_mid)


def _cb_sys_logs(cq_id, cq_mid, cq_msg, data):
    log_unit = "all"
    log_level = "warn"
    log_since = None
    if data.startswith("sys:logs:"):
        parts = data.split(":", 4)
        raw_unit = parts[2].strip() if len(parts) >= 3 else "all"
        log_unit = raw_unit if raw_unit in _LOG_FILTER_SET else "all"
        if len(parts) >= 4:
            raw_lv = parts[3].strip().lower()
            log_level = raw_lv if raw_lv in _LOG_LEVEL_SET else "warn"
        if len(parts) >= 5:
            raw_since = parts[4].strip().lower()
            log_since = raw_since if raw_since in _LOG_SINCE_SET else None

    def _logs_r():
        txt, kb = logs_menu_data(unit=log_unit, level=log_level, since=log_since)
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _heavy(_logs_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Читаю логи..."})


def _cb_pi_ask(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    edit_msg(
        cq_mid,
        f"<b>⚠️ Точно перезагрузить шлюз?</b>{N}<blockquote>Связь пропадёт на ~1–2 мин.</blockquote>",
        inline_kb=[[
            {"text": "✅ Да, перезагрузить", "callback_data": "pi:reboot"},
            {"text": "❌ Отмена", "callback_data": "ui:cancel" if data == "pi:ask:alert" else "sys:svcmenu"},
        ]],
    )


def _cb_pi_reboot(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте экран перезагрузки заново", "show_alert": True})
        return
    if not _ctl_power_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Команда питания уже запущена"})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Перезагружаю..."})
    edit_msg(cq_mid, "🔌 Перезагружаю шлюз...")
    try:
        _spawn_power_cmd("sleep 2 && systemctl reboot", on_done=_make_delayed_lock_reaper(_ctl_power_lock))
    except Exception:
        _unlock_lock_safe(_ctl_power_lock)
        raise


def _cb_sys_poweroff_ask(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    _ask_poweroff(mid=cq_mid, cancel_cb="ui:cancel" if data == "sys:poweroff:alert" else "sys:svcmenu")


def _cb_sys_poweroff_confirm(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте экран выключения заново", "show_alert": True})
        return
    if not _ctl_power_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Команда питания уже запущена"})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Выключаю..."})
    edit_msg(
        cq_mid,
        "🔌 Выключаю шлюз... Подождите 15–20 секунд, пока погаснет индикатор, прежде чем отключать питание.",
    )
    try:
        _spawn_power_cmd("sleep 2 && systemctl poweroff", on_done=_make_delayed_lock_reaper(_ctl_power_lock))
    except Exception:
        _unlock_lock_safe(_ctl_power_lock)
        raise


# --- Callback handlers: backup / rollback ---

def _cb_rb_menu(cq_id, cq_mid, cq_msg, data):
    def _rb_m():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = rollback_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_rb_m) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_rb_ask(cq_id, cq_mid, cq_msg, data):
    kind = data.split(":", 2)[2]
    st_bak = bot_ext.rollback_status().get(kind) or {}
    if not st_bak.get("exists"):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Резервная копия не найдена", "show_alert": True})
        return
    bak_mtime = int(st_bak.get("mtime") or 0)
    label = "wg0.conf.bak (WireGuard)" if kind == "wg" else "config.json.bak (Xray)"
    api("answerCallbackQuery", {"callback_query_id": cq_id})
    edit_msg(
        cq_mid,
        f"<b>↩️ Откатить {esc(label)}?</b>{N}<blockquote>Конфиг будет проверен и перезапущен. При сбое вернётся текущий рабочий конфиг.</blockquote>",
        inline_kb=[[
            {"text": "✅ Да, откатить", "callback_data": f"rb:do:{kind}:{bak_mtime}"},
            {"text": "❌ Отмена", "callback_data": "rb:menu"},
        ]],
    )


def _cb_rb_do(cq_id, cq_mid, cq_msg, data):
    if not _is_cq_fresh(cq_msg):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте меню отката заново", "show_alert": True})
        return
    parts = data.split(":")
    if len(parts) != 4 or not _is_ascii_digits(parts[3]):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Кнопка устарела — откройте меню отката заново", "show_alert": True})
        return
    kind = parts[2]
    expected_mtime = int(parts[3])
    if not _ctl_rollback_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Откат уже выполняется..."})
        return
    try:
        def _rb_do():
            edit_msg(cq_mid, f"⏳ Проверяю и откатываю <code>{esc('wg0.conf.bak' if kind == 'wg' else 'config.json.bak')}</code>...")
            try:
                cur_bak = bot_ext.rollback_status().get(kind) or {}
                if not cur_bak.get("exists") or int(cur_bak.get("mtime") or 0) != expected_mtime:
                    ok_rb, info_rb = False, "Резервная копия изменилась — откройте меню отката заново."
                elif kind == "wg":
                    ok_rb, info_rb = bot_ext.rollback_wg()
                else:
                    ok_rb, info_rb = bot_ext.rollback_xray()
                if ok_rb:
                    reset_tg_conn_pool()
            finally:
                _ctl_rollback_lock.release()
            txt, kb = rollback_menu_data()
            prefix = f"{chr(0x2705)} {esc(info_rb)}" if ok_rb else f"❌ {esc(info_rb)}"
            edit_msg(cq_mid, f"{prefix}{N}{N}{txt}", inline_kb=kb)

        if _heavy(_rb_do) is False:
            _ctl_rollback_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Выполняю откат..."})
    except Exception:
        _ctl_rollback_lock.release()
        raise


def _cb_sys_backup(cq_id, cq_mid, cq_msg, data):
    started = _run_backup_bg(
        notify_busy=lambda t: api("answerCallbackQuery", {"callback_query_id": cq_id, "text": t})
    )
    if started:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Готовлю бэкап..."})


# --- Callback handlers: diag / status ---

def _cb_st_refresh(cq_id, cq_mid, cq_msg, data):
    def _st_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Обновляю статус..."})
        edit_msg(cq_mid, get_status_text(), inline_kb=status_kb())

    if _ui(_st_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_st_diag(cq_id, cq_mid, cq_msg, data):
    if _heavy(bot_ext.diag, msg, edit_msg, cq_mid, True) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Запускаю диагностику..."})


def _cb_st_probe(cq_id, cq_mid, cq_msg, data):
    def _pr_r():
        edit_msg(cq_mid, "⏳ Проверяю связь и маршруты...")
        txt, kb = smoke_probe_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _heavy(_pr_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Проверяю связь..."})


def _cb_st_nettop(cq_id, cq_mid, cq_msg, data):
    nt_back = "probe" if data == "st:nettop:probe" else "diag"

    def _nt_r():
        edit_msg(cq_mid, "⏳ Собираю топ активных устройств...")
        txt, kb = net_top_data(back=nt_back)
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _heavy(_nt_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
        return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Собираю топ активности..."})


def _cb_st_speed(cq_id, cq_mid, cq_msg, data):
    if not _ctl_speed_lock.acquire(blocking=False):
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Замер скорости уже выполняется..."})
        return
    try:
        def _spd_r():
            try:
                speed(cq_mid)
            finally:
                _ctl_speed_lock.release()

        if _heavy(_spd_r) is False:
            _ctl_speed_lock.release()
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь задач переполнена, повторите чуть позже.", "show_alert": True})
            return
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Замеряю скорость..."})
    except Exception:
        _ctl_speed_lock.release()
        raise


# --- Callback handlers: nav / help ---

def _cb_nav_help(cq_id, cq_mid, cq_msg, data):
    def _hlp_r():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        txt, kb = help_menu_data()
        edit_msg(cq_mid, txt, inline_kb=kb)

    if _ui(_hlp_r) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_info_guide(cq_id, cq_mid, cq_msg, data):
    def _inf_g():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        kb = [[{"text": "◀️ Назад", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]]
        content = _read_bot_info_file("/etc/bot-guide.txt")
        if content is not None:
            edit_msg(cq_mid, esc(content), inline_kb=kb)
        else:
            edit_msg(cq_mid, "❌ Файл /etc/bot-guide.txt не найден.", inline_kb=kb)

    if _ui(_inf_g) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_info_features(cq_id, cq_mid, cq_msg, data):
    def _inf_f():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        kb = [[{"text": "◀️ Назад", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]]
        content = _read_bot_info_file("/etc/bot-features.txt")
        if content is not None:
            edit_msg(cq_mid, esc(content), inline_kb=kb)
        else:
            edit_msg(cq_mid, "❌ Файл /etc/bot-features.txt не найден.", inline_kb=kb)

    if _ui(_inf_f) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_info_links(cq_id, cq_mid, cq_msg, data):
    def _inf_l():
        api("answerCallbackQuery", {"callback_query_id": cq_id})
        kb = [[{"text": "◀️ Назад", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]]
        content = _read_bot_info_file("/etc/bot-links.txt")
        if content is not None:
            edit_msg(cq_mid, esc(content), inline_kb=kb)
        else:
            edit_msg(cq_mid, "❌ Файл /etc/bot-links.txt не найден.", inline_kb=kb)

    if _ui(_inf_l) is False:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "⏳ Очередь переполнена, повторите чуть позже.", "show_alert": True})


def _cb_ui_cancel(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Отменено"})
    edit_msg(cq_mid, "❌ Отменено.", inline_kb=[[{"text": "◀️ Статус", "callback_data": "st:refresh"}]])


def _cb_noop(cq_id, cq_mid, cq_msg, data):
    api("answerCallbackQuery", {"callback_query_id": cq_id})


_CB_EXACT = {
    # routing / rules / ag
    "p2p:toggle": _cb_p2p_toggle,
    "ag:menu": _cb_ag_menu,
    "ag:flush": _cb_ag_flush,
    "ag:resume": _cb_ag_resume,
    "rule:list": _cb_rule_list,
    # wg / net / xray_all
    "net:menu": _cb_net_menu,
    "vpn:ask": _cb_vpn_ask,
    "vpn:restart": _cb_vpn_restart,
    "wg:profiles": _cb_wg_profiles,
    "vpn:xall:toggle": _cb_vpn_xall_toggle,
    "vpn:xall:confirm:on": _cb_vpn_xall_confirm,
    "vpn:xall:confirm:off": _cb_vpn_xall_confirm,
    # xray / ai / tg_nodes
    "tg:mode:xray": _cb_tg_mode,
    "tg:mode:wg0": _cb_tg_mode,
    "ai:scan": _cb_ai_scan,
    "ai:scan:tg": _cb_ai_scan_tg,
    "ai:scan:fast": _cb_ai_scan_fast,
    "ai:scan:tgfast": _cb_ai_scan_tgfast,
    "ai:ping": _cb_ai_ping,
    bot_ext.AI_SUB_RETRY_CB: _cb_ai_sub_retry,
    "ai:sub": _cb_ai_sub,
    # devices / bypass
    "nd:mute:toggle": _cb_nd_mute_toggle,
    # updates / selfupd
    "act:updates": _cb_updates,
    "act:updates:force": _cb_updates,
    "act:selfupd:prep": _cb_selfupd_prep,
    "act:selfupd:cancel": _cb_selfupd_cancel,
    # system / svc / logs / power
    "sys:manage": _cb_sys_manage,
    "sys:svcmenu": _cb_sys_svcmenu,
    "sys:logs": _cb_sys_logs,
    "pi:ask": _cb_pi_ask,
    "pi:ask:alert": _cb_pi_ask,
    "pi:reboot": _cb_pi_reboot,
    "sys:poweroff": _cb_sys_poweroff_ask,
    "sys:poweroff:alert": _cb_sys_poweroff_ask,
    "sys:poweroff:confirm": _cb_sys_poweroff_confirm,
    # backup / rollback
    "rb:menu": _cb_rb_menu,
    "rb:ask:wg": _cb_rb_ask,
    "rb:ask:xray": _cb_rb_ask,
    "sys:backup": _cb_sys_backup,
    # diag / status
    "st:refresh": _cb_st_refresh,
    "st:diag": _cb_st_diag,
    "st:probe": _cb_st_probe,
    "st:nettop": _cb_st_nettop,
    "st:nettop:diag": _cb_st_nettop,
    "st:nettop:probe": _cb_st_nettop,
    "st:speed": _cb_st_speed,
    # nav / help
    "nav:help": _cb_nav_help,
    "info:guide": _cb_info_guide,
    "info:features": _cb_info_features,
    "info:links": _cb_info_links,
    "ui:cancel": _cb_ui_cancel,
    "noop": _cb_noop,
}

# Порядок перекрывающихся префиксов критичен: более специфичные строго перед общими.
_CB_PREFIXES = (
    # routing / rules / ag
    ("route:", _cb_route),
    ("rule:list:", _cb_rule_list),
    ("rule:delok:", _cb_rule_delok),
    ("rule:del:", _cb_rule_del),
    ("rule:", _cb_rule_switch),
    ("ag:pause:", _cb_ag_pause),
    # wg / net / xray_all
    ("wg:prof:go:", _cb_wg_prof_go),
    ("wg:prof:", _cb_wg_prof_ask),
    # xray / ai / tg_nodes
    ("xray:", _cb_xray),
    ("ai:node:", _cb_ai_node),
    ("ai:pick:", _cb_ai_pick),
    # devices / bypass
    ("nd:mute:toggle:", _cb_nd_mute_toggle),
    ("devmac:page:", _cb_devmac_page),
    ("devmac:swp:", _cb_devmac_swp),
    ("nd:", _cb_nd_action),
    # updates / selfupd
    (("act:selfupd:apply:code:", "act:selfupd:apply:bins:"), _cb_selfupd_apply),
    # system / svc / logs / power
    ("svc:ask:", _cb_svc_ask),
    ("svc:restart:", _cb_svc_restart),
    ("sys:logs:", _cb_sys_logs),
    # backup / rollback
    (("rb:do:wg:", "rb:do:xray:"), _cb_rb_do),
)


def handle_callback(cq):
    """Обрабатывает нажатия inline-кнопок Telegram от администратора."""
    if not isinstance(cq, dict):
        return
    cq_id = cq.get("id")
    cq_msg = cq.get("message") if isinstance(cq.get("message"), dict) else {}
    cq_mid = cq_msg.get("message_id")
    from_obj = cq.get("from") if isinstance(cq.get("from"), dict) else {}
    from_id = str(from_obj.get("id") or "")
    if from_id != ADM:
        api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Доступ запрещён", "show_alert": True})
        return
    if cq_msg and isinstance(cq_msg.get("chat"), dict) and cq_msg["chat"].get("id") is not None:
        if str(cq_msg["chat"].get("id")) != ADM:
            api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Доступ запрещён", "show_alert": True})
            return
    data = cq.get("data") if isinstance(cq.get("data"), str) else ""
    if data == bot_ext.TG_ALERT_ACK_CB:
        _ack_single_alert(cq_id, cq_mid, cq_msg)
        return
    _ack_alerts_on_interaction(skip_markup_mid=cq_mid if _callback_will_edit_msg(data, cq_msg) else None)
    handler = _CB_EXACT.get(data)
    if handler is not None:
        handler(cq_id, cq_mid, cq_msg, data)
        return
    for prefix, prefix_handler in _CB_PREFIXES:
        if data.startswith(prefix):
            prefix_handler(cq_id, cq_mid, cq_msg, data)
            return
    api("answerCallbackQuery", {"callback_query_id": cq_id, "text": "Неизвестная или устаревшая кнопка"})


# --- Доменные обработчики текстовых команд и кнопок ---


def _txt_device_rename(t, t_low, mid):
    p = t.split(None, 2)
    if len(p) == 3 and p[2].strip():
        target = p[1].strip()
        if not (bot_ext.is_ipv4(target) or bot_ext.norm_mac(target) or bot_ext.mac_from_hex12(target)):
            msg("❌ Укажите IPv4 или MAC. Пример: имя 192.168.0.50 Телефон")
            return False
        name = p[2].strip()[:64]

        def _save_name():
            rec = save_device(target, name)
            if not rec:
                msg(f"❌ Устройство {target} не найдено в ARP/DHCP. Укажите MAC или дождитесь подключения.")
                return
            mac_resolved = bot_ext.resolve_device_mac(target)
            ip_lbl = rec.get("ip")
            extra = f"{mac_resolved}" + (f", {ip_lbl}" if ip_lbl else "")
            msg(f"{chr(0x2705)} Запомнил: <b>{esc(name)}</b> (<code>{esc(extra)}</code>)")

        _ui(_save_name)
    else:
        msg("❌ Формат: <code>имя IP|MAC Название</code>")
    return False


def _txt_device_delete(t, t_low, mid):
    parts = t.split(None, 2)
    target = parts[2].strip() if len(parts) >= 3 else ""
    if not target or not (bot_ext.is_ipv4(target) or bot_ext.norm_mac(target) or bot_ext.mac_from_hex12(target)):
        msg("❌ Формат: <code>удалить устр IP|MAC</code>")
    else:
        def _del_dev():
            ok_d, info_d, err_d = bot_ext.delete_device_record(target)
            if not ok_d:
                msg(f"❌ {esc(err_d)}")
                return
            mac_d = info_d["mac"]
            with _last_alert_mem_lock:
                _last_alert_mem.pop(mac_d, None)
            rec_d = info_d.get("rec") or {}
            nm = rec_d.get("name") or rec_d.get("ip") or mac_d
            byp_note = " (снято с обхода VPN)" if info_d.get("bypass_removed") else ""
            warn_note = f"{N}⚠️ {esc(err_d)}" if err_d else ""
            msg(f"{chr(0x2705)} Удалено устройство: <b>{esc(nm)}</b> (<code>{esc(mac_d)}</code>){byp_note}{warn_note}")

        _heavy(_del_dev)
    return False


def _txt_devices_menu(t, t_low, mid):
    def _d_txt():
        txt, kb = devices_menu_data(page=1)
        msg(txt, inline_kb=kb)

    _ui(_d_txt)
    return False


def _txt_diag(t, t_low, mid):
    def _d_msg(*a, **kw):
        kw.setdefault("dl_delay", _LONG_REPLY_TTL_SEC)
        return msg(*a, **kw)

    def _d_edit(*a, **kw):
        kw.setdefault("dl_delay", _LONG_REPLY_TTL_SEC)
        return edit_msg(*a, **kw)

    _heavy(bot_ext.diag, _d_msg, _d_edit, None, True)
    return False


def _txt_nettop(t, t_low, mid):
    def _nt_txt():
        txt, kb = net_top_data()
        msg(txt, inline_kb=kb, dl_delay=_LONG_REPLY_TTL_SEC)

    _heavy(_nt_txt)
    return False


def _txt_wg_profiles(t, t_low, mid):
    def _wgp_txt():
        txt, kb = wg_profiles_menu_data()
        msg(txt, inline_kb=kb)

    _ui(_wgp_txt)
    return False


def _txt_backup(t, t_low, mid):
    _run_backup_bg(notify_busy=msg)
    return False


def _txt_route_cmd(t, t_low, mid):
    _heavy(bot_ext.route_cmd, t, _safe_msg)
    return False


def _txt_guide(t, t_low, mid):
    def _g_txt():
        content = _read_bot_info_file("/etc/bot-guide.txt")
        if content is not None:
            msg(esc(content), inline_kb=[[{"text": "◀️ Справка", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]], dl_delay=_LONG_REPLY_TTL_SEC)

    _ui(_g_txt)
    return False


def _txt_features(t, t_low, mid):
    def _f_txt():
        content = _read_bot_info_file("/etc/bot-features.txt")
        if content is not None:
            msg(esc(content), inline_kb=[[{"text": "◀️ Справка", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]], dl_delay=_LONG_REPLY_TTL_SEC)

    _ui(_f_txt)
    return False


def _txt_links(t, t_low, mid):
    def _l_txt():
        kb = [[{"text": "◀️ Справка", "callback_data": "nav:help"}, {"text": "◀️ Статус", "callback_data": "st:refresh"}]]
        content = _read_bot_info_file("/etc/bot-links.txt")
        if content is not None:
            msg(esc(content), inline_kb=kb, dl_delay=_LONG_REPLY_TTL_SEC)
        else:
            msg("❌ Файл /etc/bot-links.txt не найден.", inline_kb=kb, dl_delay=_LONG_REPLY_TTL_SEC)

    _ui(_l_txt)
    return False


def _txt_speed(t, t_low, mid):
    _heavy(speed, None, _LONG_REPLY_TTL_SEC)
    return False


def _txt_updates(t, t_low, mid):
    if not _ctl_updates_lock.acquire(blocking=False):
        msg("⏳ Проверка обновлений уже выполняется, подождите...")
    else:
        try:
            u_mid = msg("⏳ Проверяю обновления проекта, AdGuard Home и Xray-core...", dl_delay=_LONG_REPLY_TTL_SEC)

            def _upd_txt():
                try:
                    res = dict(bot_ext.check_bin_updates(force=False))
                    proj = bot_ext.check_project_update(force=False)
                    res["project"] = proj
                    txt = bot_ext.format_bin_updates_html(res)
                finally:
                    _ctl_updates_lock.release()
                edit_msg(u_mid, txt, inline_kb=_updates_kb(proj), dl_delay=_LONG_REPLY_TTL_SEC)

            if _heavy(_upd_txt) is False:
                _ctl_updates_lock.release()
                edit_msg(u_mid, "⏳ Очередь задач переполнена, повторите чуть позже.")
        except Exception:
            _ctl_updates_lock.release()
            raise
    return False


def _txt_ag_menu(t, t_low, mid):
    ag_menu()
    return False


def _txt_net_menu(t, t_low, mid):
    def _net_txt():
        txt, kb = net_menu_data()
        msg(txt, inline_kb=kb)

    _ui(_net_txt)
    return False


def _txt_manage_menu(t, t_low, mid):
    def _m_txt():
        txt, kb = manage_menu_data()
        msg(txt, inline_kb=kb)

    _ui(_m_txt)
    return False


def _txt_help_menu(t, t_low, mid):
    def _h_txt():
        txt, kb = help_menu_data()
        msg(txt, inline_kb=kb)

    _ui(_h_txt)
    return False


def _txt_rules_menu(t, t_low, mid):
    def _r_txt():
        txt, kb = get_rules_data(page=1)
        msg(txt, inline_kb=kb)

    _ui(_r_txt)
    return False


def _txt_ai_menu(t, t_low, mid):
    def _a_txt():
        txt, kb = ai_menu_data()
        msg(txt, inline_kb=kb)

    _ui(_a_txt)
    return False


def _txt_vpn_restart_ask(t, t_low, mid):
    msg(
        f"<b>🔄 Перезапустить WireGuard VPN?</b>{N}<blockquote>Туннель кратковременно переподключится (~3–5 сек).</blockquote>",
        inline_kb=[[{"text": "✅ Да, перезапустить", "callback_data": "vpn:restart"}, {"text": "❌ Отмена", "callback_data": "ui:cancel"}]],
    )
    return False


def _txt_poweroff(t, t_low, mid):
    _ask_poweroff()
    return False


def _txt_dns_flush(t, t_low, mid):
    if not _ctl_dns_lock.acquire(blocking=False):
        msg("⏳ Перезапуск AdGuard уже выполняется, подождите...")
    else:
        def _flush():
            try:
                ok_fl, err_fl = _restart_agh_and_wait()
            finally:
                _ctl_dns_lock.release()
            msg(f"{chr(0x2705)} Кэш AdGuard очищен!" if ok_fl else f"❌ Ошибка перезапуска AdGuard: {esc(err_fl)}")

        try:
            if _heavy(_flush) is False:
                _ctl_dns_lock.release()
                msg("⏳ Очередь задач переполнена, повторите чуть позже.")
        except Exception:
            _ctl_dns_lock.release()
            raise
    return False


def _txt_start_hub(t, t_low, mid):
    _ui(_send_start_hub)
    return False


def _txt_status_hub(t, t_low, mid):
    _ui(_send_or_replace_status_hub, False)
    return False


def _txt_ai_best(t, t_low, mid):
    target = "best"
    sw_mid = msg(f"⏳ Переключаю ИИ-режим на {bot_ext.AI_MODES[target]}...")

    def _sw_ai_txt():
        _switch_ai_mode_and_reply(sw_mid, target)

    if _heavy(_sw_ai_txt) is False:
        edit_msg(sw_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    return False


def _txt_tg_mode(t, t_low, mid):
    target = "wg0" if t_low in ("тг wg0", "тг впн", "/tgwg0") else "xray"
    lbl = "Xray (bal-tg)" if target == "xray" else "wg0 напрямую"
    sw_mid = msg(f"⏳ Переключаю канал Telegram на {lbl}...")
    if _heavy(_switch_tg_mode_and_reply, sw_mid, target) is False:
        edit_msg(sw_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    return False


def _txt_xray_all_toggle(t, t_low, mid):
    if _ctl_xray_all_lock.locked():
        msg("⏳ Переключение режима уже выполняется, подождите...")
    else:
        target = t_low in ("всё через xray", "все через xray", "xray-all", "xray all", "/xrayall")
        _ask_xray_all(target, mid=None)
    return False


def _txt_ai_scan(t, t_low, mid):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        msg("⏳ Сканирование узлов уже выполняется, подождите...")
        return False
    try:
        s_mid = msg("🔎 Загружаю подписки и начинаю сканирование узлов...")

        def _sc_txt():
            try:
                _run_ai_scan_and_reply(s_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_sc_txt) is False:
            _ctl_ai_scan_lock.release()
            edit_msg(s_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    except Exception:
        _ctl_ai_scan_lock.release()
        raise
    return False


def _txt_fast_scan(t, t_low, mid):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        msg("⏳ Сканирование узлов уже выполняется, подождите...")
        return False
    try:
        s_mid = msg("⚡ Загружаю подписки и ищу быстрый безлимитный узел fast...")

        def _sc_fast_txt():
            try:
                _run_fast_scan_and_reply(s_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_sc_fast_txt) is False:
            _ctl_ai_scan_lock.release()
            edit_msg(s_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    except Exception:
        _ctl_ai_scan_lock.release()
        raise
    return False


def _txt_tg_scan(t, t_low, mid):
    if bot_ext._ai_scan_lock.locked() or not _ctl_ai_scan_lock.acquire(blocking=False):
        msg("⏳ Сканирование узлов уже выполняется, подождите...")
        return False
    try:
        s_mid = msg("✈️ Загружаю подписки и ищу быстрые узлы Telegram...")

        def _sc_tg_txt():
            try:
                _run_tg_fast_scan_and_reply(s_mid)
            finally:
                _ctl_ai_scan_lock.release()

        if _heavy(_sc_tg_txt) is False:
            _ctl_ai_scan_lock.release()
            edit_msg(s_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    except Exception:
        _ctl_ai_scan_lock.release()
        raise
    return False


def _txt_ai_ping(t, t_low, mid):
    p_mid = msg("⏳ Пингую узлы (best и tg1/tg2) через временный Xray...")

    def _ai_p_txt():
        ok, results, err = bot_ext.ai_probe_all_nodes(timeout=7)
        txt, kb = ai_menu_data()
        edit_msg(p_mid, txt + _format_ai_ping_report(ok, results, err), inline_kb=kb)

    if _heavy(_ai_p_txt) is False:
        edit_msg(p_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    return False


def _txt_ai_sub_update(t, t_low, mid):
    s_mid = msg("⏳ Проверяю обновление подписки Xray...")

    def _ai_s_txt():
        ok, changed, info = bot_ext.ai_sub_update()
        if changed:
            reset_tg_conn_pool()
        txt, kb = ai_menu_data()
        icon = chr(0x2705) if ok else "❌"
        edit_msg(s_mid, f"{icon} {esc(info)}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_ai_s_txt) is False:
        edit_msg(s_mid, "⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    return False


def _txt_sub_cmd(t, t_low, mid):
    sub_parts = t.split(None, 1)
    rest = sub_parts[1].strip() if len(sub_parts) > 1 else ""
    # Удаляем сообщение с секретным URL немедленно (не ожидая свободного воркера _HEAVY_POOL)
    if mid:
        r_del = api("deleteMessage", {"chat_id": ADM, "message_id": mid})
        if not (isinstance(r_del, dict) and (r_del.get("ok") or r_del.get("error_code") == 400)):
            dl(mid, delay=15)
    if not rest:
        msg("❌ Формат: <code>подписка https://...</code> или <code>подписка доп https://...</code>")
        return True

    def _ai_set_sub():
        parts = rest.split(None, 1)
        head = parts[0].lower() if parts else ""
        if head in ("доп", "extra"):
            arg = parts[1].strip() if len(parts) > 1 else ""
            if not arg:
                msg("❌ Формат: подписка доп https://... или подписка доп сброс")
                return
            arg_parts = arg.split()
            if arg_parts[0].lower() in ("сброс", "reset", "off", "удалить", "-"):
                if len(arg_parts) < 2 or arg_parts[1].lower() not in ("подтвердить", "confirm", "да", "yes"):
                    msg(
                        "⚠️ Для удаления всех доп. подписок подтвердите действие командой:" + N
                        + "<code>подписка доп сброс подтвердить</code>"
                    )
                    return
                ok_e, msg_e = bot_ext.clear_ai_sub_extra_urls()
            else:
                ok_e, msg_e = bot_ext.add_ai_sub_extra_url(arg)
            txt, kb = ai_menu_data()
            icon = chr(0x2705) if ok_e else "❌"
            msg(f"{icon} {esc(msg_e)}{N}{N}{txt}", inline_kb=kb)
            return

        rest_parts = rest.split()
        if rest_parts[0].lower() in ("сброс", "reset", "off", "удалить", "-"):
            if len(rest_parts) < 2 or rest_parts[1].lower() not in ("подтвердить", "confirm", "да", "yes"):
                msg(
                    "⚠️ Для удаления основной подписки подтвердите действие командой:" + N
                    + "<code>подписка сброс подтвердить</code>"
                )
                return
            rest_arg = rest_parts[0]
        else:
            rest_arg = rest
        ok_u, msg_u = bot_ext.set_ai_sub_url(rest_arg)
        if not ok_u:
            msg(f"❌ {esc(msg_u)}")
            return
        if not bot_ext.ai_sub_configured():
            txt, kb = ai_menu_data()
            msg(f"{chr(0x2705)} {esc(msg_u)}{N}{N}{txt}", inline_kb=kb)
            return
        s_mid = msg(f"⏳ {esc(msg_u)} Проверяю узлы Xray...")
        ok, changed, info = bot_ext.ai_sub_update()
        if changed:
            reset_tg_conn_pool()
        txt, kb = ai_menu_data()
        icon = chr(0x2705) if ok else "❌"
        edit_msg(s_mid, f"{icon} {esc(info)}{N}{N}{txt}", inline_kb=kb)

    if _heavy(_ai_set_sub) is False:
        msg("⏳ Очередь задач переполнена, попробуйте через пару секунд.")
    return True


_TEXT_EXACT_CASE = {
    "/start": _txt_start_hub,
    BTN_NET: _txt_net_menu,
    BTN_MANAGE: _txt_manage_menu,
    BTN_HELP: _txt_help_menu,
    BTN_RULES: _txt_rules_menu,
    BTN_AI: _txt_ai_menu,
    BTN_STATUS: _txt_status_hub,
    BTN_DEVICES: _txt_devices_menu,
}

_TEXT_EXACT = {
    # devices
    "удалить устр": _txt_device_delete,
    "кто в сети": _txt_devices_menu,
    "🕵️ кто в сети": _txt_devices_menu,
    "устройства": _txt_devices_menu,
    "/devices": _txt_devices_menu,
    # diag / status / backup
    "диагностика": _txt_diag,
    "🩺 диагностика": _txt_diag,
    "/diag": _txt_diag,
    "кто шумит": _txt_nettop,
    "📊 кто шумит": _txt_nettop,
    "/nettop": _txt_nettop,
    "где vpn и тест": _txt_speed,
    "🌍 где vpn и тест": _txt_speed,
    "/speed": _txt_speed,
    "бэкап в чат": _txt_backup,
    "💾 бэкап в чат": _txt_backup,
    "статус": _txt_status_hub,
    "/status": _txt_status_hub,
    # updates / system / power
    "обновления": _txt_updates,
    "🔄 обновления": _txt_updates,
    "/updates": _txt_updates,
    "система": _txt_manage_menu,
    "🖥 система": _txt_manage_menu,
    "🖥️ система": _txt_manage_menu,
    "/system": _txt_manage_menu,
    "управление": _txt_manage_menu,
    "/manage": _txt_manage_menu,
    "выключить": _txt_poweroff,
    "выключить pi": _txt_poweroff,
    "🔌 выключить pi": _txt_poweroff,
    "/poweroff": _txt_poweroff,
    # vpn / dns / rules
    "профили wg": _txt_wg_profiles,
    "🛡 профили wg": _txt_wg_profiles,
    "🛡️ профили wg": _txt_wg_profiles,
    "/wgprofiles": _txt_wg_profiles,
    "пауза adguard": _txt_ag_menu,
    "⏸ пауза adguard": _txt_ag_menu,
    "⏸️ пауза adguard": _txt_ag_menu,
    "vpn и dns": _txt_net_menu,
    "🌐 vpn и dns": _txt_net_menu,
    "vpn": _txt_net_menu,
    "сеть": _txt_net_menu,
    "/vpn": _txt_net_menu,
    "рестарт vpn": _txt_vpn_restart_ask,
    "🔄 рестарт vpn": _txt_vpn_restart_ask,
    "сброс dns": _txt_dns_flush,
    "🧹 сброс dns": _txt_dns_flush,
    "правила": _txt_rules_menu,
    "мои правила": _txt_rules_menu,
    "📋 мои правила": _txt_rules_menu,
    "/rules": _txt_rules_menu,
    # xray / ai / tg / xray-all
    "узлы xray": _txt_ai_menu,
    "⚡ узлы xray": _txt_ai_menu,
    "ии-режим": _txt_ai_menu,
    "ии": _txt_ai_menu,
    "/ai": _txt_ai_menu,
    "ии best": _txt_ai_best,
    "ии найденный": _txt_ai_best,
    "тг xray": _txt_tg_mode,
    "тг x-ray": _txt_tg_mode,
    "тг прокси": _txt_tg_mode,
    "тг wg0": _txt_tg_mode,
    "тг впн": _txt_tg_mode,
    "/tgxray": _txt_tg_mode,
    "/tgwg0": _txt_tg_mode,
    "всё через xray": _txt_xray_all_toggle,
    "все через xray": _txt_xray_all_toggle,
    "xray-all": _txt_xray_all_toggle,
    "xray all": _txt_xray_all_toggle,
    "/xrayall": _txt_xray_all_toggle,
    "штатный режим": _txt_xray_all_toggle,
    "вернуть wg": _txt_xray_all_toggle,
    "выкл xray-all": _txt_xray_all_toggle,
    "/wgmode": _txt_xray_all_toggle,
    "найти узел": _txt_ai_scan,
    "скан ии": _txt_ai_scan,
    "/aiscan": _txt_ai_scan,
    "найти fast": _txt_fast_scan,
    "найти быстрый": _txt_fast_scan,
    "скан fast": _txt_fast_scan,
    "/fastscan": _txt_fast_scan,
    "найти тг": _txt_tg_scan,
    "/tgscan": _txt_tg_scan,
    "пинг ии": _txt_ai_ping,
    "ии пинг": _txt_ai_ping,
    "/aiping": _txt_ai_ping,
    "обновить подписку": _txt_ai_sub_update,
    "/aisub": _txt_ai_sub_update,
    # help / docs
    "справка": _txt_help_menu,
    "/help": _txt_help_menu,
    "инструкция": _txt_guide,
    "/guide": _txt_guide,
    "фичи": _txt_features,
    "/features": _txt_features,
    "ссылки": _txt_links,
    "полезные ссылки": _txt_links,
    "🔗 полезные ссылки": _txt_links,
    "/links": _txt_links,
}

_TEXT_PREFIXES = (
    ("имя ", _txt_device_rename),
    ("удалить устр ", _txt_device_delete),
    (("впн ", "мимо "), _txt_route_cmd),
)

_TEXT_SUB_RE = re.compile(r"^(?:подписка|/sub(?:@[a-z0-9_]+)?)(?:$|\s)")


def handle_text(t, mid=None):
    """Обрабатывает текстовые команды и кнопки главного меню от администратора."""
    t_low = t.lower()
    handler = _TEXT_EXACT_CASE.get(t)
    if handler is not None:
        return handler(t, t_low, mid)
    handler = _TEXT_EXACT.get(t_low)
    if handler is not None:
        return handler(t, t_low, mid)
    for prefix, prefix_handler in _TEXT_PREFIXES:
        if t_low.startswith(prefix):
            return prefix_handler(t, t_low, mid)
    if _TEXT_SUB_RE.match(t_low):
        return _txt_sub_cmd(t, t_low, mid)
    if bot_ext.is_xray_target(t):
        _heavy(bot_ext.xray, t, _safe_msg, _safe_edit)
    return False


def _process_text_msg(t, in_mid):
    try:
        _ack_alerts_on_interaction()
        already_deleted = handle_text(t, in_mid)
        if in_mid and not already_deleted:
            dl(in_mid)
    except Exception as e:
        sys.stderr.write(f"[text] Ошибка обработки команды: {_mask_tok(e)}\n")


_ctl_xray_all_lock = threading.Lock()
_ctl_dns_lock = threading.Lock()
_ctl_routes_lock = threading.Lock()
_ctl_restart_lock = threading.Lock()
_ctl_ag_pause_lock = threading.Lock()
_ctl_backup_lock = threading.Lock()
_ctl_svc_lock = threading.Lock()
_ctl_rollback_lock = threading.Lock()
_ctl_wg_profile_lock = threading.Lock()
_ctl_p2p_lock = threading.Lock()
_ctl_updates_lock = threading.Lock()
_ctl_selfupd_lock = threading.Lock()
_ctl_power_lock = threading.Lock()
_ctl_ai_scan_lock = threading.Lock()
_ctl_speed_lock = threading.Lock()
_ctl_devmac_lock = threading.Lock()
_ctl_nd_mute_lock = threading.Lock()
_ctl_sem = threading.BoundedSemaphore(4)
_ctl_sock_lock = threading.Lock()
_ctl_sock_server = None
_ctl_sock_path_active = None
_ctl_stop_event = threading.Event()


def _ctl_clip_utf8(text, max_bytes=1600):
    """UTF-8-безопасная обрезка текста для гарантированной укладки IPC-ответа в CTL_MAX_LINE_BYTES."""
    s = str(text or "")
    raw = s.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return s
    suffix = "... [truncated]"
    budget = max(0, max_bytes - len(suffix.encode("utf-8")))
    clipped = raw[:budget].decode("utf-8", errors="ignore")
    return clipped + suffix


def _notify_ag_pause_bg(text, inline_kb=None):
    """Неблокирующе отправляет уведомление о паузе/возобновлении AdGuard, не ломая IPC."""
    def _send():
        try:
            send_alert(text, inline_kb=inline_kb)
        except Exception as e:
            sys.stderr.write(f"[ag_pause] Ошибка уведомления Telegram: {_mask_tok(e)}\n")

    try:
        _ui(_send)
    except Exception as e:
        sys.stderr.write(f"[ag_pause] Ошибка постановки уведомления в очередь: {_mask_tok(e)}\n")


def _handle_ctl_payload(req):
    """Обрабатывает одну JSON-команду IPC от pi-dash (/run/vpnpi-ctl.sock)."""
    if not isinstance(req, dict):
        return 400, {"ok": False, "info": "Ожидается JSON-объект."}
    action = str(req.get("action") or "").strip().lower()
    if action == "xray_all":
        if "enable" in req and not isinstance(req["enable"], bool):
            return 400, {"ok": False, "info": "Некорректное поле enable (ожидается bool)."}
        if not _ctl_xray_all_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Переключение режима уже выполняется..."}
        try:
            target = req["enable"] if "enable" in req else (not bot_ext.xray_all_get_mode())
            ok_x, info_x = bot_ext.xray_all_set_mode(target)
            if ok_x:
                reset_tg_conn_pool()
            cur_x = bool(bot_ext.xray_all_get_mode())
            return (200 if ok_x else 500), {
                "ok": bool(ok_x),
                "xray_all": cur_x,
                "net_mode": "Xray-All" if cur_x else "WG",
                "info": _ctl_clip_utf8(info_x, 1600),
            }
        finally:
            _ctl_xray_all_lock.release()

    if action == "dns":
        if not _ctl_dns_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Перезапуск AdGuard уже выполняется..."}
        try:
            ok_d, err_d = _restart_agh_and_wait(timeout=35)
            info_d = "DNS (AdGuardHome) перезапущен." if ok_d else (
                _ctl_clip_utf8(err_d, 1600) or "AdGuardHome не поднял порт 53"
            )
            return (200 if ok_d else 500), {"ok": ok_d, "info": info_d}
        except Exception as e:
            return 500, {"ok": False, "info": _ctl_clip_utf8(e, 500)}
        finally:
            _ctl_dns_lock.release()

    if action == "routes":
        if not _ctl_routes_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Обновление маршрутов уже выполняется..."}
        try:
            env = bot_ext._sanitized_subprocess_env({"SKIP_RU_DOWNLOAD": "1"})
            res = subprocess.run(
                ["/etc/wireguard/vpn-route.sh"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=45, env=env,
            )
            ok_r = (res.returncode == 0)
            info_r = "Маршруты обновлены." if ok_r else (
                _ctl_clip_utf8((res.stderr or "").strip(), 1600) or f"Ошибка vpn-route.sh (код {res.returncode})"
            )
            return (200 if ok_r else 500), {"ok": ok_r, "info": info_r}
        except Exception as e:
            return 500, {"ok": False, "info": _ctl_clip_utf8(e, 500)}
        finally:
            _ctl_routes_lock.release()

    if action == "restart":
        if not _ctl_restart_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Перезапуск VPN уже выполняется..."}
        try:
            with bot_ext._try_wg_file_lock() as got_lock:
                if not got_lock:
                    return 409, {"ok": False, "info": "Операция с WireGuard уже выполняется..."}
                res = subprocess.run(
                    ["systemctl", "restart", "wg-quick@wg0"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35,
                )
            if res.returncode == 0:
                reset_tg_conn_pool()
                return 200, {"ok": True, "info": "VPN (wg0) перезапущен."}
            err_r = _ctl_clip_utf8((res.stderr or "").strip(), 1600) or f"Ошибка рестарта wg0 (код {res.returncode})"
            return 500, {"ok": False, "info": err_r}
        except Exception as e:
            return 500, {"ok": False, "info": _ctl_clip_utf8(e, 500)}
        finally:
            _ctl_restart_lock.release()

    if action == "ag_pause":
        minutes = req.get("minutes")
        if not isinstance(minutes, int) or isinstance(minutes, bool) or minutes not in (0, 15, 30, 60):
            return 400, {"ok": False, "info": "Некорректное поле minutes (ожидается 0, 15, 30 или 60)."}
        if not _ctl_ag_pause_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Обновление паузы AdGuard уже выполняется..."}
        try:
            if minutes == 0:
                was_paused = (_ag_pause_remaining_sec() > 0) or os.path.exists(AG_PAUSE_FILE)
                ok_r = resume_ag(notify=False)
                if not ok_r:
                    return 500, {
                        "ok": False,
                        "ag_pause_until": int(max(0, _ag_pause_remaining_sec() + time.time())),
                        "info": "Не удалось снять правило паузы AdGuard в iptables.",
                    }
                if was_paused:
                    _notify_ag_pause_bg(f"{chr(0x1f6e1)}{chr(0xfe0f)} Защита AdGuard снова включена (из дашборда).")
                return 200, {"ok": True, "ag_pause_until": 0, "info": "Защита AdGuard включена."}
            ok_p, err_p, until_ts = _pause_ag_core(sec=minutes * 60)
            if not ok_p:
                return 500, {
                    "ok": False,
                    "ag_pause_until": 0,
                    "info": _ctl_clip_utf8(err_p or "Не удалось поставить AdGuard на паузу.", 1600),
                }
            lbl = "1 час" if minutes == 60 else f"{minutes} мин"
            until_str = time.strftime("%H:%M", time.localtime(int(until_ts)))
            _notify_ag_pause_bg(
                f"{chr(0x23f8)}{chr(0xfe0f)} AdGuard поставлен на паузу ({lbl}, до {until_str}) — из дашборда.",
                inline_kb=[[{"text": "▶️ Включить защиту сейчас", "callback_data": "ag:resume"}]],
            )
            return 200, {"ok": True, "ag_pause_until": int(until_ts), "info": f"AdGuard на паузе ({lbl})."}
        except Exception as e:
            return 500, {"ok": False, "ag_pause_until": 0, "info": _ctl_clip_utf8(e, 500)}
        finally:
            _ctl_ag_pause_lock.release()

    if action == "wg_profiles":
        info = bot_ext.wg_list_profiles()
        return 200, {
            "ok": True,
            "active": str(info.get("active") or ""),
            "profiles": list(info.get("profiles") or []),
        }

    if action == "wg_switch":
        name = req.get("name")
        if not isinstance(name, str) or not bot_ext._is_valid_wg_profile_name(name):
            return 400, {"ok": False, "info": "Некорректное поле name (ожидается имя профиля WG)."}
        if not _ctl_wg_profile_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Переключение профиля уже выполняется..."}
        try:
            ok_p, info_p = bot_ext.wg_switch_profile(name)
            if ok_p:
                reset_tg_conn_pool()
            cur = bot_ext.wg_list_profiles()
            return (200 if ok_p else 500), {
                "ok": bool(ok_p),
                "active": str(cur.get("active") or ""),
                "profiles": list(cur.get("profiles") or []),
                "info": _ctl_clip_utf8(info_p, 1600),
            }
        finally:
            _ctl_wg_profile_lock.release()

    if action == "service_restart":
        svc = req.get("service")
        if not isinstance(svc, str) or svc.strip() not in bot_ext.CTL_ALLOWED_RESTART_SERVICES:
            return 400, {"ok": False, "info": "Недопустимая служба (whitelist: AdGuardHome, xray-ai, wg-quick@wg0, tg-bot)."}
        svc = svc.strip()
        if svc == "wg-quick@wg0":
            if not _ctl_restart_lock.acquire(blocking=False):
                return 409, {"ok": False, "info": "Перезапуск VPN уже выполняется..."}
            try:
                with bot_ext._try_wg_file_lock() as got_lock:
                    if not got_lock:
                        return 409, {"ok": False, "service": svc, "info": "Операция с WireGuard уже выполняется..."}
                    res = subprocess.run(
                        ["systemctl", "restart", "wg-quick@wg0"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, timeout=35,
                    )
                if res.returncode == 0:
                    reset_tg_conn_pool()
                    return 200, {"ok": True, "service": svc, "info": "Служба wg-quick@wg0 перезапущена."}
                err_r = _ctl_clip_utf8((res.stderr or "").strip(), 1600) or f"Ошибка рестарта wg-quick@wg0 (код {res.returncode})"
                return 500, {"ok": False, "service": svc, "info": err_r}
            except Exception as e:
                return 500, {"ok": False, "service": svc, "info": _ctl_clip_utf8(e, 500)}
            finally:
                _ctl_restart_lock.release()
        if svc == "AdGuardHome":
            if not _ctl_dns_lock.acquire(blocking=False):
                return 409, {"ok": False, "info": "Перезапуск AdGuard уже выполняется..."}
            try:
                ok_d, err_d = _restart_agh_and_wait(timeout=35)
                info_d = "Служба AdGuardHome перезапущена." if ok_d else (
                    _ctl_clip_utf8(err_d, 1600) or "AdGuardHome не поднял порт 53"
                )
                return (200 if ok_d else 500), {"ok": ok_d, "service": svc, "info": info_d}
            except Exception as e:
                return 500, {"ok": False, "service": svc, "info": _ctl_clip_utf8(e, 500)}
            finally:
                _ctl_dns_lock.release()
        if svc == "xray-ai":
            if not _ctl_svc_lock.acquire(blocking=False):
                return 409, {"ok": False, "info": "Перезапуск службы уже выполняется..."}
            try:
                ok_s, info_s = bot_ext.restart_service("xray-ai")
                if ok_s:
                    reset_tg_conn_pool()
                return (200 if ok_s else 500), {"ok": bool(ok_s), "service": svc, "info": _ctl_clip_utf8(info_s, 1600)}
            except Exception as e:
                return 500, {"ok": False, "service": svc, "info": _ctl_clip_utf8(e, 500)}
            finally:
                _ctl_svc_lock.release()
        if not _ctl_svc_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Перезапуск службы уже выполняется..."}
        try:
            _spawn_power_cmd("sleep 1 && systemctl restart tg-bot", on_done=_make_delayed_lock_reaper(_ctl_svc_lock))
            return 200, {"ok": True, "service": svc, "info": "Перезапуск tg-bot запланирован."}
        except Exception as e:
            _unlock_lock_safe(_ctl_svc_lock)
            return 500, {"ok": False, "service": svc, "info": _ctl_clip_utf8(e, 500)}

    if action == "p2p_block":
        if "enable" in req and not isinstance(req["enable"], bool):
            return 400, {"ok": False, "info": "Некорректное поле enable (ожидается bool)."}
        if not _ctl_p2p_lock.acquire(blocking=False):
            return 409, {"ok": False, "info": "Обновление P2P-правила уже выполняется..."}
        try:
            target = req["enable"] if "enable" in req else (not bot_ext.p2p_block_enabled())
            ok_p2p, info_p2p = bot_ext.p2p_block_set(target)
            return (200 if ok_p2p else 500), {
                "ok": bool(ok_p2p),
                "p2p_block": bool(bot_ext.p2p_block_enabled()),
                "info": _ctl_clip_utf8(info_p2p, 1600),
            }
        finally:
            _ctl_p2p_lock.release()

    return 400, {"ok": False, "info": f"Неизвестное действие IPC: {_ctl_clip_utf8(action or '-', 120)}"}


def _ctl_send_reply(conn, status, body):
    try:
        max_line = bot_ext.CTL_MAX_LINE_BYTES
        out_body = dict(body) if isinstance(body, dict) else {"ok": int(status) < 400, "info": str(body or "")}
        if "info" in out_body and isinstance(out_body["info"], str):
            out_body["info"] = _ctl_clip_utf8(out_body["info"], 1600)
        payload = json.dumps({"status": int(status), "body": out_body}, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(payload) > max_line and "info" in out_body:
            out_body["info"] = _ctl_clip_utf8(out_body.get("info", ""), 512)
            payload = json.dumps({"status": int(status), "body": out_body}, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(payload) > max_line and isinstance(out_body.get("profiles"), list):
            profs = list(out_body["profiles"])
            out_body["profiles_truncated"] = True
            while profs and len(payload) > max_line:
                drop = max(1, (len(profs) + 3) // 4)
                profs = profs[:-drop]
                out_body["profiles"] = profs
                payload = json.dumps({"status": int(status), "body": out_body}, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            if len(payload) > max_line:
                out_body["profiles"] = []
                payload = json.dumps({"status": int(status), "body": out_body}, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(payload) > max_line:
            fallback_body = {"ok": int(status) < 400, "info": "Ответ IPC усечён."}
            if "active" in out_body:
                fallback_body["active"] = _ctl_clip_utf8(out_body["active"], 64)
            if "profiles" in out_body:
                fallback_body["profiles"] = []
                fallback_body["profiles_truncated"] = True
            payload = json.dumps(
                {"status": int(status), "body": fallback_body},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
        conn.sendall(payload)
    except OSError:
        pass


def _serve_ctl_conn(conn):
    try:
        if hasattr(socket, "SO_PEERCRED"):
            try:
                creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _pid, peer_uid, _gid = struct.unpack("3i", creds)
                if hasattr(os, "geteuid") and peer_uid != os.geteuid():
                    _ctl_send_reply(conn, 403, {"ok": False, "info": "Доступ IPC запрещён (чужой UID)."})
                    return
            except OSError:
                _ctl_send_reply(conn, 403, {"ok": False, "info": "Не удалось проверить UID клиента IPC."})
                return
        deadline = time.monotonic() + 5.0
        buf = bytearray()
        too_big = False
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                _ctl_send_reply(conn, 408, {"ok": False, "info": "Таймаут чтения запроса IPC."})
                return
            conn.settimeout(max(0.05, rem))
            chunk = conn.recv(1024)
            if not chunk:
                break
            nl_idx = chunk.find(b"\n")
            if nl_idx != -1:
                if len(buf) + nl_idx > bot_ext.CTL_MAX_LINE_BYTES:
                    too_big = True
                else:
                    buf.extend(chunk[:nl_idx])
                break
            if len(buf) + len(chunk) > bot_ext.CTL_MAX_LINE_BYTES:
                too_big = True
                break
            buf.extend(chunk)
        conn.settimeout(5.0)
        if too_big:
            _ctl_send_reply(conn, 413, {"ok": False, "info": "Сообщение IPC превышает лимит 4096 байт."})
            return
        if not buf:
            _ctl_send_reply(conn, 400, {"ok": False, "info": "Пустой запрос IPC."})
            return
        try:
            req = json.loads(buf.decode("utf-8"))
        except Exception:
            _ctl_send_reply(conn, 400, {"ok": False, "info": "Некорректный JSON IPC."})
            return
        status, body = _handle_ctl_payload(req)
        _ctl_send_reply(conn, status, body)
    except (TimeoutError, socket.timeout):
        _ctl_send_reply(conn, 408, {"ok": False, "info": "Таймаут чтения запроса IPC."})
    except Exception as e:
        sys.stderr.write(f"[ctl] Ошибка обработки запроса: {_mask_tok(e)}\n")
        _ctl_send_reply(conn, 500, {"ok": False, "info": "Внутренняя ошибка IPC."})
    finally:
        try:
            conn.close()
        except Exception:
            pass
        _ctl_sem.release()


def stop_ctl_server():
    """Аккуратно закрывает Unix-сокет /run/vpnpi-ctl.sock и удаляет файл сокета."""
    global _ctl_sock_server, _ctl_sock_path_active
    _ctl_stop_event.set()
    with _ctl_sock_lock:
        srv = _ctl_sock_server
        path = _ctl_sock_path_active
        _ctl_sock_server = None
        _ctl_sock_path_active = None
    if srv is not None:
        try:
            srv.close()
        except Exception:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def start_ctl_server(sock_path=None):
    """Запускает локальный Unix-сокет сервер IPC (/run/vpnpi-ctl.sock, права 0600 root:root)."""
    global _ctl_sock_server, _ctl_sock_path_active
    if not hasattr(socket, "AF_UNIX"):
        return None
    target = sock_path or bot_ext.CTL_SOCK_PATH
    stop_ctl_server()
    _ctl_stop_event.clear()
    if os.path.exists(target):
        try:
            os.unlink(target)
        except OSError as e:
            sys.stderr.write(f"[ctl] Не удалось удалить старый сокет {target}: {e}\n")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        prev_umask = os.umask(0o177)
        try:
            srv.bind(target)
        finally:
            os.umask(prev_umask)
        os.chmod(target, 0o600)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(target, 0, 0)
        srv.listen(8)
        srv.settimeout(1.0)
    except Exception as e:
        try:
            srv.close()
        except Exception:
            pass
        try:
            if os.path.exists(target):
                os.unlink(target)
        except OSError:
            pass
        sys.stderr.write(f"[ctl] Не удалось запустить {target}: {e}\n")
        return None
    with _ctl_sock_lock:
        _ctl_sock_server = srv
        _ctl_sock_path_active = target

    def _accept_loop():
        while not _ctl_stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                if _ctl_stop_event.is_set():
                    break
                time.sleep(0.15)
                continue
            if not _ctl_sem.acquire(blocking=False):
                try:
                    conn.settimeout(0.1)
                except OSError:
                    pass
                _ctl_send_reply(conn, 503, {"ok": False, "info": "IPC перегружен, повторите позже."})
                try:
                    conn.close()
                except Exception:
                    pass
                continue
            try:
                threading.Thread(target=_serve_ctl_conn, args=(conn,), daemon=True).start()
            except Exception:
                _ctl_sem.release()
                try:
                    conn.close()
                except Exception:
                    pass

    t = threading.Thread(target=_accept_loop, name="vpnpi-ctl", daemon=True)
    t.start()
    return t


def _shutdown_bot_resources():
    stop_ctl_server()
    for pool in (_UI_POOL, _HEAVY_POOL):
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass


def run_bot():
    """Запускает фоновые потоки и цикл long-polling Telegram getUpdates."""
    with bot_ext._ai_probe_lock:
        bot_ext.cleanup_stale_probe_files(min_age_sec=0)
    start_ctl_server()
    atexit.register(_shutdown_bot_resources)

    def _on_term(_signum, _frame):
        # В обработчике сигнала нельзя брать не-reentrant _ctl_sock_lock: ставим флаг, закрытие выполнит atexit.
        _ctl_stop_event.set()
        raise SystemExit(0)

    for _sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(_sig, _on_term)
        except Exception:
            pass
    threading.Thread(target=dl_worker, daemon=True).start()
    _init_alerts_tracker()
    threading.Thread(target=guard, daemon=True).start()
    threading.Thread(target=wg_watchdog_loop, daemon=True).start()
    threading.Thread(target=ai_watchdog_loop, daemon=True).start()
    _init_ag_pause()
    _up = _read_uptime_sec()
    if _up is not None and _up < _COLD_BOOT_UPTIME_SEC:
        _wait_for_local_dns(timeout=_DNS_WAIT_BOOT_SEC)
    _ui(_register_bot_commands)
    _ui(_check_self_update_result)
    _ui(_send_start_hub)
    off = 0
    err_delay = 3
    while True:
        try:
            resp = api("getUpdates", {"offset": off, "timeout": 25})
            if not isinstance(resp, dict) or not resp.get("ok"):
                if isinstance(resp, dict) and resp.get("error_code") == 429:
                    try:
                        ra = int((resp.get("parameters") or {}).get("retry_after") or err_delay)
                    except (TypeError, ValueError):
                        ra = err_delay
                    time.sleep(max(1, min(60, ra)))
                else:
                    time.sleep(err_delay)
                    err_delay = min(err_delay * 2, 30)
                continue
            err_delay = 3
            updates = resp.get("result")
            if not isinstance(updates, list):
                continue
            for x in updates:
                if not isinstance(x, dict):
                    continue
                upd_id = x.get("update_id")
                if isinstance(upd_id, int) and not isinstance(upd_id, bool):
                    off = upd_id + 1
                cq = x.get("callback_query")
                if isinstance(cq, dict):
                    _ui(handle_callback, cq)
                    continue
                m = x.get("message")
                if not isinstance(m, dict):
                    continue
                chat = m.get("chat") if isinstance(m.get("chat"), dict) else {}
                if str(chat.get("id") or "") != ADM:
                    continue
                if "from" in m:
                    from_obj = m.get("from") if isinstance(m.get("from"), dict) else {}
                    if str(from_obj.get("id") or "") != ADM:
                        continue
                raw_text = m.get("text")
                t = raw_text.strip() if isinstance(raw_text, str) else ""
                in_mid = m.get("message_id")
                doc = m.get("document")
                if isinstance(doc, dict):
                    _ui(_ack_alerts_on_interaction)
                    if in_mid:
                        def _del_doc_msg(dmid=in_mid):
                            r_del = api("deleteMessage", {"chat_id": ADM, "message_id": dmid})
                            if not (isinstance(r_del, dict) and (r_del.get("ok") or r_del.get("error_code") == 400)):
                                dl(dmid, delay=15)

                        if _ui(_del_doc_msg) is False:
                            dl(in_mid, delay=15)
                    raw_cap = m.get("caption")
                    _heavy(handle_document, doc, raw_cap if isinstance(raw_cap, str) else "")
                elif t:
                    _ui(_process_text_msg, t, in_mid)
                elif in_mid:
                    _ui(_ack_alerts_on_interaction)
                    dl(in_mid)
        except Exception as e:
            sys.stderr.write(f"[main] Ошибка в цикле опроса: {_mask_tok(e)}\n")
            time.sleep(err_delay)
            err_delay = min(err_delay * 2, 30)


if __name__ == "__main__":
    run_bot()
