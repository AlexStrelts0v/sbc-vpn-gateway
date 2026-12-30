"""Common locks, subprocess/file helpers, DNS, HTTP connections, flags, and IPC."""

import contextlib
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time

import bot_ext as _be

def _sanitized_subprocess_env(extra=None):
    """Возвращает копию os.environ без секретных переменных окружения."""
    env = {k: v for k, v in os.environ.items() if k not in _be._SECRET_ENV_KEYS}
    if extra:
        env.update(extra)
    return env


class _CrossProcessLock:
    """Межпроцессный лок (threading.Lock + fcntl.flock) с интерфейсом acquire/release/locked/context manager."""

    def __init__(self, lock_name):
        self._lock_name = lock_name
        self._tlock = threading.Lock()
        self._tls = threading.local()

    def _open_fd(self):
        lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(lock_dir, self._lock_name), flags, 0o600)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        return fd

    def acquire(self, blocking=True):
        if not self._tlock.acquire(blocking=blocking):
            return False
        if _be.fcntl is None:
            return True
        fd = None
        try:
            fd = self._open_fd()
            flags = _be.fcntl.LOCK_EX | (0 if blocking else _be.fcntl.LOCK_NB)
            _be.fcntl.flock(fd, flags)
            self._tls.fd = fd
            return True
        except BlockingIOError:
            if fd is not None:
                os.close(fd)
            self._tlock.release()
            return False
        except Exception:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._tlock.release()
            raise

    def release(self):
        fd = getattr(self._tls, "fd", None)
        self._tls.fd = None
        try:
            if fd is not None and _be.fcntl is not None:
                try:
                    _be.fcntl.flock(fd, _be.fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            self._tlock.release()

    def locked(self):
        return self._tlock.locked()

    def __enter__(self):
        self.acquire(blocking=True)
        return self

    def __exit__(self, *_exc):
        self.release()
        return False


@contextlib.contextmanager
def _try_ai_probe_file_lock():
    """Неблокирующая попытка захвата /run/ai-probe.lock (yield True/False)."""
    got = _be._ai_probe_lock.acquire(blocking=False)
    try:
        yield got
    finally:
        if got:
            _be._ai_probe_lock.release()


def _sanitize_ctrl(text, max_len=64):
    """Удаляет ANSI-последовательности, управляющие и BiDi-символы из пользовательских строк и DHCP hostname."""
    s = _be._ANSI_ESC_RE.sub("", str(text or ""))
    s = _be._CTRL_BIDI_RE.sub("", s).strip()
    return s[:max_len] if max_len else s


@contextlib.contextmanager
def _file_lock(thread_lock, lock_name):
    """Сериализует доступ к общему ресурсу между потоками и процессами через flock."""
    with thread_lock:
        if _be.fcntl is None:
            yield
            return
        lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(lock_dir, lock_name), flags, 0o600)
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        try:
            _be.fcntl.flock(fd, _be.fcntl.LOCK_EX)
            yield
        finally:
            try:
                _be.fcntl.flock(fd, _be.fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _wg_file_lock():
    """Сериализует операции с конфигами WireGuard между потоками и процессами."""
    return _be._file_lock(_be._wg_lock, "wg-switch.lock")


@contextlib.contextmanager
def _try_wg_file_lock():
    """Неблокирующая попытка захвата межпроцессного лока WireGuard (yield True/False)."""
    if not _be._wg_lock.acquire(blocking=False):
        yield False
        return
    fd = None
    locked_flock = False
    try:
        if _be.fcntl is not None:
            lock_dir = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(os.path.join(lock_dir, "wg-switch.lock"), flags, 0o600)
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
            try:
                _be.fcntl.flock(fd, _be.fcntl.LOCK_EX | _be.fcntl.LOCK_NB)
                locked_flock = True
            except BlockingIOError:
                yield False
                return
        yield True
    finally:
        try:
            if fd is not None:
                try:
                    if locked_flock:
                        _be.fcntl.flock(fd, _be.fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            _be._wg_lock.release()


def _bypass_file_lock():
    """Сериализует операции с bypass-macs.txt, маршрутами iptables/ipset и ag-pause.ts согласованно с vpn-route.sh."""
    return _be._file_lock(_be._bypass_lock, "vpn-route.lock")


def vpn_route_file_lock():
    """Публичный контекстный менеджер межпроцессного лока /run/vpn-route.lock."""
    return _be._bypass_file_lock()


def create_ipv4_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """Устанавливает TCP-соединение строго по IPv4 (AF_INET), минуя недоступный IPv6."""
    host, port = address
    err = None
    for af, socktype, proto, _, sa in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as e:
            err = e
            if sock is not None:
                sock.close()
    if err is not None:
        raise err
    raise OSError(f"Не найден IPv4-адрес для {host}:{port}")


class IPv4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection с принудительным IPv4 и сохранением TLS Keep-Alive."""

    def __init__(self, host, port=443, timeout=10.0, context=None):
        super().__init__(host, port=port, timeout=timeout, context=context or _be._TG_SSL_CTX)
        self._create_connection = _be.create_ipv4_connection


class ProxyHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection через локальный HTTP CONNECT прокси с TLS Keep-Alive."""

    def __init__(self, proxy_host, proxy_port, target_host, target_port=443, timeout=10.0, context=None):
        super().__init__(proxy_host, port=proxy_port, timeout=timeout, context=context or _be._TG_SSL_CTX)
        self._create_connection = _be.create_ipv4_connection
        self.set_tunnel(target_host, target_port)


def _devices_file_lock():
    """Сериализует чтение, миграцию и запись /etc/devices.json."""
    return _be._file_lock(_be._devices_lock, "devices-json.lock")


def _alerts_file_lock():
    """Сериализует чтение и обновление /run/tg-alerts.json между потоками и процессами."""
    return _be._file_lock(_be._alerts_lock, "tg-alerts.lock")


def _ai_sub_file_lock():
    """Сериализует чтение и обновление подписки Xray."""
    return _be._file_lock(_be._ai_sub_lock, "ai-sub.lock")


def agh_file_lock():
    """Сериализует правки AdGuardHome.yaml и перезапуск AdGuardHome между процессами."""
    return _be._file_lock(_be._agh_lock, "agh.lock")


def ai_node_file_lock():
    """Сериализует переключение узлов и обновление config.json синхронно с ai-node.sh."""
    return _be._file_lock(_be._ai_lock, "ai-node.lock")


def is_ipv4(val):
    """Проверяет, является ли строка валидным IPv4-адресом."""
    try:
        ipaddress.IPv4Address(val.strip())
        return True
    except Exception:
        return False


def parse_domain(raw):
    """Извлекает и валидирует доменное имя (с поддержкой IDNA) из строки или URL."""
    if not raw:
        return ""
    s = raw.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        s = s.split(sep, 1)[0]
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.split(":", 1)[0].rstrip(".")
    if not s:
        return ""
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return ""
    return s if _be._DOMAIN_RE.match(s) else ""


def is_xray_target(text):
    """Определяет, является ли ввод доменом или ссылкой для рентген-диагностики."""
    parts = text.split()
    if len(parts) != 1:
        return False
    d = _be.parse_domain(parts[0])
    if not d:
        return False
    raw_low = parts[0].strip().lower()
    if "://" not in raw_low and "/" not in raw_low and d.endswith(_be._IGNORED_XRAY_EXTS):
        return False
    return True


def _run_out(cmd, timeout=8):
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=timeout)
        return res.stdout.strip()
    except Exception:
        return ""


def _fsync_dir(dname):
    try:
        dir_fd = os.open(dname or ".", os.O_RDONLY)
    except OSError as e:
        if os.name == "nt" or getattr(e, "errno", None) in (errno.EACCES, errno.EPERM, errno.EINVAL):
            return
        raise
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write(path, content, mode=None, root_own=False):
    dname = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=dname)
    try:
        target_mode = mode if mode is not None else (os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = None
            if hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), target_mode)
            if root_own and hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.fchown(f.fileno(), 0, 0)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        _be._fsync_dir(dname)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _write_secret(path, content):
    _be._atomic_write(path, content, mode=0o600, root_own=True)


def q_dns_all(d):
    """Возвращает список всех уникальных IPv4 A-записей домена через локальный AdGuard Home."""
    if not isinstance(d, str):
        return []
    dom = d.strip()
    if not dom or dom.startswith(("-", "+")) or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in dom):
        return []
    ips = []
    seen = set()
    try:
        res = sp.run(["dig", "+short", "+time=3", "+tries=2", "A", dom, "@127.0.0.1"], capture_output=True, text=True, timeout=8)
        for line in res.stdout.splitlines():
            ip = line.strip()
            if _be.is_ipv4(ip) and ip != "0.0.0.0" and ip not in seen:
                seen.add(ip)
                ips.append(ip)
    except Exception:
        pass
    return ips


def q_dns(d):
    """Возвращает первый IPv4 из A-записи домена через локальный AdGuard Home."""
    if not isinstance(d, str):
        return ""
    dom = d.strip()
    if not dom or dom.startswith(("-", "+")) or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in dom):
        return ""
    try:
        res = sp.run(["dig", "+short", "+time=3", "+tries=2", "A", dom, "@127.0.0.1"], capture_output=True, text=True, timeout=8)
        for line in res.stdout.splitlines():
            line = line.strip()
            if _be.is_ipv4(line):
                return line
        return ""
    except Exception:
        return ""


def _is_routable_public_ipv4(ip):
    """Возвращает True, если строка — публичный маршрутизируемый IPv4 (не loopback/RFC1918/CGNAT/link-local/multicast)."""
    return _be.is_ipv4(ip) and not _be._is_disallowed_vless_ip(ip)


def load_env_file(path="/etc/default/tg-bot"):
    """Читает KEY=VALUE пары из EnvironmentFile без запуска shell."""
    env = {}
    if not os.path.exists(path):
        return env
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
                    v = v[1:-1]
                env[k] = v
    except (OSError, UnicodeDecodeError) as e:
        sys.stderr.write(f"[env] Ошибка чтения {path}: {e}\n")
    return env


def load_install_env():
    """Читает параметры среды из /etc/vpnpi/install.env (при отсутствии файла возвращает {})."""
    data = _be.load_env_file(_be.INSTALL_ENV)
    return data if isinstance(data, dict) else {}


def get_xray_temp_gomemlimit():
    """Возвращает валидный GOMEMLIMIT для временных процессов xray из install.env/профиля."""
    env = _be.load_install_env()
    val = str(env.get("XRAY_TEMP_GOMEMLIMIT") or "").strip()
    if val and _be._GOMEMLIMIT_RE.match(val):
        return val
    profile = str(env.get("VPNPI_PROFILE") or "").strip().lower()
    return "64MiB" if profile == "standard" else "24MiB"


def tg_get_mode():
    """Возвращает текущий маршрут Telegram: 'wg0' (при наличии флага tg-via-wg) или 'xray'."""
    return "wg0" if os.path.exists(_be.TG_WG_FLAG) else "xray"


def xray_all_get_mode():
    """Возвращает True, если активен аварийный режим «Всё через Xray»."""
    return os.path.exists(_be.XRAY_ALL_FLAG)


def xray_all_is_auto():
    """Возвращает True, если режим «Всё через Xray» включён автоматически сторожем wg0."""
    return os.path.exists(_be.XRAY_ALL_FLAG) and os.path.exists(_be.XRAY_ALL_AUTO_FLAG)


def _redact_sub_secrets(text, env=None, extra_secrets=()):
    """Удаляет секретные URL подписок, прокси-ссылки, UUID, PrivateKey, /bot токены и переданные секреты."""
    s = str(text or "").strip()
    if not s:
        return ""
    if isinstance(env, dict):
        for k, v in env.items():
            if str(k).startswith("AI_SUB_") and isinstance(v, str):
                val = v.strip()
                if val and (val.startswith(("http://", "https://")) or len(val) >= 8):
                    s = s.replace(val, "<url>")
    for sec in (extra_secrets or ()):
        s_val = str(sec or "").strip()
        if not s_val:
            continue
        if len(s_val) >= 6:
            s = s.replace(s_val, "***")
        elif len(s_val) >= 4:
            s = re.sub(rf"(?<![0-9A-Za-z]){re.escape(s_val)}(?![0-9A-Za-z])", "***", s)
    s = _be._TG_BOT_TOKEN_PATH_RE.sub("/bot***", s)
    s = _be._PRIVATE_KEY_RE.sub(r"\1<secret>", s)
    s = _be._URL_RE.sub("<url>", s)
    s = _be._UUID_RE.sub("<uuid>", s)
    return s


def _is_disallowed_vless_ip(host):
    """Возвращает True для неглобальных/локальных/приватных/CGNAT IP (включая NAT64, 6to4, ipv4-mapped и нестандартный IPv4)."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(h)
    except ValueError:
        if ":" not in h:
            try:
                ip_obj = ipaddress.IPv4Address(socket.inet_aton(h))
            except OSError:
                return False
        else:
            return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in _be._NAT64_NET:
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
        elif ip_obj in _be._SIXTOFOUR_NET and ip_obj.sixtofour is not None:
            ip_obj = ip_obj.sixtofour
    if not ip_obj.is_global:
        return True
    return any(ip_obj in net for net in _be._DISALLOWED_VLESS_NETS if ip_obj.version == net.version)


def _is_disallowed_vless_host(host):
    """Возвращает True для локальных/приватных/CGNAT/заглушечных адресов (защита сканера с mark 255)."""
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h:
        return True
    if h == "localhost" or h in _be._SUB_DUMMY_HOSTS or h.endswith((".localhost", ".example.com", ".example.org", ".example.net", ".invalid", ".local", ".internal", ".lan")):
        return True
    return _be._is_disallowed_vless_ip(h)


def ctl_request(payload, timeout=40.0, sock_path=None):
    """Отправляет JSON-команду в локальный Unix-сокет tg-bot (/run/vpnpi-ctl.sock).

    Возвращает кортеж (status_code, body_dict). При недоступности сокета пробрасывает OSError.
    """
    if not hasattr(socket, "AF_UNIX"):
        raise FileNotFoundError("AF_UNIX не поддерживается на данной платформе")
    target = sock_path or _be.CTL_SOCK_PATH
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(raw) > _be.CTL_MAX_LINE_BYTES:
        raise ValueError(f"Превышен лимит сообщения IPC ({_be.CTL_MAX_LINE_BYTES} байт)")
    deadline = time.monotonic() + max(1.0, float(timeout))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("Таймаут подключения к /run/vpnpi-ctl.sock")
        sock.settimeout(rem)
        sock.connect(target)
        sock.sendall(raw)
        buf = bytearray()
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Таймаут ожидания ответа от /run/vpnpi-ctl.sock")
            left_bytes = (_be.CTL_MAX_LINE_BYTES + 1) - len(buf)
            if left_bytes <= 0:
                raise ValueError(f"Ответ IPC превышает лимит {_be.CTL_MAX_LINE_BYTES} байт")
            sock.settimeout(rem)
            chunk = sock.recv(min(1024, left_bytes))
            if not chunk:
                break
            nl_idx = chunk.find(b"\n")
            if nl_idx != -1:
                if len(buf) + nl_idx > _be.CTL_MAX_LINE_BYTES:
                    raise ValueError(f"Ответ IPC превышает лимит {_be.CTL_MAX_LINE_BYTES} байт")
                buf.extend(chunk[:nl_idx])
                break
            buf.extend(chunk)
            if len(buf) > _be.CTL_MAX_LINE_BYTES:
                raise ValueError(f"Ответ IPC превышает лимит {_be.CTL_MAX_LINE_BYTES} байт")
        if not buf:
            raise OSError("Пустой ответ от /run/vpnpi-ctl.sock")
        resp = json.loads(buf.decode("utf-8"))
        if not isinstance(resp, dict):
            return 500, {"ok": False, "info": "Некорректный формат ответа IPC"}
        raw_status = resp.get("status", 500)
        if not isinstance(raw_status, int) or isinstance(raw_status, bool) or not (100 <= raw_status <= 599):
            return 500, {"ok": False, "info": "Некорректный статус ответа IPC"}
        status = raw_status
        body = resp.get("body")
        return status, (body if isinstance(body, dict) else {"ok": status < 400, "info": str(body or "")})
    finally:
        try:
            sock.close()
        except Exception:
            pass
