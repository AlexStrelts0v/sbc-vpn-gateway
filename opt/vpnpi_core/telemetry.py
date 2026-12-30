"""Host uptime, memory, disk, CPU temperature, device model, and redacted journal logs."""

import glob
import json
import os
import shutil
import socket
import subprocess as sp
import threading

import bot_ext as _be

def read_uptime(path="/proc/uptime"):
    """Читает /proc/uptime и форматирует время работы системы."""
    try:
        with open(path, encoding="utf-8") as f:
            sec = int(float(f.read().split()[0]))
        days, sec = divmod(sec, 86400)
        hours, sec = divmod(sec, 3600)
        mins, _ = divmod(sec, 60)
        parts = []
        if days:
            parts.append(f"{days} д")
        if hours:
            parts.append(f"{hours} ч")
        parts.append(f"{mins} мин")
        return " ".join(parts)
    except Exception:
        return "--"


def read_mem_metrics(path="/proc/meminfo"):
    """Читает /proc/meminfo и возвращает (mt, mf, ma, bc, mu, stot, sused, sfree, mp) в MiB и %."""
    info = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            p = line.split(":", 1)
            if len(p) == 2:
                info[p[0].strip()] = int(p[1].split()[0])
    mt = info.get("MemTotal", 0) // 1024
    mf = info.get("MemFree", 0) // 1024
    ma = info.get("MemAvailable", mf) // 1024
    buf = info.get("Buffers", 0) // 1024
    cac = (info.get("Cached", 0) + info.get("SReclaimable", 0)) // 1024
    bc = buf + cac
    mu = max(0, mt - ma)
    stot = info.get("SwapTotal", 0) // 1024
    sfree = info.get("SwapFree", 0) // 1024
    sused = max(0, stot - sfree)
    mp = round(mu / mt * 100, 1) if mt else 0.0
    return mt, mf, ma, bc, mu, stot, sused, sfree, mp


def _load_log_redact_context(extra_secrets=()):
    """Загружает env подписок и секреты (TG_BOT_TOKEN, DASH_PIN, extra_secrets) для маскирования логов."""
    try:
        env = _be.load_env_file(_be.AI_SUB_ENV)
    except Exception:
        env = {}
    secrets = list(extra_secrets or ())
    for sec_path, sec_key in (
        (_be.TG_BOT_ENV, "TG_BOT_TOKEN"),
        (_be.TG_BOT_ENV, "VPNPI_GIT_TOKEN"),
        (_be.PROJECT_UPDATE_ENV_ALT, "TG_BOT_TOKEN"),
        (_be.PROJECT_UPDATE_ENV_ALT, "VPNPI_GIT_TOKEN"),
        (_be.PI_DASH_ENV, "DASH_PIN"),
    ):
        try:
            sec_env = _be.load_env_file(sec_path)
            val = str(sec_env.get(sec_key) or "").strip()
            if val and val not in secrets:
                secrets.append(val)
        except Exception:
            pass
    return env, secrets


def _mask_log_text(text, env=None, secrets=()):
    """Единая точка маскирования секретов в выводе журналов."""
    return _be._redact_sub_secrets(text, env=env, extra_secrets=secrets)


def _decode_journal_message(raw_msg):
    """Безопасно декодирует поле MESSAGE из journalctl -o json (str или массив байтов list[int])."""
    if isinstance(raw_msg, str):
        return raw_msg
    if isinstance(raw_msg, list):
        data = bytes(b for b in raw_msg if isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255)
        return data.decode("utf-8", errors="replace")
    if raw_msg is None:
        return ""
    return str(raw_msg)


def _journal_prio_to_level(prio_raw):
    try:
        p = int(str(prio_raw).strip())
    except (TypeError, ValueError):
        return "info"
    if p <= 3:
        return "err"
    if p == 4:
        return "warn"
    return "info"


_JOURNAL_SINCE_ARGS = {
    "all": (),
    "1h": ("--since", "1 hour ago"),
    "12h": ("--since", "12 hours ago"),
    "24h": ("--since", "24 hours ago"),
    "boot": ("-b",),
}


def get_journal_entries(unit="all", level="warn", limit=60, extra_secrets=(), since=None):
    """Возвращает (ok, entries, err) из journalctl -o json с маскированием секретов (от новых к старым)."""
    if not isinstance(unit, str):
        return False, [], "Некорректный параметр unit."
    unit_s = unit.strip()
    if unit_s != "all" and unit_s not in _be.SERVICES_LIST and unit_s not in _be.JOURNAL_SYSLOG_TAGS:
        return False, [], f"Недопустимая служба: {unit_s[:40] or '-'}"
    if not isinstance(level, str):
        return False, [], "Некорректный параметр level."
    level_s = level.strip().lower()
    if level_s not in _be.JOURNAL_LEVEL_PRIO:
        return False, [], "Некорректный параметр level (ожидается warn или info)."
    if limit is None:
        n_limit = 60
    elif isinstance(limit, bool):
        return False, [], "Некорректный параметр limit."
    else:
        try:
            n_limit = max(10, min(100, int(limit)))
        except (TypeError, ValueError):
            return False, [], "Некорректный параметр limit."

    if since is None:
        since_args = ()
    elif isinstance(since, str):
        since_args = _JOURNAL_SINCE_ARGS.get(since.strip().lower(), _JOURNAL_SINCE_ARGS["24h"])
    else:
        since_args = _JOURNAL_SINCE_ARGS["24h"]

    cmd = [
        "journalctl", "--no-pager",
        "-n", str(n_limit),
        "-p", _be.JOURNAL_LEVEL_PRIO[level_s],
        "-o", "json",
        "--output-fields=__REALTIME_TIMESTAMP,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE",
    ]
    if since_args:
        cmd.extend(since_args)
    if unit_s == "all":
        # В systemd -u и -t соединяются через AND; для OR используем позиционные match-термы с '+'
        terms = [f"_SYSTEMD_UNIT={svc}.service" for svc in _be.SERVICES_LIST]
        terms.extend(f"UNIT={svc}.service" for svc in _be.SERVICES_LIST)
        terms.extend(f"SYSLOG_IDENTIFIER={tag}" for tag in _be.JOURNAL_SYSLOG_TAGS)
        for idx, term in enumerate(terms):
            if idx > 0:
                cmd.append("+")
            cmd.append(term)
    elif unit_s in _be.JOURNAL_SYSLOG_TAGS:
        cmd.append(f"SYSLOG_IDENTIFIER={unit_s}")
    else:
        cmd.extend(["-u", unit_s])

    env, secrets = _be._load_log_redact_context(extra_secrets=extra_secrets)
    _JOURNAL_MAX_LINE_BYTES = 16384
    _JOURNAL_MAX_TOTAL_BYTES = 1048576
    raw_lines = []
    total_bytes = 0
    err_chunks = []
    timed_out = [False]
    rc = 0
    proc = None
    timer = None
    t_err = None
    try:
        proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.PIPE)

        def _drain_j_err():
            try:
                got = 0
                while True:
                    c = proc.stderr.read(1024)
                    if not c:
                        break
                    if got < 4096:
                        take = c[:4096 - got]
                        err_chunks.append(take)
                        got += len(take)
            except Exception:
                pass

        t_err = threading.Thread(target=_drain_j_err, daemon=True)
        t_err.start()

        def _kill_j():
            timed_out[0] = True
            try:
                proc.kill()
            except Exception:
                pass

        timer = threading.Timer(8.0, _kill_j)
        timer.daemon = True
        timer.start()

        if proc.stdout is not None:
            while total_bytes < _JOURNAL_MAX_TOTAL_BYTES:
                ln_bytes = proc.stdout.readline(_JOURNAL_MAX_LINE_BYTES + 1)
                if not ln_bytes:
                    break
                if len(ln_bytes) > _JOURNAL_MAX_LINE_BYTES:
                    # Пропускаем остаток сверхдлинной строки до '\n', учитывая её размер в общем бюджете
                    total_bytes += len(ln_bytes)
                    while not ln_bytes.endswith(b"\n") and total_bytes < _JOURNAL_MAX_TOTAL_BYTES:
                        skip = proc.stdout.readline(4096)
                        if not skip:
                            break
                        total_bytes += len(skip)
                        ln_bytes = skip
                    continue
                total_bytes += len(ln_bytes)
                raw_lines.append(ln_bytes.decode("utf-8", errors="replace"))
        if total_bytes >= _JOURNAL_MAX_TOTAL_BYTES:
            try:
                proc.kill()
            except Exception:
                pass
        rc = proc.wait(timeout=3)
    except Exception as e:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        return False, [], _be._mask_log_text(str(e), env=env, secrets=secrets)
    finally:
        if timer is not None:
            timer.cancel()
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
        if t_err is not None:
            t_err.join(timeout=1.0)
            if t_err.is_alive() and proc is not None:
                try:
                    proc.kill()
                except Exception:
                    pass
                t_err.join(timeout=0.5)
        if proc is not None and proc.stderr is not None and (t_err is None or not t_err.is_alive()):
            try:
                proc.stderr.close()
            except Exception:
                pass

    if timed_out[0] and not raw_lines:
        return False, [], _be._mask_log_text("таймаут чтения journalctl", env=env, secrets=secrets)
    stderr_txt = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
    if rc != 0 and not raw_lines:
        err = stderr_txt or f"код {rc}"
        return False, [], _be._mask_log_text(err, env=env, secrets=secrets)

    if not raw_lines or (len(raw_lines) == 1 and raw_lines[0].strip() == "-- No entries --"):
        return True, [], ""

    parsed = []
    for idx, line in enumerate(raw_lines):
        s = line.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            rec = json.loads(s)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        raw_ts = rec.get("__REALTIME_TIMESTAMP")
        try:
            rt_us = int(str(raw_ts).strip()) if raw_ts is not None else 0
        except (TypeError, ValueError):
            rt_us = 0
        ts_sec = rt_us // 1_000_000 if rt_us > 1_000_000_000_000 else max(0, rt_us)
        raw_unit = str(rec.get("_SYSTEMD_UNIT") or "").strip()
        raw_ident = str(rec.get("SYSLOG_IDENTIFIER") or "").strip()
        if raw_unit and raw_unit != "init.scope":
            unit_lbl = raw_unit[:-8] if raw_unit.endswith(".service") else raw_unit
        else:
            unit_lbl = raw_ident or raw_unit or unit_s
        if unit_lbl.endswith(".service"):
            unit_lbl = unit_lbl[:-8]
        msg_raw = _be._decode_journal_message(rec.get("MESSAGE"))
        msg_masked = _be._mask_log_text(msg_raw, env=env, secrets=secrets)
        msg_clean = " ".join(_be._CTRL_BIDI_RE.sub(" ", _be._ANSI_ESC_RE.sub("", msg_masked)).split())
        if len(msg_clean) > 600:
            msg_clean = msg_clean[:599] + "…"
        parsed.append((
            rt_us,
            idx,
            {
                "ts": ts_sec,
                "unit": _be._sanitize_ctrl(unit_lbl, max_len=32),
                "level": _be._journal_prio_to_level(rec.get("PRIORITY")),
                "msg": msg_clean,
            },
        ))

    parsed.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return True, [item[2] for item in parsed], ""


def _parse_temp_millic(raw):
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if val > 1000.0:
        val /= 1000.0
    if -20.0 <= val <= 125.0:
        return round(val, 1)
    return None


def read_cpu_temp_c():
    """Читает температуру CPU из hwmon (AMD/Intel/ARM) или thermal_zone*, возвращает float или None."""
    hwmon_root = "/sys/class/hwmon"
    hwmon_dirs = []
    if os.path.isdir(hwmon_root):
        try:
            hwmon_dirs = sorted(glob.glob(os.path.join(hwmon_root, "hwmon*")))
        except OSError:
            hwmon_dirs = []
    if hwmon_dirs:
        by_driver = {}
        for hdir in hwmon_dirs:
            name_path = os.path.join(hdir, "name")
            if not os.path.isfile(name_path):
                continue
            try:
                with open(name_path, encoding="utf-8", errors="ignore") as f:
                    drv = f.read().strip().lower()
            except OSError:
                continue
            if drv in _be._HWMON_CPU_DRIVERS and drv not in by_driver:
                by_driver[drv] = hdir
        for drv in _be._HWMON_CPU_DRIVERS:
            hdir = by_driver.get(drv)
            if not hdir:
                continue
            try:
                inputs = sorted(glob.glob(os.path.join(hdir, "temp*_input")))
            except OSError:
                inputs = []
            labeled_temp = None
            first_temp = None
            for inp in inputs:
                try:
                    with open(inp, encoding="utf-8", errors="ignore") as f:
                        tval = _be._parse_temp_millic(f.read())
                except OSError:
                    continue
                if tval is None:
                    continue
                if first_temp is None:
                    first_temp = tval
                lbl_path = inp[:-len("_input")] + "_label"
                if os.path.isfile(lbl_path):
                    try:
                        with open(lbl_path, encoding="utf-8", errors="ignore") as f:
                            lbl = f.read().strip().lower()
                    except OSError:
                        lbl = ""
                    if any(tok in lbl for tok in _be._HWMON_CPU_LABELS):
                        labeled_temp = tval
                        break
            if labeled_temp is not None:
                return labeled_temp
            if first_temp is not None:
                return first_temp

    tz_root = "/sys/class/thermal"
    tz_dirs = []
    if os.path.isdir(tz_root):
        try:
            tz_dirs = sorted(glob.glob(os.path.join(tz_root, "thermal_zone*")))
        except OSError:
            tz_dirs = []
    tz0_temp = None
    for tzdir in tz_dirs:
        temp_path = os.path.join(tzdir, "temp")
        type_path = os.path.join(tzdir, "type")
        if not os.path.isfile(temp_path):
            continue
        try:
            with open(temp_path, encoding="utf-8", errors="ignore") as f:
                tval = _be._parse_temp_millic(f.read())
        except OSError:
            continue
        if tval is None:
            continue
        if os.path.basename(tzdir) == "thermal_zone0" and tz0_temp is None:
            tz0_temp = tval
        if os.path.isfile(type_path):
            try:
                with open(type_path, encoding="utf-8", errors="ignore") as f:
                    ztype = f.read().strip().lower()
            except OSError:
                ztype = ""
            if any(tok in ztype for tok in _be._THERMAL_CPU_TYPES):
                return tval
    if tz0_temp is not None:
        return tz0_temp
    direct_tz0 = os.path.join(tz_root, "thermal_zone0", "temp")
    if os.path.isfile(direct_tz0):
        try:
            with open(direct_tz0, encoding="utf-8", errors="ignore") as f:
                return _be._parse_temp_millic(f.read())
        except OSError:
            return None
    return None


def detect_device_model():
    """Определяет модель устройства: install.env -> device-tree -> DMI -> hostname -> Linux Gateway."""
    env_model = str(_be.load_install_env().get("DEVICE_MODEL") or "").strip()
    if env_model:
        return _be._sanitize_ctrl(env_model, max_len=80) or "Linux Gateway"
    dt_path = "/proc/device-tree/model"
    if os.path.isfile(dt_path):
        try:
            with open(dt_path, "rb") as f:
                raw = f.read(256).replace(b"\x00", b"").decode("utf-8", errors="ignore")
            val = _be._sanitize_ctrl(raw, max_len=80)
            if val:
                return val
        except OSError:
            pass
    dmi_path = "/sys/devices/virtual/dmi/id/product_name"
    if os.path.isfile(dmi_path):
        try:
            with open(dmi_path, encoding="utf-8", errors="ignore") as f:
                val = _be._sanitize_ctrl(f.read(256), max_len=80)
            if val and val.lower() not in _be._DMI_JUNK_NAMES:
                return val
        except OSError:
            pass
    try:
        host = _be._sanitize_ctrl(socket.gethostname(), max_len=80)
        if host:
            return host
    except OSError:
        pass
    return "Linux Gateway"


def get_disk_usage(path="/"):
    """Возвращает статистику использования диска для path или None при ошибке."""
    try:
        du = shutil.disk_usage(path)
        total = int(du.total)
        used = int(du.used)
        free = int(du.free)
        if total <= 0:
            return None
        gb = 1024 ** 3
        return {
            "total_gb": round(total / gb, 1),
            "used_gb": round(used / gb, 1),
            "free_gb": round(free / gb, 1),
            "free_pct": round(free * 100.0 / total, 1),
            "used_pct": round(used * 100.0 / total, 1),
        }
    except Exception:
        return None
