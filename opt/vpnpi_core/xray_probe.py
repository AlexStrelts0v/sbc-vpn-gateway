"""Temporary Xray lifecycle, stale probe cleanup, config validation, and node/AI probes."""

import concurrent.futures
import glob
import json
import os
import socket
import subprocess as sp
import tempfile
import threading
import time

import bot_ext as _be

def _alloc_local_ports(count):
    socks = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            socks.append(s)
        return ports
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass


def _curl_head_probe(url, proxy_url=None, interface=None, timeout=7, resolve=None, connect_timeout=None):
    """Выполняет HEAD-запрос через curl и возвращает (final_code, location, ms)."""
    cmd = [
        "curl", "-4", "-sI", "-D", "-", "-o", "/dev/null",
        "-w", "\n__TIME__:%{time_total}\n__LOC__:%{redirect_url}",
        "-m", str(timeout), "-A", _be._PROBE_UA,
    ]
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(max(1, int(connect_timeout)))])
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    if interface:
        cmd.extend(["--interface", interface])
    if resolve:
        cmd.extend(["--resolve", resolve])
    cmd.append(url)
    t0 = time.monotonic()
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, errors="replace", timeout=timeout + 2)
        raw = res.stdout or ""
    except Exception:
        return "000", "", round((time.monotonic() - t0) * 1000)

    statuses = []
    hdr_loc = ""
    w_loc = ""
    w_ms = None
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("__TIME__:"):
            try:
                w_ms = round(float(s.split(":", 1)[1].replace(",", ".")) * 1000)
            except ValueError:
                pass
        elif s.startswith("__LOC__:"):
            w_loc = s.split(":", 1)[1].strip()
        elif s.startswith("HTTP/"):
            parts = s.split()
            if len(parts) > 1 and parts[1].isdigit():
                statuses.append(parts[1])
        elif s.lower().startswith("location:"):
            hdr_loc = s.split(":", 1)[1].strip()
    ms = w_ms if w_ms is not None else round((time.monotonic() - t0) * 1000)
    code = statuses[-1] if statuses else "000"
    if res.returncode != 0 and not statuses:
        code = "000"
    return code, (w_loc or hdr_loc), ms


def _is_tg_probe_code_ok(code):
    s = str(code or "").strip()
    return (s.isdigit() and 200 <= int(s) < 400) or s in _be._TG_OK_CODES


def _probe_tg_head(proxy_url, timeout=6, connect_timeout=None):
    """Проверяет доступность api.telegram.org через локальный SOCKS5-прокси."""
    ct = connect_timeout if connect_timeout is not None else min(2, max(1, int(timeout)))
    code, _, ms = _be._curl_head_probe(
        "https://api.telegram.org/",
        proxy_url=proxy_url,
        timeout=max(1, int(timeout)),
        connect_timeout=ct,
    )
    return _be._is_tg_probe_code_ok(code), code, ms


def _probe_tg_slots_temp(proxy_outbounds, timeout=6):
    """Поднимает временный xray и параллельно проверяет переданные TG-outbounds."""
    if not proxy_outbounds:
        return {}
    with _be._ai_probe_lock:
        _be.cleanup_stale_probe_files(min_age_sec=300)
        proc, tmp_cfg, node_ports = _be._start_temp_xray(proxy_outbounds, gomemlimit=_be.get_xray_temp_gomemlimit())
        try:
            if proc.poll() is not None:
                return {ob["tag"]: {"ok": False, "code": "000", "ms": 0} for ob in proxy_outbounds}

            def _one(item):
                tag, port = item
                ok, code, ms = _be._probe_tg_head(f"socks5h://127.0.0.1:{port}", timeout=timeout)
                return tag, {"ok": ok, "code": code, "ms": ms}

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, len(node_ports))) as pool:
                return dict(pool.map(_one, node_ports))
        finally:
            _be._stop_temp_xray(proc, tmp_cfg)


def _classify_google_probe(nb_code, nb_loc, gem_code, gem_loc):
    """Классифицирует результат откалиброванных Google-маркеров (notebooklm + gemini)."""
    nb_low = (nb_loc or "").lower()
    gem_low = (gem_loc or "").lower()
    if "location=unsupported" in nb_low:
        return {"google_ok": False, "google_ru": True, "google_captcha": False, "status": "ru_block"}
    if (
        "sorry/index" in gem_low
        or "sorry/index" in nb_low
        or nb_code in ("403", "429", "451")
        or gem_code in ("403", "429", "451")
    ):
        return {"google_ok": False, "google_ru": False, "google_captcha": True, "status": "captcha_cf"}
    if nb_code == "301" and gem_code == "200":
        return {"google_ok": True, "google_ru": False, "google_captcha": False, "status": "clean"}
    return {"google_ok": False, "google_ru": False, "google_captcha": False, "status": "fail"}


def _parse_chatgpt_response(raw_stdout, returncode=0):
    """Разбирает ответ curl -D - https://chatgpt.com/ на предмет OK, CF challenge или geo-блока."""
    raw = raw_stdout or ""
    hdr, sep, body = raw.partition("\r\n\r\n")
    if not sep:
        hdr, _, body = raw.partition("\n\n")
    hdr_lines = [l.strip() for l in hdr.splitlines() if l.strip()]
    statuses = [l.split()[1] for l in hdr_lines if l.startswith("HTTP/") and len(l.split()) > 1]
    code = statuses[-1] if statuses else "000"
    if returncode != 0 and not statuses:
        code = "000"
    cf_mit = any("cf-mitigated" in l.lower() and "challenge" in l.lower() for l in hdr_lines)
    body_low = body[:32000].lower()
    if "unsupported_country" in body_low or "not available in your country" in body_low:
        return {"ok": False, "status": "geo", "code": code}
    if cf_mit or "just a moment" in body_low or "challenge-platform" in body_low or "cf-browser-verification" in body_low:
        return {"ok": False, "status": "cf", "code": code}
    if code == "200":
        return {"ok": True, "status": "ok", "code": code}
    if code in ("403", "451"):
        return {"ok": False, "status": "block", "code": code}
    return {"ok": False, "status": "fail", "code": code}


def _probe_chatgpt(proxy_url=None, interface=None, timeout=8, connect_timeout=None):
    cmd = [
        "curl", "-4", "-sS", "-D", "-",
        "--proto", "=http,https", "--proto-redir", "=http,https",
        "--max-filesize", str(_be._CHATGPT_MAX_BYTES),
        "-m", str(timeout), "-A", _be._PROBE_UA,
    ]
    if connect_timeout is not None:
        cmd.extend(["--connect-timeout", str(max(1, int(connect_timeout)))])
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    if interface:
        cmd.extend(["--interface", interface])
    cmd.append("https://chatgpt.com/")
    proc = None
    timer = None
    buf = bytearray()
    rc = 0
    try:
        proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL)

        def _kill_cg():
            try:
                proc.kill()
            except Exception:
                pass

        timer = threading.Timer(float(timeout) + 2.0, _kill_cg)
        timer.daemon = True
        timer.start()

        if proc.stdout is not None:
            while True:
                chunk = proc.stdout.read(8192)
                if not chunk:
                    break
                left = _be._CHATGPT_MAX_BYTES - len(buf)
                if left <= 0:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                if len(chunk) > left:
                    buf.extend(chunk[:left])
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    break
                buf.extend(chunk)
        rc = proc.wait(timeout=3)
    except Exception:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        return {"ok": False, "status": "fail", "code": "000"}
    finally:
        if timer is not None:
            timer.cancel()
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
    return _be._parse_chatgpt_response(buf.decode("utf-8", errors="replace"), rc)


def _parse_claude_codes(plat_code, api_code=None):
    """Определяет доступность Claude по platform.claude.com (200) и fallback api.anthropic.com (405)."""
    p = str(plat_code or "000")
    if p == "200":
        return {"ok": True, "status": "ok", "code": p, "source": "platform"}
    if p == "403":
        return {"ok": False, "status": "block", "code": p, "source": "platform"}
    if api_code is not None:
        a = str(api_code or "000")
        if a == "405":
            return {"ok": True, "status": "ok", "code": a, "source": "api"}
        if a == "403":
            return {"ok": False, "status": "block", "code": a, "source": "api"}
        return {"ok": False, "status": "fail", "code": a, "source": "api"}
    return {"ok": False, "status": "fail", "code": p, "source": "platform"}


def _probe_claude(proxy_url=None, interface=None, timeout=7, connect_timeout=None):
    plat_code, _, _ = _be._curl_head_probe("https://platform.claude.com/", proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
    if plat_code in ("200", "403"):
        return _be._parse_claude_codes(plat_code)
    api_code, _, _ = _be._curl_head_probe("https://api.anthropic.com/v1/models", proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
    return _be._parse_claude_codes(plat_code, api_code=api_code)


def probe_node_quality(proxy_url=None, interface=None, timeout=7, attempts=1, check_chatgpt=True, check_claude=True, connect_timeout=None, fail_fast=False):
    """Единая проверка качества узла по откалиброванным HTTP-маркерам Google, ChatGPT и Claude."""
    attempts = max(1, int(attempts))
    clean_count = 0
    ru_count = 0
    captcha_count = 0
    reach_count = 0
    ok_times = []
    all_times = []
    nb_codes = []
    gem_codes = []

    nb_timeout = min(timeout, 3) if fail_fast else timeout
    for _ in range(attempts):
        nb_code, nb_loc, nb_ms = _be._curl_head_probe(
            "https://notebooklm.google.com/",
            proxy_url=proxy_url,
            interface=interface,
            timeout=nb_timeout,
            connect_timeout=connect_timeout,
        )
        if fail_fast and nb_code == "000":
            gem_code, gem_loc, gem_ms = "000", "", 0
        else:
            gem_code, gem_loc, gem_ms = _be._curl_head_probe(
                "https://gemini.google.com/app",
                proxy_url=proxy_url,
                interface=interface,
                timeout=timeout,
                connect_timeout=connect_timeout,
            )
        cls = _be._classify_google_probe(nb_code, nb_loc, gem_code, gem_loc)
        nb_codes.append(nb_code)
        gem_codes.append(gem_code)
        lat = nb_ms or gem_ms
        all_times.append(lat)
        if nb_code != "000" or gem_code != "000":
            reach_count += 1
        if cls["google_ok"]:
            clean_count += 1
            ok_times.append(lat)
        elif cls["google_ru"]:
            ru_count += 1
            ok_times.append(lat)
        elif cls["google_captcha"]:
            captcha_count += 1
            ok_times.append(lat)

    gpt = {"ok": False, "status": "skip", "code": "-"}
    claude = {"ok": False, "status": "skip", "code": "-"}
    if reach_count > 0:
        if check_chatgpt:
            gpt = _be._probe_chatgpt(proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)
        if check_claude:
            claude = _be._probe_claude(proxy_url=proxy_url, interface=interface, timeout=timeout, connect_timeout=connect_timeout)

    avg_ms = round(sum(ok_times) / len(ok_times)) if ok_times else (round(sum(all_times) / len(all_times)) if all_times else 0)
    if reach_count == 0:
        status = "fail"
    elif ru_count > 0 and clean_count == 0 and (reach_count == attempts or ru_count == reach_count):
        status = "ru_block" if reach_count == attempts else "unstable"
    elif captcha_count > 0:
        status = "captcha_cf"
    elif clean_count == attempts:
        status = "clean"
    elif clean_count > 0 or reach_count > 0:
        status = "unstable"
    else:
        status = "fail"

    rep_nb = next((c for c in nb_codes if c != "000"), "000")
    rep_gem = next((c for c in gem_codes if c != "000"), "000")
    return {
        "status": status,
        "google_ok": clean_count == attempts,
        "google_ru": ru_count > 0 and clean_count == 0,
        "google_captcha": captcha_count > 0,
        "gem_ok": rep_gem == "200",
        "nb_code": rep_nb,
        "gem_code": rep_gem,
        "chatgpt_ok": gpt["ok"],
        "chatgpt_status": gpt["status"],
        "chatgpt_code": gpt["code"],
        "claude_ok": claude["ok"],
        "claude_status": claude["status"],
        "claude_code": claude["code"],
        "ok_count": clean_count,
        "reach_count": reach_count,
        "total": attempts,
        "ms": avg_ms,
    }


def _probe_tmp_dir():
    """Возвращает каталог в tmpfs (/run при доступности записи) для временных конфигов Xray."""
    return "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()


def _active_xray_probe_configs():
    """Возвращает множество путей к конфигам xray-probe-*.json, занятых живыми процессами xray."""
    active = set()
    if not os.path.isdir("/proc"):
        return active
    try:
        for pid_dir in os.listdir("/proc"):
            if not pid_dir.isdigit():
                continue
            try:
                with open(f"/proc/{pid_dir}/cmdline", "rb") as f:
                    raw = f.read()
                if not raw:
                    continue
                args = [a.decode("utf-8", errors="ignore") for a in raw.split(b"\x00") if a]
                if not args or "xray" not in os.path.basename(args[0]):
                    continue
                for a in args:
                    if "xray-probe-" in a and a.endswith(".json"):
                        active.add(os.path.abspath(a))
            except OSError:
                continue
    except OSError:
        pass
    return active


def cleanup_stale_probe_files(min_age_sec=300):
    """Удаляет осиротевшие xray-probe-*.json в /run и /tmp, не занятые активными процессами xray."""
    dirs = []
    for d in (_be._probe_tmp_dir(), "/tmp", tempfile.gettempdir()):
        if d and os.path.isdir(d) and d not in dirs:
            dirs.append(d)
    active = _be._active_xray_probe_configs()
    now = time.time()
    removed = 0
    for d in dirs:
        for path in glob.glob(os.path.join(d, "xray-probe-*.json")):
            abs_p = os.path.abspath(path)
            if abs_p in active:
                continue
            try:
                if min_age_sec > 0 and (now - os.stat(path).st_mtime) < min_age_sec:
                    continue
                os.unlink(path)
                removed += 1
            except OSError:
                pass
    return removed


def _start_temp_xray(outbounds, gomemlimit=None):
    """Поднимает временный процесс xray с отдельным SOCKS5-портом на каждый outbound и SSRF-блокировкой."""
    if not gomemlimit:
        gomemlimit = _be.get_xray_temp_gomemlimit()
    ports = _be._alloc_local_ports(len(outbounds))
    inbounds = []
    probe_inb_tags = []
    rules = []
    node_ports = []
    for ob, port in zip(outbounds, ports):
        tag = ob["tag"]
        inb_tag = f"probe-{tag}"
        probe_inb_tags.append(inb_tag)
        inbounds.append({
            "tag": inb_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        })
        rules.append({
            "type": "field",
            "inboundTag": [inb_tag],
            "outboundTag": tag,
        })
        node_ports.append((tag, port))

    if probe_inb_tags:
        rules = [
            {
                "type": "field",
                "inboundTag": list(probe_inb_tags),
                "ip": list(_be._XRAY_PROXY_SSRF_BLOCK_RULE["ip"]),
                "outboundTag": "block",
            },
            {
                "type": "field",
                "inboundTag": list(probe_inb_tags),
                "domain": list(_be._LOCAL_DOMAIN_BLOCK_LIST),
                "outboundTag": "block",
            },
            *rules,
        ]
    probe_outbounds = list(outbounds)
    if not any(isinstance(ob, dict) and ob.get("tag") == "block" for ob in probe_outbounds):
        probe_outbounds.append({
            "tag": "block",
            "protocol": "freedom",
            "settings": {
                "firewall": [
                    {"action": "block", "delay": 0, "logLevel": "none"}
                ]
            },
        })

    probe_cfg = {
        "log": {"loglevel": "none", "access": "none"},
        "inbounds": inbounds,
        "outbounds": probe_outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    probe_dir = _be._probe_tmp_dir()
    fd, tmp_cfg = tempfile.mkstemp(prefix="xray-probe-", suffix=".json", dir=probe_dir)
    fd_owned = True
    stderr_f = None
    proc = None
    try:
        os.fchmod(fd, 0o600)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.fchown(fd, 0, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd_owned = False
            json.dump(probe_cfg, f, ensure_ascii=False)
        env = _be._sanitized_subprocess_env({"GOMEMLIMIT": gomemlimit})
        stderr_f = tempfile.TemporaryFile(mode="w+", encoding="utf-8", dir=probe_dir)
        proc = sp.Popen([_be.XRAY_BIN, "run", "-c", tmp_cfg], stdout=sp.DEVNULL, stderr=stderr_f, text=True, env=env)
        proc._stderr_file = stderr_f
    except Exception:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if stderr_f is not None:
            try:
                stderr_f.close()
            except Exception:
                pass
        try:
            os.unlink(tmp_cfg)
        except OSError:
            pass
        raise
    try:
        deadline = time.monotonic() + 3.5
        pending = set(ports)
        while pending and time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            for p in list(pending):
                try:
                    with socket.create_connection(("127.0.0.1", p), timeout=0.2):
                        pending.discard(p)
                except OSError:
                    pass
            if pending:
                time.sleep(0.06)
        return proc, tmp_cfg, node_ports
    except Exception:
        _be._stop_temp_xray(proc, tmp_cfg)
        raise


def _stop_temp_xray(proc, tmp_cfg):
    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        sf = getattr(proc, "_stderr_file", None)
        if sf is not None:
            try:
                sf.close()
            except Exception:
                pass
    if tmp_cfg:
        try:
            os.unlink(tmp_cfg)
        except OSError:
            pass


def ai_probe_all_nodes(timeout=7):
    """Запускает временный xray для best (качество ИИ) и tg1/tg2 (доступность api.telegram.org)."""
    if not os.path.exists(_be.XRAY_CFG):
        return False, [], f"Не найден {_be.XRAY_CFG}"
    with _be._ai_probe_lock:
        _be.cleanup_stale_probe_files(min_age_sec=300)
        try:
            with open(_be.XRAY_CFG, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            return False, [], f"Ошибка чтения {_be.XRAY_CFG}: {e}"

        by_tag = {
            ob.get("tag"): ob
            for ob in cfg.get("outbounds", [])
            if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
        }
        probe_tags = [t for t in ("best", *_be.TG_NODE_TAGS) if t in by_tag]
        proxy_outbounds = []
        for t in probe_tags:
            try:
                proxy_outbounds.append(_be._sanitize_outbound(by_tag[t]))
            except (ValueError, RecursionError):
                continue
        if not proxy_outbounds:
            return False, [], "В конфиге Xray нет узлов для проверки (best / tg1..tg2)"

        proc, tmp_cfg, node_ports = _be._start_temp_xray(proxy_outbounds, gomemlimit=_be.get_xray_temp_gomemlimit())
        try:
            if proc.poll() is not None:
                err = ""
                sf = getattr(proc, "_stderr_file", None)
                if sf is not None:
                    try:
                        sf.seek(0)
                        err = sf.read(512)
                    except Exception:
                        pass
                return False, [], f"Временный xray завершился: {_be._redact_sub_secrets(err.strip())[:160]}"

            def _check_one(item):
                tag, port = item
                proxy_url = f"socks5h://127.0.0.1:{port}"
                if tag in _be.TG_NODE_TAGS:
                    ok, code, ms = _be._probe_tg_head(proxy_url, timeout=min(6, max(1, int(timeout))))
                    return {
                        "tag": tag,
                        "kind": "tg",
                        "ok": ok,
                        "status": "ok" if ok else "fail",
                        "code": code,
                        "ms": ms,
                    }
                q = _be.probe_node_quality(
                    proxy_url=proxy_url,
                    timeout=timeout,
                    attempts=3,
                    check_chatgpt=True,
                    check_claude=True,
                )
                q["tag"] = tag
                q["kind"] = "ai"
                return q

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, len(node_ports))) as pool:
                results = list(pool.map(_check_one, node_ports))
            return True, results, ""
        finally:
            _be._stop_temp_xray(proc, tmp_cfg)


def _format_xray_test_err(stderr_text, stdout_text="", max_len=400):
    """Убирает баннер Xray и строку Reading config, возвращая информативный хвост ошибки."""
    combined = _be.N.join(part for part in (str(stderr_text or "").strip(), str(stdout_text or "").strip()) if part)
    lines = []
    for raw_ln in combined.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        low = ln.lower()
        if low.startswith("xray ") or low.startswith("a unified platform for anti-censorship"):
            continue
        if "infra/conf/serial: reading config:" in low:
            continue
        lines.append(ln)
    err_lines = [ln for ln in lines if any(k in ln.lower() for k in ("failed", "error", "illegal", "invalid"))]
    chosen = err_lines if err_lines else lines
    text = _be._redact_sub_secrets(" | ".join(chosen) if chosen else combined)
    if len(text) > max_len:
        return "…" + text[-(max_len - 1):]
    return text


def _validate_xray_cfg_text(cfg_text):
    """Проверяет JSON-конфиг Xray через xray run -test во временном файле в /run под _ai_probe_lock."""
    def _do_validate():
        target_dir = _be._probe_tmp_dir()
        fd, tmp_cfg = tempfile.mkstemp(prefix="xray-probe-chk-", suffix=".json", dir=target_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = None
                if hasattr(os, "fchmod"):
                    os.fchmod(f.fileno(), 0o600)
                if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                    os.fchown(f.fileno(), 0, 0)
                f.write(cfg_text)
            env = _be._sanitized_subprocess_env({"GOMEMLIMIT": _be.get_xray_temp_gomemlimit()})
            chk = sp.run([_be.XRAY_BIN, "run", "-test", "-format", "json", "-c", tmp_cfg], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15, env=env)
            if chk.returncode != 0:
                return False, _be._format_xray_test_err(chk.stderr, chk.stdout)
            return True, ""
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_cfg)
            except OSError:
                pass

    if getattr(_be._probe_lock_tls, "held", False):
        return _do_validate()
    with _be._ai_probe_lock:
        return _do_validate()
