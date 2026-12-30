"""Binary update checks, project update checks, bounded GitHub tarball staging, and self-update runner."""

import copy
import gzip
import hashlib
import html
import json
import os
import posixpath
import re
import shutil
import socket
import subprocess as sp
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse

import bot_ext as _be

def _esc_html(value):
    """Экранирует строку для безопасной вставки в Telegram HTML."""
    return html.escape(str(value if value is not None else ""), quote=True)


def _parse_ver_tuple(tag):
    """Парсит строку версии ('v1.0.10', '26.12.22-rc1') в кортеж целых чисел для сравнения."""
    s = str(tag or "").strip()
    if not s:
        return None
    if s[0] in ("v", "V"):
        s = s[1:]
    m = _be._BIN_UPDATE_VER_NUM_RE.match(s)
    if not m:
        return None
    try:
        return tuple(int(part) for part in m.group(1).split("."))
    except ValueError:
        return None


def _cmp_ver_tuples(a, b):
    """Сравнивает два кортежа версий с выравниванием длины нулями."""
    n = max(len(a), len(b))
    pa = a + (0,) * (n - len(a))
    pb = b + (0,) * (n - len(b))
    return (pa > pb) - (pa < pb)


def _get_local_agh_version(bin_path=None):
    """Возвращает установленную версию AdGuard Home ('vX.Y.Z') или None при ошибке."""
    exe = bin_path or _be.AGH_BIN
    try:
        res = sp.run([exe, "--version"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=5, check=False)
    except (OSError, sp.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    combined = f"{res.stdout or ''}\n{res.stderr or ''}"
    m = re.search(r"\bv(\d+\.\d+\.\d+(?:[A-Za-z0-9._-]*)?)\b", combined) or _be._BIN_UPDATE_VER_RE.search(combined)
    if not m:
        return None
    ver = m.group(1).strip()
    return f"v{ver}" if _be._parse_ver_tuple(ver) is not None else None


def _get_local_xray_version(bin_path=None):
    """Возвращает установленную версию Xray-core ('vX.Y.Z') из первой строки вывода или None при ошибке."""
    exe = bin_path or _be.XRAY_BIN
    try:
        res = sp.run([exe, "version"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=5, check=False)
    except (OSError, sp.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    text = (res.stdout or "").strip() or (res.stderr or "").strip()
    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    if not first_line:
        return None
    m = _be._BIN_UPDATE_VER_RE.search(first_line)
    if not m:
        return None
    ver = m.group(1).strip()
    return f"v{ver}" if _be._parse_ver_tuple(ver) is not None else None


def _validate_github_release_url(url, allowed_prefix):
    """Допускает только HTTPS-ссылки GitHub Releases для ожидаемого репозитория (с нормализацией пути)."""
    raw = str(url or "").strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        return ""
    if "\\" in raw:
        return ""
    try:
        parsed = urllib.parse.urlparse(raw)
        prefix_parsed = urllib.parse.urlparse(str(allowed_prefix or ""))
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() != "https":
        return ""
    if (parsed.hostname or "").lower() != "github.com":
        return ""
    if parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443):
        return ""
    raw_path = parsed.path or ""
    if not raw_path.startswith("/"):
        return ""
    if any(seg == ".." for seg in raw_path.split("/")):
        return ""
    decoded_path = raw_path
    for _ in range(5):
        next_decoded = urllib.parse.unquote(decoded_path)
        if next_decoded == decoded_path:
            break
        decoded_path = next_decoded
    if (
        "%25" in raw_path.lower()
        or "%" in decoded_path
        or "\\" in decoded_path
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded_path)
        or any(seg == ".." for seg in decoded_path.split("/"))
    ):
        return ""
    norm_path = posixpath.normpath(raw_path)
    if raw_path.endswith("/") and not norm_path.endswith("/"):
        norm_path += "/"
    pref_path = posixpath.normpath(prefix_parsed.path or "/")
    if (prefix_parsed.path or "").endswith("/") and not pref_path.endswith("/"):
        pref_path += "/"
    if not norm_path.startswith(pref_path):
        return ""
    if not raw.startswith(allowed_prefix):
        return ""
    return raw


def _local_tcp_port_open(port, timeout=0.2):
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _bin_update_proxy_candidates():
    """Возвращает упорядоченный список попыток прокси: при Xray-All сначала Xray SOCKS5, затем прямой."""
    has_xall = False
    try:
        has_xall = bool(_be.xray_all_get_mode())
    except Exception:
        has_xall = False
    proxies = []
    for port, proxy_url in ((_be.FAST_SOCKS_PORT, _be.AI_FAST_SOCKS), (10808, _be.AI_SOCKS)):
        if has_xall or _be._local_tcp_port_open(port):
            if proxy_url not in proxies:
                proxies.append(proxy_url)
    if has_xall:
        return [*proxies, None]
    return [None, *proxies]


def _fetch_github_latest_release(api_url, allowed_url_prefix, timeout=10):
    """Запрашивает последний стабильный релиз через GitHub API с жёстким лимитом размера и fallback через Xray."""
    last_err = ""
    last_rate_limited = False
    for proxy_url in _be._bin_update_proxy_candidates():
        cmd = [
            "curl", "-4sS", "-D", "-",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-time", str(int(timeout)),
            "--max-filesize", str(_be._BIN_UPDATE_MAX_BYTES),
            "-H", "Accept: application/vnd.github+json",
            "-A", "sbc-vpn-gateway",
        ]
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        cmd.append(api_url)
        try:
            rc, stdout_txt, stderr_txt = _be._run_curl_sub_bounded(
                cmd, "", max_bytes=_be._BIN_UPDATE_MAX_BYTES + 16384, timeout=float(timeout) + 2.0
            )
        except Exception as e:
            last_err = _be._redact_sub_secrets(str(e)) or "ошибка запроса GitHub API"
            continue
        if rc != 0:
            last_err = _be._redact_sub_secrets((stderr_txt or "").strip()) or f"curl код {rc}"
            continue
        code, _loc, body = _be._split_http_headers_and_body(stdout_txt)
        if code in (403, 429):
            last_rate_limited = True
            last_err = f"Лимит запросов GitHub API (HTTP {code})"
            continue
        if code != 200:
            return {"ok": False, "rate_limited": False, "error": f"GitHub API вернул HTTP {code}"}
        if not body:
            return {"ok": False, "rate_limited": False, "error": "Пустой ответ GitHub API"}
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return {"ok": False, "rate_limited": False, "error": "Некорректный JSON от GitHub API"}
        if not isinstance(data, dict):
            return {"ok": False, "rate_limited": False, "error": "Неожиданный формат ответа GitHub API"}
        raw_tag = str(data.get("tag_name") or "").strip()
        if _be._parse_ver_tuple(raw_tag) is None:
            return {"ok": False, "rate_limited": False, "error": "Некорректный tag_name в ответе GitHub API"}
        latest_tag = raw_tag if raw_tag[0] in ("v", "V") else f"v{raw_tag}"
        rel_url = _be._validate_github_release_url(data.get("html_url"), allowed_url_prefix)
        pub_at = str(data.get("published_at") or "").strip()[:32]
        return {
            "ok": True,
            "rate_limited": False,
            "latest": latest_tag,
            "url": rel_url,
            "published_at": pub_at,
            "error": "",
        }
    return {"ok": False, "rate_limited": last_rate_limited, "error": last_err or "Не удалось подключиться к GitHub API"}


def _eval_bin_update_item(name, installed, remote):
    """Собирает итоговую запись статуса обновления для одного компонента."""
    latest = remote.get("latest") if remote.get("ok") else None
    err = "" if remote.get("ok") else str(remote.get("error") or "ошибка проверки")
    cur_t = _be._parse_ver_tuple(installed)
    lat_t = _be._parse_ver_tuple(latest)
    if cur_t is None or lat_t is None:
        status = "unknown"
    elif _be._cmp_ver_tuples(lat_t, cur_t) > 0:
        status = "update_available"
    else:
        status = "up_to_date"
    return {
        "name": name,
        "installed": installed,
        "latest": latest,
        "status": status,
        "url": str(remote.get("url") or "") if remote.get("ok") else "",
        "published_at": str(remote.get("published_at") or "") if remote.get("ok") else "",
        "error": err,
    }


def check_bin_updates(force=False):
    """Read-only проверка обновлений AdGuard Home и Xray-core через GitHub Releases API с TTL-кэшем и cooldown."""
    with _be._bin_update_lock:
        now_m = time.monotonic()
        if not force and _be._bin_update_cache is not None and (now_m - _be._bin_update_cache_ts) < _be._BIN_UPDATE_CACHE_TTL:
            res = copy.deepcopy(_be._bin_update_cache)
            res["cached"] = True
            res["cooldown"] = False
            return res
        if force and _be._bin_update_cache is not None and _be._bin_update_last_force_ts > 0.0 and (now_m - _be._bin_update_last_force_ts) < _be._BIN_UPDATE_FORCE_COOLDOWN:
            res = copy.deepcopy(_be._bin_update_cache)
            res["cached"] = True
            res["cooldown"] = True
            return res

        local_versions = {
            "adguard": _be._get_local_agh_version(),
            "xray": _be._get_local_xray_version(),
        }
        result = {
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }
        for key, label, api_url, url_prefix in _be._BIN_UPDATE_TARGETS:
            remote = _be._fetch_github_latest_release(api_url, url_prefix, timeout=10)
            result[key] = _be._eval_bin_update_item(label, local_versions.get(key), remote)

        _be._bin_update_cache = copy.deepcopy(result)
        _be._bin_update_cache_ts = time.monotonic()
        if force:
            _be._bin_update_last_force_ts = _be._bin_update_cache_ts
        return result


def format_bin_updates_html(res, alert_only=False):
    """Форматирует результат check_bin_updates() в безопасный Telegram HTML."""
    data = res if isinstance(res, dict) else {}
    header = "<b>🆕 Доступны обновления</b>" if alert_only else "<b>🔄 Обновления компонентов</b>"
    lines = [header]
    has_update = False
    if isinstance(data.get("project"), dict):
        proj_html = _be.format_project_update_html(data["project"], alert_only=alert_only)
        if proj_html:
            lines.append(proj_html)
    for key, default_name in (("adguard", "AdGuard Home"), ("xray", "Xray-core")):
        item = data.get(key) if isinstance(data.get(key), dict) else {}
        status = item.get("status") or "unknown"
        if alert_only and status != "update_available":
            continue
        name = _be._esc_html(item.get("name") or default_name)
        installed = _be._esc_html(item.get("installed") or "не определена")
        latest = _be._esc_html(item.get("latest") or "не получена")
        if status == "update_available":
            has_update = True
            block = [f"🆕 <b>{name}</b>: <code>{installed}</code> → <code>{latest}</code>"]
            pub = str(item.get("published_at") or "").strip()[:10]
            url = str(item.get("url") or "").strip()
            meta = []
            if pub:
                meta.append(f"релиз {_be._esc_html(pub)}")
            if url:
                meta.append(f'<a href="{_be._esc_html(url)}">О релизе</a>')
            if meta:
                block.append(" · ".join(meta))
            lines.append("<blockquote>" + _be.N.join(block) + "</blockquote>")
        elif status == "up_to_date":
            lines.append(f"<blockquote>✅ <b>{name}</b>: <code>{installed}</code> (актуальна)</blockquote>")
        else:
            err = str(item.get("error") or "").strip()
            err_line = f"{_be.N}{_be._esc_html(err)}" if err else ""
            lines.append(f"<blockquote>⚠️ <b>{name}</b>: <code>{installed}</code> / <code>{latest}</code>{err_line}</blockquote>")

    if has_update:
        proj_cfg = bool((data.get("project") if isinstance(data.get("project"), dict) else {}).get("configured"))
        if proj_cfg:
            lines.append(
                "Обновление бинарников доступно через самообновление проекта "
                "(если изменился <code>versions.env</code>, выберите «Код + бинарники»)."
            )
        else:
            lines.append(
                "Обновление ставится вручную: обновите пины и SHA-256 в <code>versions.env</code>, "
                "затем выполните <code>sudo ./update.sh --upgrade-bins</code>."
            )
    if not alert_only:
        if data.get("cooldown"):
            lines.append("<i>⏳ Повторная проверка доступна раз в 60 с (показан кэш).</i>")
        elif data.get("cached"):
            lines.append("<i>💾 Показаны данные из кэша (TTL 15 мин).</i>")
        elif data.get("checked_at"):
            ts_str = time.strftime("%d.%m %H:%M", time.localtime(int(data["checked_at"])))
            lines.append(f"<i>Проверено: {_be._esc_html(ts_str)}</i>")
    return _be.N.join(lines)


def _load_bin_update_notified():
    if os.path.exists(_be.BIN_UPDATE_NOTIFIED_FILE):
        try:
            with open(_be.BIN_UPDATE_NOTIFIED_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}
        except (OSError, ValueError):
            pass
    with _be._bin_update_lock:
        return dict(_be._bin_update_notified_mem)


def _save_bin_update_notified(state):
    clean = {str(k): str(v) for k, v in (state or {}).items() if isinstance(k, str) and isinstance(v, str)}
    with _be._bin_update_lock:
        _be._bin_update_notified_mem = dict(clean)
    try:
        _be._atomic_write(
            _be.BIN_UPDATE_NOTIFIED_FILE,
            json.dumps(clean, ensure_ascii=False, sort_keys=True) + _be.N,
            mode=0o600,
            root_own=True,
        )
    except OSError as e:
        sys.stderr.write(f"[bin_updates] Ошибка записи {_be.BIN_UPDATE_NOTIFIED_FILE}: {e}\n")


def bin_updates_tick():
    """Фоновая проверка раз в 24 ч: возвращает HTML-алерт только для новых ещё не уведомлённых версий."""
    res = _be.check_bin_updates(force=False)
    proj = _be.check_project_update(force=False)
    notified = _be._load_bin_update_notified()
    new_keys = []
    alert_res = {
        "checked_at": res.get("checked_at"),
        "cached": False,
        "cooldown": False,
    }
    for key in ("adguard", "xray"):
        item = res.get(key) if isinstance(res.get(key), dict) else {}
        latest = str(item.get("latest") or "").strip()
        if item.get("status") == "update_available" and latest:
            if notified.get(key) != latest:
                new_keys.append((key, latest))
                alert_res[key] = dict(item)
            else:
                alert_res[key] = {"status": "up_to_date"}
        else:
            alert_res[key] = {"status": "up_to_date"}
    proj_id = ""
    if isinstance(proj, dict) and proj.get("configured") and proj.get("status") == "update_available":
        proj_repo = str(proj.get("repo") or "").strip()
        proj_mode = str(proj.get("mode") or "").strip()
        proj_ref = str(proj.get("ref") or "").strip()
        proj_val = str(proj.get("latest_sha") if proj_mode == "branch" else (proj.get("latest_version") or "")).strip()
        if proj_val:
            proj_id = f"{proj_repo}:{proj_mode}:{proj_ref}:{proj_val}"
            if notified.get("project") != proj_id:
                new_keys.append(("project", proj_id))
                alert_res["project"] = dict(proj)
    if not new_keys:
        return None
    for key, val in new_keys:
        notified[key] = val
    _be._save_bin_update_notified(notified)
    return _be.format_bin_updates_html(alert_res, alert_only=True)


def _validate_project_repo(raw):
    """Строго проверяет формат owner/repo для GitHub."""
    s = str(raw or "").strip()
    if not s or ".." in s or not _be._PROJECT_REPO_RE.fullmatch(s):
        return ""
    owner, name = s.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        return ""
    if owner.startswith(("-", ".")) or name.startswith(("-", ".")):
        return ""
    return s


def _validate_project_ref(raw):
    """Строго проверяет имя ветки или тега Git (без .., ведущего/конечного /, ведущего -, пробелов)."""
    s = str(raw or "").strip()
    if (
        not s
        or s.startswith(("/", "-"))
        or s.endswith("/")
        or "//" in s
        or ".." in s
        or "@{" in s
        or s.endswith(".lock")
        or not _be._PROJECT_REF_RE.fullmatch(s)
    ):
        return ""
    return s


def _validate_project_github_url(url, repo):
    """Допускает только HTTPS-ссылки GitHub внутри конкретного репозитория owner/repo."""
    valid_repo = _be._validate_project_repo(repo)
    if not valid_repo:
        return ""
    return _be._validate_github_release_url(url, f"https://github.com/{valid_repo}/")


def _redact_project_token(text, token=""):
    """Вырезает GitHub PAT из любых текстов ошибок и логов."""
    s = _be._redact_sub_secrets(str(text or ""))
    tok = str(token or "").strip()
    if tok and tok in s:
        s = s.replace(tok, "***")
    return s


def _build_github_curl_stdin(token):
    """Готовит stdin-конфиг curl (-K -) для безопасной передачи Bearer-токена без argv/ps."""
    tok = str(token or "").strip()
    if not tok:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tok):
        raise ValueError("Некорректные символы в VPNPI_GIT_TOKEN")
    esc = tok.replace("\\", "\\\\").replace('"', '\\"')
    return f'header = "Authorization: Bearer {esc}"\n'


def _load_project_update_env():
    """Читает переменные VPNPI_GIT_* из /etc/default/tg-bot (с fallback на /etc/tg-bot.env; tg-bot перекрывает даже пустым значением)."""
    env = {}
    for path in (_be.PROJECT_UPDATE_ENV_ALT, _be.TG_BOT_ENV):
        if not path or not os.path.isfile(path):
            continue
        try:
            loaded = _be.load_env_file(path)
        except Exception:
            loaded = {}
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                env[k] = v
    return env


def _load_installed_env():
    """Читает текущую установленную версию/SHA проекта из /etc/vpnpi-installed.env."""
    if not os.path.isfile(_be.INSTALLED_ENV_FILE):
        return {}
    try:
        data = _be.load_env_file(_be.INSTALLED_ENV_FILE)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _load_project_update_config():
    """Валидирует и возвращает конфигурацию проверки обновлений проекта."""
    env = _be._load_project_update_env()
    inst = _be._load_installed_env()
    raw_repo = str(env.get("VPNPI_GIT_REPO") or "").strip()
    raw_mode = str(env.get("VPNPI_GIT_MODE") or "releases").strip().lower()
    raw_ref = str(env.get("VPNPI_GIT_REF") or "main").strip()
    token = str(env.get("VPNPI_GIT_TOKEN") or "").strip()
    base = {
        "configured": False,
        "repo": "",
        "mode": raw_mode if raw_mode in ("releases", "branch") else "releases",
        "ref": "",
        "token": token,
        "error": "",
        "installed_version": str(inst.get("VPNPI_INSTALLED_VERSION") or "").strip() or None,
        "installed_sha": str(inst.get("VPNPI_INSTALLED_SHA") or "").strip() or None,
        "installed_ref": str(inst.get("VPNPI_INSTALLED_REF") or "").strip() or None,
        "updated_at": str(inst.get("VPNPI_UPDATED_AT") or "").strip(),
    }
    if not raw_repo:
        return base
    repo = _be._validate_project_repo(raw_repo)
    if not repo:
        base["error"] = "Некорректный VPNPI_GIT_REPO (ожидается owner/repo)"
        return base
    if raw_mode not in ("releases", "branch"):
        base["repo"] = repo
        base["error"] = "Некорректный VPNPI_GIT_MODE (ожидается releases или branch)"
        return base
    if raw_mode == "branch":
        ref = _be._validate_project_ref(raw_ref)
        if not ref:
            base["repo"] = repo
            base["error"] = "Некорректный VPNPI_GIT_REF"
            return base
    else:
        ref = _be._validate_project_ref(raw_ref) if raw_ref else "main"
    if token and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in token):
        base["repo"] = repo
        base["ref"] = ref
        base["token"] = ""
        base["error"] = "Некорректный VPNPI_GIT_TOKEN"
        return base
    base["configured"] = True
    base["repo"] = repo
    base["mode"] = raw_mode
    base["ref"] = ref
    return base


def _fetch_github_json(api_url, token="", timeout=10):
    """Запрашивает JSON у GitHub API (токен строго через stdin curl -K -, лимит 256 КБ)."""
    try:
        stdin_text = _be._build_github_curl_stdin(token)
    except ValueError as e:
        return {"ok": False, "status": 0, "error": str(e)}
    last_err = ""
    for proxy_url in _be._bin_update_proxy_candidates():
        cmd = [
            "curl", "-4sS", "-D", "-",
            "--proto", "=https", "--proto-redir", "=https",
            "--max-time", str(int(timeout)),
            "--max-filesize", str(_be._BIN_UPDATE_MAX_BYTES),
            "-H", "Accept: application/vnd.github+json",
            "-A", "sbc-vpn-gateway",
        ]
        if stdin_text:
            cmd.extend(["-K", "-"])
        if proxy_url:
            cmd.extend(["--proxy", proxy_url])
        cmd.append(api_url)
        try:
            rc, stdout_txt, stderr_txt = _be._run_curl_sub_bounded(
                cmd, stdin_text, max_bytes=_be._BIN_UPDATE_MAX_BYTES + 16384, timeout=float(timeout) + 2.0
            )
        except Exception as e:
            last_err = _be._redact_project_token(str(e), token) or "ошибка запроса GitHub API"
            continue
        if rc != 0:
            last_err = _be._redact_project_token((stderr_txt or "").strip(), token) or f"curl код {rc}"
            continue
        code, _loc, body = _be._split_http_headers_and_body(stdout_txt)
        if code == 401:
            return {"ok": False, "status": code, "error": "Ошибка авторизации GitHub API (HTTP 401)"}
        if code in (403, 429):
            last_err = f"Лимит или запрет запросов GitHub API (HTTP {code})"
            continue
        if code == 404:
            return {"ok": False, "status": code, "error": "Репозиторий, релиз или ветка не найдены (HTTP 404)"}
        if code != 200:
            return {"ok": False, "status": code, "error": f"GitHub API вернул HTTP {code}"}
        if not body:
            return {"ok": False, "status": code, "error": "Пустой ответ GitHub API"}
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            return {"ok": False, "status": code, "error": "Некорректный JSON от GitHub API"}
        if not isinstance(data, dict):
            return {"ok": False, "status": code, "error": "Неожиданный формат ответа GitHub API"}
        return {"ok": True, "status": code, "data": data, "error": ""}
    return {"ok": False, "status": 0, "error": last_err or "Не удалось подключиться к GitHub API"}


def _shas_match(a, b):
    sa = str(a or "").strip().lower()
    sb = str(b or "").strip().lower()
    if len(sa) < 7 or len(sb) < 7:
        return False
    return sa.startswith(sb) or sb.startswith(sa)


def _norm_project_ver(raw):
    s = str(raw or "").strip()
    if not s:
        return None
    if _be._parse_ver_tuple(s) is None:
        return None
    return s if s[0] in ("v", "V") else f"v{s}"


def _project_token_fp(token):
    tok = str(token or "").strip()
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8] if tok else ""


def _project_cache_matches(cache, cfg):
    if not isinstance(cache, dict):
        return False
    if cache.get("repo") != cfg["repo"] or cache.get("mode") != cfg["mode"]:
        return False
    if cache.get("_token_fp", "") != _be._project_token_fp(cfg.get("token", "")):
        return False
    if cfg["mode"] == "branch" and cache.get("ref") != cfg["ref"]:
        return False
    return True


def _recompute_project_status(res, cfg):
    """Пересчитывает status относительно актуальных installed_version/installed_sha на диске."""
    mode = str(res.get("mode") or cfg.get("mode") or "releases")
    if res.get("error"):
        return "unknown"
    if mode == "releases":
        cur_t = _be._parse_ver_tuple(cfg.get("installed_version"))
        lat_t = _be._parse_ver_tuple(res.get("latest_version"))
        if cur_t is None or lat_t is None:
            return "unknown"
        return "update_available" if _be._cmp_ver_tuples(lat_t, cur_t) > 0 else "up_to_date"
    lat_sha = str(res.get("latest_sha") or "").strip()
    cur_sha = str(cfg.get("installed_sha") or "").strip()
    if not lat_sha or not cur_sha:
        return "unknown"
    return "up_to_date" if _be._shas_match(cur_sha, lat_sha) else "update_available"


def check_project_update(force=False):
    """Read-only проверка обновлений самого проекта из GitHub (releases или branch) с TTL-кэшем."""
    cfg = _be._load_project_update_config()
    if not cfg["configured"]:
        return {
            "configured": False,
            "mode": cfg["mode"],
            "repo": cfg["repo"],
            "ref": cfg["ref"],
            "installed_version": cfg["installed_version"],
            "installed_sha": cfg["installed_sha"],
            "latest_version": None,
            "latest_sha": None,
            "status": "unknown" if cfg["error"] else "unconfigured",
            "url": "",
            "published_at": "",
            "error": cfg["error"],
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }

    with _be._project_update_lock:
        now_m = time.monotonic()
        cache_ttl = _be._PROJECT_ERROR_CACHE_TTL if (
            isinstance(_be._project_update_cache, dict) and (
                _be._project_update_cache.get("error") or _be._project_update_cache.get("status") == "unknown"
            )
        ) else _be._BIN_UPDATE_CACHE_TTL
        if (
            not force
            and _be._project_cache_matches(_be._project_update_cache, cfg)
            and (now_m - _be._project_update_cache_ts) < cache_ttl
        ):
            res = copy.deepcopy(_be._project_update_cache)
            res.pop("_token_fp", None)
            res["installed_version"] = cfg["installed_version"]
            res["installed_sha"] = cfg["installed_sha"]
            res["status"] = _be._recompute_project_status(res, cfg)
            res["cached"] = True
            res["cooldown"] = False
            return res
        if (
            force
            and _be._project_cache_matches(_be._project_update_cache, cfg)
            and _be._project_update_last_force_ts > 0.0
            and (now_m - _be._project_update_last_force_ts) < _be._BIN_UPDATE_FORCE_COOLDOWN
        ):
            res = copy.deepcopy(_be._project_update_cache)
            res.pop("_token_fp", None)
            res["installed_version"] = cfg["installed_version"]
            res["installed_sha"] = cfg["installed_sha"]
            res["status"] = _be._recompute_project_status(res, cfg)
            res["cached"] = True
            res["cooldown"] = True
            return res

        repo = cfg["repo"]
        mode = cfg["mode"]
        ref = cfg["ref"]
        out = {
            "configured": True,
            "mode": mode,
            "repo": repo,
            "ref": ref,
            "installed_version": cfg["installed_version"],
            "installed_sha": cfg["installed_sha"],
            "latest_version": None,
            "latest_sha": None,
            "status": "unknown",
            "url": "",
            "published_at": "",
            "error": "",
            "checked_at": int(time.time()),
            "cached": False,
            "cooldown": False,
        }
        if mode == "releases":
            api_url = f"https://api.github.com/repos/{repo}/releases/latest"
            resp = _be._fetch_github_json(api_url, token=cfg["token"], timeout=10)
            if not resp.get("ok"):
                out["error"] = resp.get("error") or "ошибка проверки релиза"
            else:
                data = resp["data"]
                raw_tag = str(data.get("tag_name") or "").strip()
                lat_ver = _be._norm_project_ver(raw_tag)
                valid_tag_ref = _be._validate_project_ref(raw_tag) if lat_ver else ""
                if not lat_ver or not valid_tag_ref:
                    out["error"] = "Некорректный tag_name в ответе GitHub API"
                    out["status"] = "unknown"
                else:
                    out["latest_version"] = lat_ver
                    out["ref"] = valid_tag_ref
                    out["url"] = _be._validate_project_github_url(data.get("html_url"), repo)
                    out["published_at"] = str(data.get("published_at") or "").strip()[:32]
                    out["status"] = _be._recompute_project_status(out, cfg)
        else:
            quoted_ref = urllib.parse.quote(ref, safe="/")
            api_url = f"https://api.github.com/repos/{repo}/commits/{quoted_ref}"
            resp = _be._fetch_github_json(api_url, token=cfg["token"], timeout=10)
            if not resp.get("ok"):
                out["error"] = resp.get("error") or "ошибка проверки ветки"
            else:
                data = resp["data"]
                raw_sha = str(data.get("sha") or "").strip()
                if not _be._PROJECT_SHA_RE.fullmatch(raw_sha):
                    out["error"] = "Некорректный SHA в ответе GitHub API"
                else:
                    out["latest_sha"] = raw_sha
                    out["url"] = _be._validate_project_github_url(data.get("html_url"), repo)
                    commit_obj = data.get("commit") if isinstance(data.get("commit"), dict) else {}
                    committer = commit_obj.get("committer") if isinstance(commit_obj.get("committer"), dict) else {}
                    author = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
                    out["published_at"] = str(committer.get("date") or author.get("date") or "").strip()[:32]
                    out["status"] = _be._recompute_project_status(out, cfg)

        cached_copy = copy.deepcopy(out)
        cached_copy["_token_fp"] = _be._project_token_fp(cfg["token"])
        _be._project_update_cache = cached_copy
        _be._project_update_cache_ts = time.monotonic()
        if force:
            _be._project_update_last_force_ts = _be._project_update_cache_ts
        return out


def format_project_update_html(proj, alert_only=False):
    """Форматирует статус обновления самого проекта в безопасный Telegram HTML."""
    p = proj if isinstance(proj, dict) else {}
    status = str(p.get("status") or "unknown")
    if alert_only and status != "update_available":
        return ""
    if not p.get("configured"):
        err = str(p.get("error") or "").strip()
        if err:
            return f"<blockquote>⚠️ <b>Проект (Git)</b>: {_be._esc_html(err)}</blockquote>"
        return "<blockquote>⚪ <b>Проект (Git)</b>: не настроен (<code>VPNPI_GIT_REPO</code> не задан)</blockquote>"
    mode = str(p.get("mode") or "releases")
    if mode == "branch":
        cur_sha = str(p.get("installed_sha") or "").strip()
        lat_sha = str(p.get("latest_sha") or "").strip()
        cur_lbl = _be._esc_html(cur_sha[:12] if cur_sha else "не определён")
        lat_lbl = _be._esc_html(lat_sha[:12] if lat_sha else "не получен")
        link_lbl = "Коммит"
    else:
        cur_lbl = _be._esc_html(p.get("installed_version") or "не определена")
        lat_lbl = _be._esc_html(p.get("latest_version") or "не получена")
        link_lbl = "О релизе"
    url = str(p.get("url") or "").strip()
    pub = str(p.get("published_at") or "").strip()[:10]
    if status == "update_available":
        block = [f"🆕 <b>Проект (Git)</b>: <code>{cur_lbl}</code> → <code>{lat_lbl}</code>"]
        meta = []
        if pub:
            meta.append(_be._esc_html(pub))
        if url:
            meta.append(f'<a href="{_be._esc_html(url)}">{link_lbl}</a>')
        if meta:
            block.append(" · ".join(meta))
        return "<blockquote>" + _be.N.join(block) + "</blockquote>"
    if status == "up_to_date":
        return f"<blockquote>✅ <b>Проект (Git)</b>: <code>{cur_lbl}</code> (актуальна)</blockquote>"
    err = str(p.get("error") or "").strip()
    err_line = f"{_be.N}{_be._esc_html(err)}" if err else ""
    return f"<blockquote>⚠️ <b>Проект (Git)</b>: <code>{cur_lbl}</code> / <code>{lat_lbl}</code>{err_line}</blockquote>"


def _project_upd_root():
    base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else tempfile.gettempdir()
    return os.path.realpath(base)


def _is_safe_project_stage_dir(path):
    """Проверяет, что каталог — изолированный vpnpi-upd-* внутри _project_upd_root(), не симлинк."""
    if not path or not isinstance(path, str):
        return False
    if os.path.islink(path) or not os.path.isdir(path):
        return False
    rp = os.path.realpath(path)
    root = _be._project_upd_root()
    if os.path.dirname(rp) != root:
        return False
    if not os.path.basename(rp).startswith("vpnpi-upd-"):
        return False
    return True


def _self_update_active():
    """Возвращает True, если юнит vpnpi-self-update активен или занят /run/vpnpi-update.lock."""
    try:
        res = sp.run(
            ["systemctl", "show", "-p", "ActiveState", "--value", _be._SELF_UPDATE_UNIT],
            stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, timeout=3,
        )
        state = (res.stdout or "").strip().lower()
        if res.returncode == 0 and state in ("active", "activating", "deactivating", "reloading"):
            return True
    except Exception:
        pass
    if _be.fcntl is not None and os.access("/run", os.W_OK):
        lock_path = "/run/vpnpi-update.lock"
        fd = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(lock_path, flags)
            try:
                _be.fcntl.flock(fd, _be.fcntl.LOCK_EX | _be.fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            _be.fcntl.flock(fd, _be.fcntl.LOCK_UN)
        except FileNotFoundError:
            return False
        except OSError:
            pass
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return False


def _parse_last_http_code_from_headers(hdr_path):
    try:
        with open(hdr_path, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read(65536)
    except OSError:
        return 0
    code = 0
    for line in txt.splitlines():
        s = line.strip()
        if s.startswith("HTTP/"):
            parts = s.split()
            if len(parts) > 1 and parts[1].isdigit():
                code = int(parts[1])
    return code


def _download_github_tarball(api_url, dest_path, token="", timeout=60):
    """Скачивает GitHub tarball потоково (O_CREAT|O_EXCL 0600) с жёстким лимитом байт и токеном через stdin."""
    try:
        stdin_text = _be._build_github_curl_stdin(token)
    except ValueError as e:
        return False, str(e)
    stdin_bytes = stdin_text.encode("utf-8") if stdin_text else None
    last_err = ""
    hdr_dir = os.path.dirname(os.path.abspath(dest_path)) or _be._project_upd_root()
    for proxy_url in _be._bin_update_proxy_candidates():
        try:
            if os.path.lexists(dest_path):
                os.unlink(dest_path)
        except OSError:
            pass
        hdr_fd = None
        hdr_path = ""
        dst_fd = None
        proc = None
        timer = None
        err_chunks = []
        t_err = None
        timed_out = [False]
        oversized = [False]
        try:
            hdr_fd, hdr_path = tempfile.mkstemp(prefix=".hdr-", dir=hdr_dir)
            os.close(hdr_fd)
            hdr_fd = None
            if hasattr(os, "chmod"):
                os.chmod(hdr_path, 0o600)
            dst_fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            cmd = [
                "curl", "-4sSL",
                "--proto", "=https", "--proto-redir", "=https",
                "--max-time", str(int(timeout)),
                "--max-filesize", str(_be._PROJECT_TARBALL_MAX_BYTES),
                "-H", "Accept: application/vnd.github+json",
                "-A", "sbc-vpn-gateway",
                "-D", hdr_path,
            ]
            if stdin_text:
                cmd.extend(["-K", "-"])
            if proxy_url:
                cmd.extend(["--proxy", proxy_url])
            cmd.append(api_url)
            proc = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)

            def _drain_err():
                try:
                    got = 0
                    while True:
                        chunk = proc.stderr.read(1024)
                        if not chunk:
                            break
                        if got < 4096:
                            take = chunk[:4096 - got]
                            err_chunks.append(take)
                            got += len(take)
                except Exception:
                    pass

            t_err = threading.Thread(target=_drain_err, daemon=True)
            t_err.start()

            def _kill_dl():
                timed_out[0] = True
                try:
                    proc.kill()
                except Exception:
                    pass

            timer = threading.Timer(float(timeout) + 5.0, _kill_dl)
            timer.daemon = True
            timer.start()

            if proc.stdin is not None:
                try:
                    if stdin_bytes:
                        proc.stdin.write(stdin_bytes)
                    proc.stdin.close()
                except OSError:
                    pass

            total = 0
            with os.fdopen(dst_fd, "wb") as out_f:
                dst_fd = None
                if proc.stdout is not None:
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > _be._PROJECT_TARBALL_MAX_BYTES:
                            oversized[0] = True
                            try:
                                proc.kill()
                            except Exception:
                                pass
                            break
                        out_f.write(chunk)
            rc = proc.wait(timeout=5)
        except sp.TimeoutExpired:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            if oversized[0]:
                _be._remove_path_safe(dest_path)
                return False, "Размер архива превышает лимит 15 МБ"
            last_err = "таймаут загрузки архива GitHub"
            continue
        except OSError as e:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
            last_err = _be._redact_project_token(str(e), token) or "ошибка загрузки архива GitHub"
            continue
        finally:
            if timer is not None:
                timer.cancel()
            if dst_fd is not None:
                try:
                    os.close(dst_fd)
                except OSError:
                    pass
            if proc is not None:
                for strm in (proc.stdin, proc.stdout):
                    if strm is not None:
                        try:
                            strm.close()
                        except Exception:
                            pass
            if t_err is not None:
                t_err.join(timeout=1.0)
            if proc is not None and proc.stderr is not None:
                try:
                    proc.stderr.close()
                except Exception:
                    pass
            http_code = _be._parse_last_http_code_from_headers(hdr_path) if hdr_path else 0
            if hdr_path:
                _be._remove_path_safe(hdr_path)

        if oversized[0]:
            _be._remove_path_safe(dest_path)
            return False, "Размер архива превышает лимит 15 МБ"
        if timed_out[0]:
            last_err = "таймаут загрузки архива GitHub"
            continue
        if http_code == 401:
            _be._remove_path_safe(dest_path)
            return False, "Ошибка авторизации GitHub API (HTTP 401)"
        if http_code in (403, 429):
            last_err = f"Лимит или запрет запросов GitHub API (HTTP {http_code})"
            continue
        if rc != 0:
            err_s = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
            last_err = _be._redact_project_token(err_s, token) or f"curl код {rc}"
            continue
        if http_code == 404:
            _be._remove_path_safe(dest_path)
            return False, "Архив релиза или ветки не найден (HTTP 404)"
        if http_code != 200:
            _be._remove_path_safe(dest_path)
            return False, f"GitHub API вернул HTTP {http_code}"
        try:
            sz = os.path.getsize(dest_path)
            if sz <= 0:
                _be._remove_path_safe(dest_path)
                return False, "Скачанный архив пуст"
            if sz > _be._PROJECT_TARBALL_MAX_BYTES:
                _be._remove_path_safe(dest_path)
                return False, "Размер архива превышает лимит 15 МБ"
            if hasattr(os, "chmod"):
                os.chmod(dest_path, 0o600)
        except OSError as e:
            _be._remove_path_safe(dest_path)
            return False, _be._redact_project_token(str(e), token)
        return True, ""
    _be._remove_path_safe(dest_path)
    return False, last_err or "Не удалось скачать архив из GitHub"


def _remove_path_safe(path):
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.unlink(path)
        elif os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=False)
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _ensure_within_dir(dest_abs, path):
    rp = os.path.realpath(path)
    if os.path.commonpath([dest_abs, rp]) != dest_abs:
        raise ValueError("Обнаружен выход пути за пределы каталога распаковки")


class _BoundedReadStream:
    """Обёртка над потоком GzipFile с жёстким лимитом распакованных байт (защита от gzip-бомбы)."""

    def __init__(self, stream, max_bytes):
        self._stream = stream
        self._max_bytes = int(max_bytes)
        self._total = 0

    def read(self, size=-1):
        data = self._stream.read(size)
        if data:
            self._total += len(data)
            if self._total > self._max_bytes:
                raise ValueError("Распакованный поток gzip превышает допустимый лимит 96 МБ")
        return data


def _cleanup_stale_project_update_artifacts(now_ts=None):
    """Удаляет осиротевшие каталоги vpnpi-upd-* и логи vpnpi-self-update-log.* старше TTL."""
    if _be._self_update_active():
        return
    now_v = time.time() if now_ts is None else float(now_ts)
    try:
        root = _be._project_upd_root()
        for entry in os.listdir(root):
            if not entry.startswith("vpnpi-upd-"):
                continue
            cand = os.path.join(root, entry)
            if not _be._is_safe_project_stage_dir(cand):
                continue
            try:
                if (now_v - os.path.getmtime(cand)) > _be._PROJECT_PREP_TTL:
                    _be._remove_path_safe(cand)
            except OSError:
                pass
    except OSError:
        pass
    try:
        res_dir = os.path.dirname(_be.PROJECT_RESULT_FILE) or "/run"
        if os.path.isdir(res_dir) and not os.path.islink(res_dir):
            for entry in os.listdir(res_dir):
                if not entry.startswith("vpnpi-self-update-log."):
                    continue
                cand = os.path.join(res_dir, entry)
                if os.path.islink(cand) or not os.path.isfile(cand):
                    continue
                try:
                    if (now_v - os.path.getmtime(cand)) > _be._SELF_UPDATE_LOG_TTL:
                        _be._remove_path_safe(cand)
                except OSError:
                    pass
    except OSError:
        pass


def _extract_single_tar_member(tf, member, dest_abs, state, nofollow):
    """Извлекает одну проверенную запись tarball внутри dest_abs с учётом лимитов."""
    try:
        state["count"] += 1
        if state["count"] > _be._PROJECT_EXTRACT_MAX_MEMBERS:
            raise ValueError("Слишком много файлов в архиве обновления")
        if member.issym() or member.islnk() or member.isdev() or member.ischr() or member.isblk() or member.isfifo():
            raise ValueError("Запрещённый тип файла (symlink/hardlink/device/fifo) в архиве")
        raw_name = member.name or ""
        if "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
            raise ValueError("Небезопасный путь в архиве обновления")
        parts = [p for p in raw_name.split("/") if p not in ("", ".")]
        if not parts:
            return
        if any(p == ".." for p in parts):
            raise ValueError("Обнаружен path traversal (..) в архиве обновления")
        if state["root_prefix"] is None:
            state["root_prefix"] = parts[0]
        elif parts[0] != state["root_prefix"]:
            raise ValueError("Архив содержит несколько корневых каталогов")
        rel_parts = parts[1:]
        if not rel_parts:
            if member.isdir():
                return
            raise ValueError("Неожиданный файл на верхнем уровне архива")

        target = os.path.join(dest_abs, *rel_parts)
        target_norm = os.path.normpath(target)
        if os.path.commonpath([dest_abs, target_norm]) != dest_abs:
            raise ValueError("Выход пути за пределы каталога распаковки")
        parent_dir = os.path.dirname(target_norm)
        if os.path.exists(parent_dir):
            _be._ensure_within_dir(dest_abs, parent_dir)

        if member.isdir():
            os.makedirs(target_norm, mode=0o755, exist_ok=True)
            _be._ensure_within_dir(dest_abs, target_norm)
        elif member.isreg():
            if member.size < 0 or (state["bytes"] + member.size) > _be._PROJECT_EXTRACT_MAX_BYTES:
                raise ValueError("Распакованный архив превышает допустимый размер")
            os.makedirs(parent_dir, mode=0o755, exist_ok=True)
            _be._ensure_within_dir(dest_abs, parent_dir)
            if os.path.islink(target_norm):
                raise ValueError("Запрещена перезапись через симлинк")
            src_f = tf.extractfile(member)
            if src_f is None:
                raise ValueError("Не удалось прочитать файл из архива")
            safe_mode = 0o755 if (member.mode & 0o111) else 0o644
            out_fd = os.open(target_norm, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, safe_mode)
            with src_f, os.fdopen(out_fd, "wb") as out_f:
                while True:
                    chunk = src_f.read(65536)
                    if not chunk:
                        break
                    state["bytes"] += len(chunk)
                    if state["bytes"] > _be._PROJECT_EXTRACT_MAX_BYTES:
                        raise ValueError("Распакованный архив превышает допустимый размер")
                    out_f.write(chunk)
            if hasattr(os, "chmod"):
                os.chmod(target_norm, safe_mode)
        else:
            raise ValueError("Неподдерживаемый тип записи в архиве обновления")
    finally:
        tf.members.clear()


def _safe_extract_github_tarball(tar_path, dest_dir):
    """Потоково и безопасно распаковывает GitHub tarball: без .., абсолютных путей, ссылок и device/fifo."""
    if not os.path.isfile(tar_path) or os.path.islink(tar_path):
        raise ValueError("Архив обновления не найден или является симлинком")
    _be._remove_path_safe(dest_dir)
    os.makedirs(dest_dir, mode=0o700, exist_ok=False)
    dest_abs = os.path.realpath(dest_dir)
    state = {"root_prefix": None, "bytes": 0, "count": 0}
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    with open(tar_path, "rb") as raw_f, gzip.GzipFile(fileobj=raw_f, mode="rb") as gz_f:
        bounded_gz = _be._BoundedReadStream(gz_f, _be._PROJECT_GZIP_MAX_BYTES)
        with tarfile.open(fileobj=bounded_gz, mode="r|") as tf:
            for member in tf:
                _be._extract_single_tar_member(tf, member, dest_abs, state, nofollow)

    update_sh = os.path.join(dest_abs, "update.sh")
    if not os.path.isfile(update_sh) or os.path.islink(update_sh):
        raise ValueError("В архиве обновления отсутствует update.sh")
    _be._ensure_within_dir(dest_abs, update_sh)
    if hasattr(os, "chmod"):
        os.chmod(update_sh, 0o755)
    return update_sh


def _compare_candidate_versions_env(cand_dir):
    """Сравнивает versions.env из подготовленного архива с установленными бинарниками."""
    vf = os.path.join(cand_dir, "versions.env")
    if not os.path.isfile(vf) or os.path.islink(vf):
        return False, ""
    try:
        kv = _be.load_env_file(vf)
    except Exception:
        return False, ""
    diffs = []
    cand_agh = _be._norm_project_ver(kv.get("ADGUARD_VERSION"))
    cur_agh = _be._get_local_agh_version()
    if cand_agh and cur_agh and cand_agh != cur_agh:
        diffs.append(f"AdGuardHome: {cur_agh} -> {cand_agh}")
    elif cand_agh and not cur_agh:
        diffs.append(f"AdGuardHome: {cand_agh}")
    cand_xr = _be._norm_project_ver(kv.get("XRAY_VERSION"))
    cur_xr = _be._get_local_xray_version()
    if cand_xr and cur_xr and cand_xr != cur_xr:
        diffs.append(f"Xray-core: {cur_xr} -> {cand_xr}")
    elif cand_xr and not cur_xr:
        diffs.append(f"Xray-core: {cand_xr}")
    return bool(diffs), "; ".join(diffs)


def _read_candidate_version_file(cand_dir):
    vf = os.path.join(cand_dir, "VERSION")
    if not os.path.isfile(vf) or os.path.islink(vf):
        return ""
    try:
        with open(vf, encoding="utf-8", errors="ignore") as f:
            line = f.readline().strip()
        return _be._norm_project_ver(line) or ""
    except OSError:
        return ""


def _cancel_prepared_project_update_unlocked(stage_dir=None):
    """Удаляет метаданные и изолированный каталог подготовленного обновления (вызывать под _project_prep_lock)."""
    dirs_to_clean = set()
    if stage_dir and _be._is_safe_project_stage_dir(stage_dir):
        dirs_to_clean.add(os.path.realpath(stage_dir))
    if os.path.isfile(_be.PROJECT_PREP_FILE) and not os.path.islink(_be.PROJECT_PREP_FILE):
        try:
            with open(_be.PROJECT_PREP_FILE, encoding="utf-8") as f:
                meta = json.load(f)
            if isinstance(meta, dict):
                cand_stage = str(meta.get("stage_dir") or "").strip()
                if cand_stage and _be._is_safe_project_stage_dir(cand_stage):
                    dirs_to_clean.add(os.path.realpath(cand_stage))
        except (OSError, ValueError):
            pass
    _be._remove_path_safe(_be.PROJECT_PREP_FILE)
    for d in dirs_to_clean:
        _be._remove_path_safe(d)
    return True


def cancel_prepared_project_update():
    """Под _project_prep_lock удаляет подготовленный изолированный каталог и метаданные обновления."""
    if not _be._project_prep_lock.acquire(blocking=False):
        return False
    try:
        if _be._self_update_active():
            return False
        return _be._cancel_prepared_project_update_unlocked()
    finally:
        _be._project_prep_lock.release()


def prepare_project_update():
    """Скачивает релиз/коммит в изолированный каталог 0700, безопасно распаковывает и гоняет update.sh --dry-run."""
    if not _be._project_prep_lock.acquire(blocking=False):
        return {"ok": False, "error": "Подготовка или установка обновления уже выполняется."}
    stage_dir = ""
    try:
        if _be._self_update_active():
            return {"ok": False, "error": "Обновление уже выполняется (vpnpi-self-update / vpnpi-update.lock)."}
        cfg = _be._load_project_update_config()
        if not cfg["configured"]:
            return {"ok": False, "error": cfg["error"] or "Обновление проекта не настроено."}
        upd = _be.check_project_update(force=False)
        if not upd.get("configured") or upd.get("error") or upd.get("status") != "update_available":
            return {"ok": False, "error": upd.get("error") or "Обновление не требуется или недоступно."}
        mode = cfg["mode"]
        if mode == "releases":
            target_ref = _be._validate_project_ref(upd.get("ref") or upd.get("latest_version") or "")
        else:
            raw_sha = str(upd.get("latest_sha") or "").strip()
            target_ref = raw_sha if _be._PROJECT_SHA_RE.fullmatch(raw_sha) else ""
        if not target_ref:
            return {"ok": False, "error": upd.get("error") or "Не удалось определить целевую версию или коммит."}

        _be._cancel_prepared_project_update_unlocked()
        _be._cleanup_stale_project_update_artifacts()
        base_dir = _be._project_upd_root()
        stage_dir = tempfile.mkdtemp(prefix="vpnpi-upd-", dir=base_dir)
        if hasattr(os, "chmod"):
            os.chmod(stage_dir, 0o700)
        tarball_path = os.path.join(stage_dir, "pkg.tar.gz")
        extract_dir = os.path.join(stage_dir, "src")

        repo = cfg["repo"]
        tar_url = f"https://api.github.com/repos/{repo}/tarball/{urllib.parse.quote(target_ref, safe='/')}"
        ok_dl, dl_err = _be._download_github_tarball(tar_url, tarball_path, token=cfg["token"], timeout=60)
        if not ok_dl:
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": dl_err}

        try:
            update_sh = _be._safe_extract_github_tarball(tarball_path, extract_dir)
        except Exception as e:
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"Ошибка распаковки: {_be._redact_project_token(e, cfg['token'])}"}
        _be._remove_path_safe(tarball_path)

        dry_env = {
            "PATH": os.environ.get("PATH") or "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": os.environ.get("HOME") or "/root",
            "LANG": os.environ.get("LANG") or "C.UTF-8",
        }
        try:
            proc = sp.run(
                [update_sh, "--dry-run"],
                cwd=extract_dir,
                stdout=sp.PIPE,
                stderr=sp.STDOUT,
                text=True,
                timeout=60,
                check=False,
                env=dry_env,
            )
            raw_out = _be._redact_project_token(proc.stdout or "", cfg["token"]).strip()
            rc = proc.returncode
        except sp.TimeoutExpired:
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": "Таймаут выполнения update.sh --dry-run"}
        except OSError as e:
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"Ошибка запуска update.sh --dry-run: {_be._redact_project_token(e, cfg['token'])}"}

        preview = raw_out[-_be._PROJECT_PREVIEW_MAX_CHARS:] if len(raw_out) > _be._PROJECT_PREVIEW_MAX_CHARS else raw_out
        if rc != 0:
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_dir)
            stage_dir = ""
            return {"ok": False, "error": f"update.sh --dry-run завершился с кодом {rc}", "preview": preview}

        bins_changed, bins_summary = _be._compare_candidate_versions_env(extract_dir)
        cand_ver = upd.get("latest_version") or _be._read_candidate_version_file(extract_dir) or ""
        cand_sha = str(upd.get("latest_sha") or "").strip()
        meta = {
            "repo": repo,
            "mode": mode,
            "ref": target_ref,
            "version": cand_ver,
            "sha": cand_sha,
            "stage_dir": os.path.realpath(stage_dir),
            "dir": os.path.realpath(extract_dir),
            "tarball": os.path.realpath(tarball_path),
            "bins_changed": bool(bins_changed),
            "bins_summary": bins_summary,
            "prepared_at": int(time.time()),
        }
        _be._atomic_write(
            _be.PROJECT_PREP_FILE,
            json.dumps(meta, ensure_ascii=False, sort_keys=True) + _be.N,
            mode=0o600,
            root_own=True,
        )
        stage_dir = ""
        return {
            "ok": True,
            "preview": preview,
            "dry_run_rc": rc,
            "version": cand_ver,
            "sha": cand_sha,
            "ref": target_ref,
            "bins_changed": bool(bins_changed),
            "bins_summary": bins_summary,
            "prepared_at": meta["prepared_at"],
        }
    finally:
        if stage_dir:
            _be._remove_path_safe(stage_dir)
        _be._project_prep_lock.release()


def _sanitize_install_meta_val(raw, allow_sha=False):
    s = str(raw or "").strip()
    if not s or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s):
        return ""
    if allow_sha:
        return s if _be._PROJECT_SHA_RE.fullmatch(s) else ""
    return _be._validate_project_ref(s)


def _redact_self_update_tail(tail):
    proj_env = _be._load_project_update_env()
    sub_env, secrets = _be._load_log_redact_context(extra_secrets=(
        proj_env.get("VPNPI_GIT_TOKEN", ""),
        os.environ.get("VPNPI_GIT_TOKEN", ""),
        os.environ.get("TG_BOT_TOKEN", ""),
    ))
    return _be._redact_sub_secrets(str(tail or ""), env=sub_env, extra_secrets=secrets)


def _write_self_update_runner(runner_path, content):
    """Атомарно записывает runner-скрипт самообновления с правами 0700 (root:root, O_NOFOLLOW)."""
    if os.path.islink(runner_path):
        raise OSError("Runner path is a symlink")
    dname = os.path.dirname(runner_path) or "."
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = ""
    fd = None
    for _ in range(8):
        cand = os.path.join(dname, f".runner-{os.urandom(6).hex()}.tmp")
        try:
            fd = os.open(cand, flags, 0o700)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if fd is None:
        raise OSError("Failed to allocate unique temporary runner path")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            fd = None
            if hasattr(os, "fchmod"):
                os.fchmod(f.fileno(), 0o700)
            if hasattr(os, "fchown") and hasattr(os, "geteuid") and os.geteuid() == 0:
                os.fchown(f.fileno(), 0, 0)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, runner_path)
        _be._fsync_dir(dname)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path:
            _be._remove_path_safe(tmp_path)
        raise


def apply_prepared_project_update(upgrade_bins=False, expected_prepared_at=None):
    """Запускает подготовленный update.sh отвязанно через systemd-run с сохранением итога в /run."""
    if not _be._project_prep_lock.acquire(blocking=False):
        return {"ok": False, "error": "Подготовка или установка обновления уже выполняется."}
    try:
        if _be._self_update_active():
            return {"ok": False, "error": "Самообновление уже выполняется (vpnpi-self-update / vpnpi-update.lock)."}
        if not os.path.isfile(_be.PROJECT_PREP_FILE) or os.path.islink(_be.PROJECT_PREP_FILE):
            return {"ok": False, "error": "Нет подготовленного обновления. Сначала нажмите «Подготовить обновление»."}
        try:
            with open(_be.PROJECT_PREP_FILE, encoding="utf-8") as f:
                raw_meta = f.read()
            meta = json.loads(raw_meta)
        except (OSError, ValueError):
            _be._cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Метаданные подготовленного обновления повреждены."}
        if not isinstance(meta, dict):
            _be._cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Некорректный формат метаданных обновления."}

        prepared_at = int(meta.get("prepared_at") or 0)
        if prepared_at <= 0 or (time.time() - prepared_at) > _be._PROJECT_PREP_TTL:
            _be._cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Подготовленный пакет устарел (TTL 15 мин). Подготовьте обновление заново."}
        if expected_prepared_at is not None:
            try:
                exp_ts = int(expected_prepared_at)
            except (TypeError, ValueError):
                return {"ok": False, "error": "Некорректный идентификатор подготовленного обновления."}
            if exp_ts != prepared_at:
                return {"ok": False, "error": "Пакет обновления изменился или кнопка устарела — подготовьте заново."}

        stage_dir = str(meta.get("stage_dir") or "").strip()
        if not _be._is_safe_project_stage_dir(stage_dir):
            _be._cancel_prepared_project_update_unlocked()
            return {"ok": False, "error": "Каталог подготовленного обновления отсутствует или некорректен."}
        stage_real = os.path.realpath(stage_dir)
        meta_dir = os.path.realpath(str(meta.get("dir") or ""))
        if not meta_dir or os.path.commonpath([stage_real, meta_dir]) != stage_real or not os.path.isdir(meta_dir):
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_real)
            return {"ok": False, "error": "Каталог исходников обновления отсутствует или некорректен."}
        update_sh = os.path.join(meta_dir, "update.sh")
        if not os.path.isfile(update_sh) or os.path.islink(update_sh):
            _be._cancel_prepared_project_update_unlocked(stage_dir=stage_real)
            return {"ok": False, "error": "В подготовленном каталоге отсутствует update.sh."}

        systemd_run = shutil.which("systemd-run")
        if not systemd_run:
            return {"ok": False, "error": "systemd-run недоступен на этой системе."}

        mode = str(meta.get("mode") or "").strip().lower()
        ver = _be._sanitize_install_meta_val(meta.get("version"))
        if mode == "releases" and len(ver) > 1 and ver[0] in ("v", "V") and ver[1].isdigit():
            ver = ver[1:]
        sha = _be._sanitize_install_meta_val(meta.get("sha"), allow_sha=True)
        ref = _be._sanitize_install_meta_val(meta.get("ref"))
        upd_flag = "1" if upgrade_bins else "0"
        runner_path = os.path.join(stage_real, "vpnpi-self-update-runner.sh")

        # Важно: не передавать скрипт инлайном в systemd-run (/bin/bash -c ...),
        # т.к. systemd сам раскрывает $VAR / ${VAR} в ExecStart до запуска bash.
        runner_script = (
            '#!/bin/bash\n'
            'set +e\n'
            'RUNNER_PATH="$1"; STAGE_DIR="$2"; UPD_DIR="$3"; RES_FILE="$4"; VER="$5"; SHA="$6"; UPB="$7"\n'
            'LOG_FILE=""\n'
            'trap \'rm -f -- "$RUNNER_PATH" ${LOG_FILE:+"$LOG_FILE"}; rm -rf -- "$STAGE_DIR"\' EXIT\n'
            'RES_DIR=$(dirname -- "$RES_FILE")\n'
            'LOG_FILE=$(mktemp "${RES_DIR}/vpnpi-self-update-log.XXXXXX")\n'
            'ARGS=(--yes)\n'
            'if [ "$UPB" = "1" ]; then ARGS=(--yes --upgrade-bins); fi\n'
            'if [ -n "$LOG_FILE" ]; then\n'
            '  (cd -- "$UPD_DIR" && ./update.sh "${ARGS[@]}") >"$LOG_FILE" 2>&1\n'
            'else\n'
            '  (cd -- "$UPD_DIR" && ./update.sh "${ARGS[@]}") >/dev/null 2>&1\n'
            'fi\n'
            'RC=$?\n'
            'python3 - "$RES_FILE" "$RC" "$VER" "$SHA" "$UPB" "$LOG_FILE" <<\'PY\'\n'
            'import json, os, re, sys, tempfile, time\n'
            'res_file, rc_s, ver, sha, upb, log_file = sys.argv[1:7]\n'
            'try:\n'
            '    rolled_back = False\n'
            '    if log_file:\n'
            '        with open(log_file, "rb") as f:\n'
            '            prev = b""\n'
            '            while True:\n'
            '                ch = f.read(65536)\n'
            '                if not ch:\n'
            '                    break\n'
            '                if b"Rollback finished" in (prev + ch):\n'
            '                    rolled_back = True\n'
            '                prev = ch[-32:]\n'
            '            f.seek(0, os.SEEK_END)\n'
            '            size = f.tell()\n'
            '            f.seek(max(0, size - 8192))\n'
            '            tail = f.read().decode("utf-8", errors="replace")[-2400:]\n'
            '    else:\n'
            '        tail = ""\n'
            'except OSError:\n'
            '    rolled_back = False\n'
            '    tail = ""\n'
            'secrets = []\n'
            'for p in ("/etc/tg-bot.env", "/etc/default/tg-bot", "/etc/default/ai-sub", "/etc/default/pi-dash"):\n'
            '    if not os.path.isfile(p):\n'
            '        continue\n'
            '    try:\n'
            '        with open(p, "r", encoding="utf-8", errors="replace") as ef:\n'
            '            for ln in ef:\n'
            '                s = ln.strip()\n'
            '                if not s or s.startswith("#") or "=" not in s:\n'
            '                    continue\n'
            '                k, v = s.split("=", 1)\n'
            '                k = k.strip()\n'
            '                if k.startswith("export "):\n'
            '                    k = k[7:].strip()\n'
            '                v = v.strip().strip("\\"\'")\n'
            '                if v and (k in ("VPNPI_GIT_TOKEN", "TG_BOT_TOKEN", "DASH_PIN") or k.startswith("AI_SUB_")):\n'
            '                    secrets.append(v)\n'
            '    except OSError:\n'
            '        pass\n'
            'for k in ("VPNPI_GIT_TOKEN", "TG_BOT_TOKEN", "DASH_PIN"):\n'
            '    v = os.environ.get(k, "").strip()\n'
            '    if v:\n'
            '        secrets.append(v)\n'
            'for sec in secrets:\n'
            '    if len(sec) >= 6:\n'
            '        tail = tail.replace(sec, "***")\n'
            '    elif len(sec) >= 4:\n'
            '        tail = re.sub(r"(?<![0-9A-Za-z])" + re.escape(sec) + r"(?![0-9A-Za-z])", "***", tail)\n'
            'tail = re.sub(r"/bot\\d+(?::|%3[aA])[A-Za-z0-9_-]{10,}", "/bot***", tail)\n'
            'tail = re.sub(r"(?i)((?:PrivateKey|PresharedKey)\\s*=\\s*)(\\S+)", r"\\1<secret>", tail)\n'
            'tail = re.sub(r"(?:https?|vless|trojan|ss|ssr|vmess|hysteria2|hy2)://[^\\s\'\\"<>]+", "<url>", tail, flags=re.I)\n'
            'tail = re.sub(r"\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b", "<uuid>", tail)\n'
            'rc = int(rc_s)\n'
            'payload = {\n'
            '    "ok": rc == 0,\n'
            '    "rc": rc,\n'
            '    "rolled_back": bool(rolled_back),\n'
            '    "version": ver,\n'
            '    "sha": sha,\n'
            '    "upgrade_bins": upb == "1",\n'
            '    "output_tail": tail,\n'
            '    "finished_at": int(time.time()),\n'
            '}\n'
            'd = os.path.dirname(res_file) or "/run"\n'
            'fd, tmp = tempfile.mkstemp(prefix=".selfupd-", dir=d)\n'
            'try:\n'
            '    with os.fdopen(fd, "w", encoding="utf-8") as out:\n'
            '        out.write(json.dumps(payload, ensure_ascii=False) + "\\n")\n'
            '    os.chmod(tmp, 0o600)\n'
            '    os.replace(tmp, res_file)\n'
            'except Exception:\n'
            '    try:\n'
            '        os.unlink(tmp)\n'
            '    except OSError:\n'
            '        pass\n'
            '    raise\n'
            'PY\n'
            'rm -f -- "$RUNNER_PATH" "$LOG_FILE"\n'
            'rm -rf -- "$STAGE_DIR"\n'
        )
        cmd = [
            systemd_run,
            f"--unit={_be._SELF_UPDATE_UNIT}",
            "--collect",
            "--no-block",
            f"--setenv=VPNPI_INSTALL_SHA={sha}",
            f"--setenv=VPNPI_INSTALL_REF={ref}",
            f"--setenv=VPNPI_INSTALL_VERSION={ver}",
            *(["--setenv=VPNPI_META_WARN_EMPTY_SHA=0"] if mode == "releases" else []),
            "--",
            "/bin/bash",
            runner_path,
            runner_path,
            stage_real,
            meta_dir,
            _be.PROJECT_RESULT_FILE,
            ver,
            sha,
            upd_flag,
        ]
        if any("$" in arg for arg in cmd):
            return {"ok": False, "error": "Недопустимый символ '$' в аргументах запуска systemd-run."}
        try:
            _be._write_self_update_runner(runner_path, runner_script)
        except OSError as e:
            _be._remove_path_safe(runner_path)
            return {"ok": False, "error": f"Не удалось записать runner-скрипт обновления: {e}"}
        # Атомарно забираем PROJECT_PREP_FILE до запуска systemd-run (и восстанавливаем при ошибке старта)
        _be._remove_path_safe(_be.PROJECT_PREP_FILE)
        try:
            proc = sp.run(cmd, stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=15, check=False)
        except (OSError, sp.TimeoutExpired) as e:
            _be._remove_path_safe(runner_path)
            try:
                _be._atomic_write(_be.PROJECT_PREP_FILE, raw_meta, mode=0o600, root_own=True)
            except OSError:
                pass
            return {"ok": False, "error": f"Не удалось запустить systemd-run: {e}"}
        if proc.returncode != 0:
            _be._remove_path_safe(runner_path)
            try:
                _be._atomic_write(_be.PROJECT_PREP_FILE, raw_meta, mode=0o600, root_own=True)
            except OSError:
                pass
            err_msg = (proc.stderr or proc.stdout or "").strip()[:300]
            if "already loaded" in err_msg.lower() or "exists" in err_msg.lower():
                return {"ok": False, "error": "Самообновление уже выполняется (юнит vpnpi-self-update активен)."}
            return {"ok": False, "error": f"Ошибка systemd-run (код {proc.returncode}): {err_msg}"}
        return {
            "ok": True,
            "unit": _be._SELF_UPDATE_UNIT,
            "version": ver,
            "sha": sha,
            "upgrade_bins": bool(upgrade_bins),
        }
    finally:
        _be._project_prep_lock.release()


def pop_self_update_result():
    """Атомарно забирает и удаляет итог самообновления, возвращая готовый HTML-отчёт или None."""
    _be._cleanup_stale_project_update_artifacts()
    if not os.path.isfile(_be.PROJECT_RESULT_FILE) or os.path.islink(_be.PROJECT_RESULT_FILE):
        return None
    claim_path = f"{_be.PROJECT_RESULT_FILE}.{os.getpid()}.{threading.get_ident()}.claim"
    try:
        os.replace(_be.PROJECT_RESULT_FILE, claim_path)
    except OSError:
        return None
    try:
        with open(claim_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    finally:
        try:
            os.unlink(claim_path)
        except OSError:
            pass
    if not isinstance(data, dict):
        return None
    ok = bool(data.get("ok"))
    rc = int(data.get("rc") if isinstance(data.get("rc"), int) else (0 if ok else 1))
    ver = str(data.get("version") or "").strip()
    sha = str(data.get("sha") or "").strip()
    upb = bool(data.get("upgrade_bins"))
    tail = _be._redact_self_update_tail(str(data.get("output_tail") or "").strip())
    if len(tail) > 1800:
        tail = tail[-1800:]

    target_parts = []
    if ver:
        target_parts.append(ver)
    if sha:
        target_parts.append(sha[:12])
    target_lbl = " / ".join(target_parts) if target_parts else "проект"
    mode_lbl = "код + бинарники" if upb else "код"

    if ok:
        lines = [
            "<b>✅ Проект обновлён</b>",
            f"<blockquote>Цель: <code>{_be._esc_html(target_lbl)}</code> ({_be._esc_html(mode_lbl)})</blockquote>",
        ]
    else:
        raw_rb = data.get("rolled_back")
        if isinstance(raw_rb, bool):
            rolled_back = raw_rb
        else:
            rolled_back = "Rollback finished" in str(data.get("output_tail") or "")
        err_hdr = (
            "<b>❌ Обновление не удалось — сработал автооткат</b>"
            if rolled_back else
            "<b>❌ Обновление не удалось — ошибка до применения изменений (система не тронута)</b>"
        )
        lines = [
            err_hdr,
            f"<blockquote>Цель: <code>{_be._esc_html(target_lbl)}</code> ({_be._esc_html(mode_lbl)}) · код <code>{rc}</code></blockquote>",
        ]
    if tail:
        lines.append(f"<pre>{_be._esc_html(tail)}</pre>")
    return _be.N.join(lines)
