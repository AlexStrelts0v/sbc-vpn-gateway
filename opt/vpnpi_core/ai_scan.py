"""Xray batch validation, node/fast/TG scanners, candidate installation, subscription updates, and AI watchdogs."""

import concurrent.futures
import copy
import json
import os
import subprocess as sp
import sys
import time

import bot_ext as _be

def ai_check(msg):
    """Раз в 15 минут проверяет активность xray-ai и перезапускает службу при падении."""
    now = time.monotonic()
    if _be.t_ai and (now - _be.t_ai < 900):
        return
    _be.t_ai = now
    need_alert = False
    with _be.ai_node_file_lock():
        try:
            sp.run(["ipset", "create", "ai_ips", "hash:net", "maxelem", "10000", "-exist"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
        except (sp.TimeoutExpired, OSError) as e:
            sys.stderr.write(f"[ai_check] Ошибка ipset create ai_ips: {e}\n")
        if not _be.ai_service_active():
            sys.stderr.write("[ai_check] xray-ai.service не запущена! Перезапуск...\n")
            try:
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except (sp.TimeoutExpired, OSError) as e:
                sys.stderr.write(f"[ai_check] Ошибка перезапуска xray-ai: {e}\n")
            time.sleep(2)
            if not _be.ai_service_active() and (now - _be._ai_alert_ts >= 1800):
                _be._ai_alert_ts = now
                need_alert = True
    if need_alert:
        msg(f"{chr(0x26a0)} Авто-сторож: служба xray-ai не запущена!")


def _filter_valid_xray_batch(batch_items):
    """Проверяет пачку outbounds через xray run -test под _ai_probe_lock; при ошибке отсеивает битые бинарным поиском O(log N)."""
    if not batch_items:
        return []

    def _test_list(sub_items):
        obs = [_be._sanitize_outbound(item["node"]["outbound"], tag=f"t{i}") for i, item in enumerate(sub_items)]
        cfg = {
            "log": {"loglevel": "none", "access": "none"},
            "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": 19999, "protocol": "socks", "settings": {"auth": "noauth"}}],
            "outbounds": obs,
            "routing": {"domainStrategy": "AsIs", "rules": [{"type": "field", "inboundTag": ["in0"], "outboundTag": "t0"}]},
        }
        ok, _ = _be._validate_xray_cfg_text(json.dumps(cfg, ensure_ascii=False))
        return ok

    def _collect(sub_items):
        if not sub_items:
            return []
        if _test_list(sub_items):
            return list(sub_items)
        if len(sub_items) == 1:
            return []
        mid = len(sub_items) // 2
        return _collect(sub_items[:mid]) + _collect(sub_items[mid:])

    with _be._ai_probe_lock:
        prev = getattr(_be._probe_lock_tls, "held", False)
        _be._probe_lock_tls.held = True
        try:
            return _collect(batch_items)
        finally:
            _be._probe_lock_tls.held = prev


def _select_tg_candidates(tg_pool, limit=2, avoid_hosts=None):
    """Выбирает до limit живых TG-узлов: строго безлимитные с разными хостами, иначе фолбэк на лимитные."""
    if not tg_pool:
        return []
    unlimited = [c for c in tg_pool if not c.get("limited")]
    source = unlimited if unlimited else [c for c in tg_pool if c.get("limited")]
    ordered = sorted(source, key=lambda c: int(c.get("tg_ms") or 99999))
    avoid = {str(h).strip().lower() for h in (avoid_hosts or ()) if str(h).strip()}
    chosen = []
    seen_hosts = set()
    for pass_avoid in (True, False):
        for cand in ordered:
            if len(chosen) >= limit:
                break
            host = str(cand.get("address") or "").strip().lower()
            if not host:
                vs = _be._read_vless_settings(cand.get("outbound"))
                host = str(vs.get("address") or "").strip().lower()
            if host and host in seen_hosts:
                continue
            if pass_avoid and host and host in avoid:
                continue
            if host:
                seen_hosts.add(host)
            entry = dict(cand)
            entry["tag"] = _be.TG_NODE_TAGS[len(chosen)]
            chosen.append(entry)
        if len(chosen) >= limit or not avoid:
            break
    return chosen


def _cand_host(item_or_cand):
    """Извлекает адрес хоста (address) узла в нижнем регистре."""
    if not isinstance(item_or_cand, dict):
        return ""
    node = item_or_cand.get("node") if isinstance(item_or_cand.get("node"), dict) else item_or_cand
    host = str(node.get("address") or "").strip().lower()
    if not host:
        vs = _be._read_vless_settings(node.get("outbound"))
        host = str(vs.get("address") or "").strip().lower()
    return host


def _collect_scan_candidates():
    """Загружает подписки, фильтрует страны, дедуплицирует узлы и сохраняет отпечаток."""
    env = _be.load_env_file(_be.AI_SUB_ENV)
    jobs = _be._collect_all_sub_jobs(env)
    if not jobs:
        return False, {"err": "Подписки не настроены. Задай URL командой «подписка ...» или «подписка доп ...»."}

    all_valid_nodes = []
    fetch_errors = []
    dedup = {}
    total_valid = 0
    skipped_country = 0

    if len(jobs) > 1:
        fetched = []
        for j in jobs:
            fetched.append(_be._fetch_sub_nodes(j["url"], env))
    else:
        fetched = [_be._fetch_sub_nodes(j["url"], env) for j in jobs]

    for job, (ok_f, valid_nodes, note) in zip(jobs, fetched):
        if not ok_f:
            fetch_errors.append(f"{job['src_label']}: {note}")
            continue
        all_valid_nodes.extend(valid_nodes)
        total_valid += len(valid_nodes)
        for node in valid_nodes:
            rem = (node.get("remark") or "").strip()
            if _be._SUB_BAD_COUNTRY_RE.search(rem):
                skipped_country += 1
                continue
            k = _be._node_endpoint_key(node)
            if k not in dedup:
                dedup[k] = {
                    "node": node,
                    "src_label": job["src_label"],
                    "sub_key": job["primary_key"],
                }
            else:
                prev_lbl = dedup[k]["src_label"]
                if job["src_label"] not in prev_lbl.split(", "):
                    dedup[k]["src_label"] = f"{prev_lbl}, {job['src_label']}"

    if not all_valid_nodes:
        err = "; ".join(fetch_errors) or "Не удалось загрузить ни одну подписку"
        return False, {"err": err}

    if not fetch_errors:
        fp_hash, fp_cnt = _be._compute_sub_fingerprint(all_valid_nodes)
        with _be._ai_sub_file_lock():
            _be._save_sub_fingerprint_if_changed(fp_hash, fp_cnt)

    candidates = list(dedup.values())
    if not candidates:
        return False, {"err": f"После фильтра стран из {total_valid} записей не осталось кандидатов."}

    return True, {
        "candidates": candidates,
        "total_valid": total_valid,
        "skipped_country": skipped_country,
        "fetch_errors": fetch_errors,
    }


def _curl_speed_probe(url=_be._FAST_SPEED_URL, proxy_url=None, max_time=_be._FAST_SPEED_MAX_SEC):
    """Потоковый замер скорости загрузки через curl (-o /dev/null) без буферизации в Python."""
    cmd = [
        "curl", "-4", "-sSL", "-o", "/dev/null",
        "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "3",
        "--max-time", str(max_time),
        "-A", _be._PROBE_UA,
        "-w", "%{http_code} %{speed_download} %{time_starttransfer}",
    ]
    if proxy_url:
        cmd.extend(["--proxy", proxy_url])
    cmd.append(url)
    try:
        res = sp.run(cmd, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True, errors="replace", timeout=max_time + 3)
        raw = (res.stdout or "").strip().split()
    except Exception:
        return 0.0, "000", 0
    if not raw:
        return 0.0, "000", 0
    code = raw[0] if raw[0].isdigit() else "000"
    bps = 0.0
    ttfb_ms = 0
    if len(raw) >= 2:
        try:
            bps = float(raw[1])
        except ValueError:
            bps = 0.0
    if len(raw) >= 3:
        try:
            ttfb_ms = round(float(raw[2]) * 1000)
        except ValueError:
            ttfb_ms = 0
    # Код 28 (max-time reached) нормален для потокового теста, если HTTP 200 и байты качались
    if code != "200" or bps <= 0.0:
        return 0.0, code, ttfb_ms
    return round(bps * 8.0 / 1e6, 2), code, ttfb_ms


def _select_best_fast_candidate(tested):
    """Выбирает лучший узел fast: not limited -> no-YT-ads (>=15 Мбит/с или >=60% лидера, <350 мс) -> макс. скорость."""
    valid = [c for c in (tested or []) if float(c.get("mbps") or 0.0) > 0.1]
    if not valid:
        return None
    unlim = [c for c in valid if not c.get("limited")]
    pool = unlim if unlim else valid
    max_mbps = max(float(c.get("mbps") or 0.0) for c in pool)
    no_ads_ok = [
        c for c in pool
        if c.get("no_yt_ads")
        and 0 < int(c.get("ms") or 0) < _be._FAST_NO_ADS_MAX_MS
        and (
            float(c.get("mbps") or 0.0) >= _be._FAST_NO_ADS_MIN_MBPS
            or float(c.get("mbps") or 0.0) >= _be._FAST_NO_ADS_RATIO * max_mbps
        )
    ]
    chosen_pool = no_ads_ok if no_ads_ok else pool
    return max(chosen_pool, key=lambda c: (float(c.get("mbps") or 0.0), -int(c.get("ms") or 99999)))


def _probe_fast_outbound_alive_unlocked(timeout=4):
    """Проверяет живой ли текущий outbound fast через временный xray (при уже взятом _ai_probe_lock)."""
    if not os.path.exists(_be.XRAY_CFG):
        return False
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return False
    fast_ob = next((ob for ob in cfg.get("outbounds", []) if isinstance(ob, dict) and ob.get("tag") == _be.FAST_NODE_TAG), None)
    if not fast_ob:
        return False
    _be.cleanup_stale_probe_files(min_age_sec=300)
    proc = None
    tmp_cfg = None
    try:
        proc, tmp_cfg, node_ports = _be._start_temp_xray([_be._sanitize_outbound(fast_ob, tag=_be.FAST_NODE_TAG)], gomemlimit=_be.get_xray_temp_gomemlimit())
        if proc.poll() is not None or not node_ports:
            return False
        proxy_url = f"socks5h://127.0.0.1:{node_ports[0][1]}"
        cf_code, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=proxy_url, timeout=timeout)
        return cf_code in ("200", "204")
    except (ValueError, RecursionError, OSError):
        return False
    finally:
        _be._stop_temp_xray(proc, tmp_cfg)


def _probe_fast_outbound_alive(timeout=4):
    """Проверяет живой ли текущий outbound fast через временный xray."""
    with _be._ai_probe_lock:
        return _be._probe_fast_outbound_alive_unlocked(timeout=timeout)


def ai_fast_needs_refresh(retries=2, retry_delay=5.0, sleep_fn=time.sleep):
    """Возвращает True, если слот fast отсутствует, лимитный или не отвечает после retries проб."""
    if not os.path.exists(_be.XRAY_CFG):
        return False
    exists = _be.ai_fast_exists()
    if exists is None:
        return False
    if not exists:
        return True
    if _be.ai_fast_is_limited():
        return True
    attempts = max(1, int(retries))
    for i in range(attempts):
        if _be._probe_fast_outbound_alive(timeout=4):
            return False
        if i + 1 < attempts and retry_delay and retry_delay > 0:
            sleep_fn(retry_delay)
    return True


def _probe_outbound_tag_temp_unlocked(tag, timeout=5):
    """Проверяет конкретный outbound (fast/best) через временный xray (при уже взятом _ai_probe_lock)."""
    if not os.path.exists(_be.XRAY_CFG):
        return False
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return False
    ob = next(
        (
            o for o in cfg.get("outbounds", [])
            if isinstance(o, dict) and o.get("tag") == tag and o.get("protocol") not in ("blackhole", "freedom")
        ),
        None,
    )
    if ob is None:
        return False
    _be.cleanup_stale_probe_files(min_age_sec=300)
    proc = None
    tmp_cfg = None
    try:
        proc, tmp_cfg, node_ports = _be._start_temp_xray([_be._sanitize_outbound(ob, tag=tag)], gomemlimit=_be.get_xray_temp_gomemlimit())
        if proc.poll() is not None or not node_ports:
            return False
        _, port = node_ports[0]
        cf_code, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=f"socks5h://127.0.0.1:{port}", timeout=timeout)
        return cf_code in ("200", "204")
    except Exception:
        return False
    finally:
        _be._stop_temp_xray(proc, tmp_cfg)


def _probe_outbound_tag_temp(tag, timeout=5):
    """Проверяет конкретный outbound (fast/best) через временный xray под _ai_probe_lock."""
    with _be._ai_probe_lock:
        return _be._probe_outbound_tag_temp_unlocked(tag, timeout=timeout)


def xray_all_candidate_ready(timeout=5, non_blocking_probe=False):
    """Проверяет, есть ли живой Xray-узел (fast, с откатом на best) для безопасного авто-failover (без TOCTOU)."""
    if non_blocking_probe:
        with _be._try_ai_probe_file_lock() as got_lock:
            if not got_lock:
                if _be.ai_service_active():
                    if _be.ai_fast_exists():
                        cf_fast, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=_be.AI_FAST_SOCKS, timeout=timeout)
                        if cf_fast in ("200", "204"):
                            return True
                    if _be.ai_best_exists():
                        cf_best, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=_be.AI_SOCKS, timeout=timeout)
                        if cf_best in ("200", "204"):
                            return True
                return False
            if _be.ai_fast_exists() and _be._probe_fast_outbound_alive_unlocked(timeout=timeout):
                return True
            if _be.ai_best_exists():
                if _be.ai_service_active():
                    cf_code, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=_be.AI_SOCKS, timeout=timeout)
                    if cf_code in ("200", "204"):
                        return True
                else:
                    return _be._probe_outbound_tag_temp_unlocked("best", timeout=timeout)
            return False
    if _be.ai_fast_exists() and _be._probe_fast_outbound_alive(timeout=timeout):
        return True
    if _be.ai_best_exists():
        if _be.ai_service_active():
            cf_code, _, _ = _be._curl_head_probe("https://cp.cloudflare.com/generate_204", proxy_url=_be.AI_SOCKS, timeout=timeout)
            if cf_code in ("200", "204"):
                return True
        else:
            return _be._probe_outbound_tag_temp("best", timeout=timeout)
    return False


def _install_fast_outbound(chosen):
    """Атомарно записывает outbound fast в config.json и метаданные в ai-fast-meta.json."""
    fast_ob = _be._sanitize_outbound(chosen["outbound"], tag=_be.FAST_NODE_TAG)
    meta = {
        "remark": str(chosen.get("remark") or "fast").strip(),
        "country": str(chosen.get("country") or ""),
        "sub_key": str(chosen.get("sub_key") or "").strip(),
        "src_label": str(chosen.get("src_label") or "").strip(),
        "transport": str(chosen.get("transport") or "").strip(),
        "limited": bool(chosen.get("limited")),
        "no_yt_ads": bool(chosen.get("no_yt_ads")),
        "ms": int(chosen.get("ms") or 0),
        "mbps": round(float(chosen.get("mbps") or 0.0), 2),
        "updated_at": int(time.time()),
    }
    with _be.ai_node_file_lock():
        if not os.path.exists(_be.XRAY_CFG):
            return False, f"Не найден {_be.XRAY_CFG}"
        try:
            with open(_be.XRAY_CFG, encoding="utf-8") as f:
                old_text = f.read()
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {_be.XRAY_CFG}: {e}"
        new_cfg = copy.deepcopy(cfg)
        outbounds = list(new_cfg.get("outbounds", []))
        new_outbounds = []
        replaced = False
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == _be.FAST_NODE_TAG:
                new_outbounds.append(fast_ob)
                replaced = True
            else:
                new_outbounds.append(ob)
        if not replaced:
            ins_idx = next((i for i, ob in enumerate(new_outbounds) if isinstance(ob, dict) and ob.get("tag") == "wg-direct"), len(new_outbounds))
            new_outbounds.insert(ins_idx, fast_ob)
        new_cfg["outbounds"] = new_outbounds
        _be._ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + _be.N
        ok_app, err_app = _be._apply_xray_cfg_unlocked(old_text, new_text)
        if not ok_app:
            return False, err_app
        try:
            _be._atomic_write(_be.AI_FAST_META_FILE, json.dumps(meta, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
        except Exception as meta_e:
            try:
                _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except Exception as rb_e:
                sys.stderr.write(f"[install_fast] Ошибка отката config.json при сбое meta: {rb_e}\n")
            return False, f"Сбой записи метаданных fast (выполнен откат): {_be._redact_sub_secrets(meta_e)}"
    return True, meta


def ai_scan_fast_node(progress_cb=None, stage1_timeout=3, speed_timeout=_be._FAST_SPEED_MAX_SEC, batch_size=12, top_n=5, connect_timeout=2, max_workers=6):
    """Двухэтапный подбор быстрого безлимитного узла fast (RTT+YT -> потоковый тест скорости)."""
    if not _be._ai_scan_lock.acquire(blocking=False):
        return False, {"busy": True, "err": "Сканирование узлов уже выполняется, подождите..."}
    t0 = time.monotonic()
    try:
        with _be._ai_probe_lock:
            _be.cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _be._collect_scan_candidates()
        if not ok_c:
            return False, col

        all_cands = col["candidates"]
        unlimited = [it for it in all_cands if not _be.is_limited_node((it.get("node") or {}).get("remark") or "")]
        # Жёсткий приоритет безлимитных: лимитные берём только если безлимитных 0
        pool_cands = unlimited if unlimited else all_cands
        used_limited_fallback = not bool(unlimited)

        total = len(pool_cands)
        tested = 0
        stage1_ok = []
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(6, int(max_workers)))

        def _rank_key(cand):
            gpt_score = 2 if cand["chatgpt_ok"] else (1 if cand.get("chatgpt_status") == "cf" else 0)
            score = gpt_score + (1 if cand["claude_ok"] else 0)
            return (bool(cand.get("limited")), 0 if cand.get("google_ok") else 1, -score, int(cand.get("ms") or 99999))

        for start in range(0, total, batch_size):
            raw_batch = pool_cands[start:start + batch_size]
            valid_batch = _be._filter_valid_xray_batch(raw_batch)
            if not valid_batch:
                tested += len(raw_batch)
                if progress_cb:
                    progress_cb("stage1", tested, total, len(stage1_ok))
                continue

            batch_obs = []
            meta_by_tag = {}
            for idx, item in enumerate(valid_batch):
                tag = f"f{start + idx}"
                batch_obs.append(_be._sanitize_outbound(item["node"]["outbound"], tag=tag))
                meta_by_tag[tag] = item

            with _be._ai_probe_lock:
                proc, tmp_cfg, node_ports = _be._start_temp_xray(batch_obs, gomemlimit=_be.get_xray_temp_gomemlimit())
                try:
                    if proc.poll() is None:
                        def _stage1_one(np_item):
                            t, p = np_item
                            proxy_url = f"socks5h://127.0.0.1:{p}"
                            cf_code, _, cf_ms = _be._curl_head_probe(
                                "https://cp.cloudflare.com/generate_204",
                                proxy_url=proxy_url,
                                timeout=stage1_timeout,
                                connect_timeout=connect_timeout,
                            )
                            if cf_code not in ("200", "204"):
                                return t, False, 0
                            yt_code, _, yt_ms = _be._curl_head_probe(
                                "https://www.youtube.com/generate_204",
                                proxy_url=proxy_url,
                                timeout=stage1_timeout,
                                connect_timeout=connect_timeout,
                            )
                            if yt_code not in ("200", "204", "301", "302"):
                                return t, False, 0
                            rtt = round((cf_ms + yt_ms) / 2) if (cf_ms and yt_ms) else (yt_ms or cf_ms)
                            return t, True, rtt

                        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                            for t, ok1, rtt in pool.map(_stage1_one, node_ports):
                                if not ok1:
                                    continue
                                item = meta_by_tag[t]
                                node = item["node"]
                                rem = (node.get("remark") or "VLESS node").strip()
                                stage1_ok.append({
                                    "remark": rem,
                                    "country": _be._detect_node_country_code(rem),
                                    "no_yt_ads": _be._is_no_yt_ads_country(rem),
                                    "limited": _be.is_limited_node(rem),
                                    "sub_key": item["sub_key"],
                                    "src_label": item["src_label"],
                                    "transport": _be._node_transport_label(node),
                                    "ms": int(rtt or 0),
                                    "outbound": _be._sanitize_outbound(node["outbound"]),
                                })
                finally:
                    _be._stop_temp_xray(proc, tmp_cfg)

            tested += len(raw_batch)
            if progress_cb:
                progress_cb("stage1", tested, total, len(stage1_ok))

        if not stage1_ok:
            return False, {"err": "На этапе 1 ни один кандидат не прошёл проверку Cloudflare + YouTube."}

        stage1_ok.sort(key=lambda c: (bool(c.get("limited")), int(c.get("ms") or 99999)))
        shortlist = list(stage1_ok[:max(1, int(top_n))])
        seen_keys = {c["remark"] + "|" + c.get("sub_key", "") for c in shortlist}
        no_ads_extra = [
            c for c in stage1_ok
            if c.get("no_yt_ads") and (c["remark"] + "|" + c.get("sub_key", "")) not in seen_keys
        ][:2]
        shortlist.extend(no_ads_extra)

        speed_obs = [_be._sanitize_outbound(c["outbound"], tag=f"sp{i}") for i, c in enumerate(shortlist)]
        speed_results = []
        with _be._ai_probe_lock:
            proc, tmp_cfg, node_ports = _be._start_temp_xray(speed_obs, gomemlimit=_be.get_xray_temp_gomemlimit())
            try:
                if proc.poll() is None:
                    for idx, (_, port) in enumerate(node_ports):
                        cand = dict(shortlist[idx])
                        proxy_url = f"socks5h://127.0.0.1:{port}"
                        mbps, sp_code, _ = _be._curl_speed_probe(
                            _be._FAST_SPEED_URL,
                            proxy_url=proxy_url,
                            max_time=speed_timeout,
                        )
                        cand["mbps"] = mbps
                        cand["speed_code"] = sp_code
                        speed_results.append(cand)
                        if progress_cb:
                            progress_cb("stage2", idx + 1, len(node_ports), len([x for x in speed_results if x["mbps"] > 0]))
            finally:
                _be._stop_temp_xray(proc, tmp_cfg)

        chosen = _be._select_best_fast_candidate(speed_results)
        if not chosen:
            return False, {"err": "Замер скорости не прошёл ни на одном из лучших кандидатов."}

        ok_inst, meta_or_err = _be._install_fast_outbound(chosen)
        if not ok_inst:
            return False, {"err": f"Не удалось установить слот fast: {meta_or_err}"}

        return True, {
            "chosen": meta_or_err,
            "tested_stage1": total,
            "passed_stage1": len(stage1_ok),
            "tested_stage2": len(speed_results),
            "used_limited_fallback": used_limited_fallback,
            "elapsed": round(time.monotonic() - t0, 1),
            "shortlist": [
                {k: v for k, v in c.items() if k != "outbound"}
                for c in sorted(speed_results, key=lambda x: (-float(x.get("mbps") or 0.0), int(x.get("ms") or 99999)))
            ],
        }
    finally:
        _be._ai_scan_lock.release()


def ai_scan_nodes(progress_cb=None, timeout=4, batch_size=12, connect_timeout=2, max_workers=6):
    """Сканирует уникальные валидные узлы подписок и сохраняет топ-5 ИИ (clean + partial fallback) и до 2 TG-кандидатов в /run."""
    if not _be._ai_scan_lock.acquire(blocking=False):
        return False, {"busy": True, "err": "Сканирование узлов уже выполняется, подождите..."}
    try:
        with _be._ai_probe_lock:
            _be.cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _be._collect_scan_candidates()
        if not ok_c:
            return False, col

        candidates = col["candidates"]
        total_valid = col["total_valid"]
        skipped_country = col["skipped_country"]
        fetch_errors = col["fetch_errors"]

        total = len(candidates)
        tested = 0
        ai_pool = []
        clean_count = 0
        partial_count = 0
        tg_pool = []
        alt_only_count = 0
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(6, int(max_workers)))
        timeout = max(1, int(timeout))
        tg_timeout = min(4, timeout)

        def _rank_key(cand):
            gpt_score = 2 if cand["chatgpt_ok"] else (1 if cand.get("chatgpt_status") == "cf" else 0)
            score = gpt_score + (1 if cand["claude_ok"] else 0)
            return (bool(cand.get("limited")), 0 if cand.get("google_ok") else 1, -score, int(cand.get("ms") or 99999))

        for start in range(0, total, batch_size):
            raw_batch = candidates[start:start + batch_size]
            valid_batch = _be._filter_valid_xray_batch(raw_batch)
            if not valid_batch:
                tested += len(raw_batch)
                if progress_cb:
                    progress_cb(tested, total, len(ai_pool))
                continue

            batch_obs = []
            meta_by_tag = {}
            for idx, item in enumerate(valid_batch):
                tag = f"s{start + idx}"
                batch_obs.append(_be._sanitize_outbound(item["node"]["outbound"], tag=tag))
                meta_by_tag[tag] = item

            with _be._ai_probe_lock:
                proc, tmp_cfg, node_ports = _be._start_temp_xray(batch_obs, gomemlimit=_be.get_xray_temp_gomemlimit())
                try:
                    if proc.poll() is None:
                        def _scan_one(np_item):
                            t, p = np_item
                            proxy_url = f"socks5h://127.0.0.1:{p}"
                            q = _be.probe_node_quality(
                                proxy_url=proxy_url,
                                timeout=timeout,
                                attempts=1,
                                check_chatgpt=True,
                                check_claude=True,
                                connect_timeout=connect_timeout,
                                fail_fast=True,
                            )
                            tg_res = {"ok": False, "code": "000", "ms": 0}
                            if q.get("reach_count", 0) > 0:
                                tg_code, _, tg_ms = _be._curl_head_probe(
                                    "https://api.telegram.org/",
                                    proxy_url=proxy_url,
                                    timeout=tg_timeout,
                                    connect_timeout=connect_timeout,
                                )
                                tg_res = {
                                    "ok": _be._is_tg_probe_code_ok(tg_code),
                                    "code": tg_code,
                                    "ms": tg_ms,
                                }
                            return t, q, tg_res

                        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                            for t, q, tg_res in pool.map(_scan_one, node_ports):
                                item = meta_by_tag[t]
                                node = item["node"]
                                rem = (node.get("remark") or "VLESS node").strip()
                                limited = _be.is_limited_node(rem)
                                clean_ob = _be._sanitize_outbound(node["outbound"])
                                is_clean = bool(q.get("google_ok"))
                                gem_ok = bool(q.get("gem_ok", q.get("gem_code") == "200"))
                                gpt_ok = bool(q.get("chatgpt_ok"))
                                cl_ok = bool(q.get("claude_ok"))
                                is_partial = (not is_clean) and (not q.get("google_captcha")) and gem_ok and (gpt_ok or cl_ok)
                                if is_clean or is_partial:
                                    if is_clean:
                                        clean_count += 1
                                    else:
                                        partial_count += 1
                                    ai_pool.append({
                                        "remark": rem,
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _be._node_transport_label(node),
                                        "limited": limited,
                                        "google_ok": is_clean,
                                        "ai_tier": "clean" if is_clean else "partial",
                                        "gem_ok": gem_ok,
                                        "chatgpt_ok": gpt_ok,
                                        "chatgpt_status": q.get("chatgpt_status", ""),
                                        "claude_ok": cl_ok,
                                        "claude_status": q.get("claude_status", ""),
                                        "ms": q["ms"],
                                        "outbound": clean_ob,
                                    })
                                elif gpt_ok or cl_ok:
                                    alt_only_count += 1
                                if tg_res.get("ok"):
                                    tg_pool.append({
                                        "remark": rem,
                                        "address": str(node.get("address") or "").strip(),
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _be._node_transport_label(node),
                                        "limited": limited,
                                        "tg_ms": tg_res["ms"],
                                        "tg_code": tg_res["code"],
                                        "outbound": clean_ob,
                                    })
                finally:
                    _be._stop_temp_xray(proc, tmp_cfg)

            tested += len(raw_batch)
            if len(ai_pool) > 20:
                ai_pool.sort(key=_rank_key)
                del ai_pool[20:]
            if len(tg_pool) > 10:
                tg_pool.sort(key=lambda c: (bool(c.get("limited")), int(c.get("tg_ms") or 99999)))
                del tg_pool[10:]
            if progress_cb:
                progress_cb(tested, total, len(ai_pool))

        ai_pool.sort(key=_rank_key)
        top5 = []
        for idx, cand in enumerate(ai_pool[:5], 1):
            entry = dict(cand)
            entry["idx"] = idx
            top5.append(entry)

        tg_selected = _be._select_tg_candidates(tg_pool, limit=len(_be.TG_NODE_TAGS))
        payload = {"ts": int(time.time()), "candidates": top5, "tg_candidates": tg_selected}
        _be._atomic_write(_be.AI_SCAN_CANDIDATES_FILE, json.dumps(payload, ensure_ascii=False) + _be.N, mode=0o600, root_own=True)
        return True, {
            "ts": payload["ts"],
            "total_valid": total_valid,
            "skipped_country": skipped_country,
            "unique_tested": total,
            "clean_total": clean_count,
            "partial_total": partial_count,
            "top": [{k: v for k, v in c.items() if k != "outbound"} for c in top5],
            "tg_candidates": [{k: v for k, v in c.items() if k not in ("outbound", "address")} for c in tg_selected],
            "_top_full": top5,
            "_tg_candidates_full": tg_selected,
            "alt_only_count": alt_only_count,
            "fetch_errors": fetch_errors,
        }
    finally:
        _be._ai_scan_lock.release()


def _tg_transport_tier(item):
    """Возвращает приоритет транспорта для TG-скана: 0=tcp/reality, 1=не-gRPC reality, 2=прочие не-gRPC, 3=gRPC."""
    ss = ((item.get("node") or {}).get("outbound") or {}).get("streamSettings") or {}
    sec = str(ss.get("security") or "none").lower()
    net = str(ss.get("network") or "tcp").lower()
    if net == "grpc":
        return 3
    if sec == "reality" and net == "tcp":
        return 0
    if sec == "reality":
        return 1
    return 2


def _sort_tg_fast_candidates(cands):
    """Сортирует кандидатов: tcp/reality -> не-gRPC reality -> прочие не-gRPC -> gRPC, с чередованием источников."""
    buckets = {0: {}, 1: {}, 2: {}, 3: {}}
    for item in cands:
        tier = _be._tg_transport_tier(item)
        src = str(item.get("sub_key") or item.get("src_label") or "").strip()
        buckets[tier].setdefault(src, []).append(item)
    ordered = []
    for tier in (0, 1, 2, 3):
        by_src = buckets[tier]
        if not by_src:
            continue
        queues = list(by_src.values())
        while any(queues):
            for q in queues:
                if q:
                    ordered.append(q.pop(0))
    return ordered


def ai_scan_tg_fast(progress_cb=None, timeout=3, batch_size=12, target_tags=None, avoid_hosts=None, connect_timeout=2, max_workers=8):
    """Быстро ищет живые TG-узлы (только HEAD api.telegram.org) и устанавливает их в target_tags (по умолчанию tg1/tg2)."""
    t0 = time.monotonic()
    need_tags = [t for t in (target_tags or _be.TG_NODE_TAGS) if t in _be.TG_NODE_TAGS]
    if not need_tags:
        need_tags = list(_be.TG_NODE_TAGS)
    avoid_set = {str(h).strip().lower() for h in (avoid_hosts or ()) if str(h).strip()}
    is_partial = len(need_tags) < len(_be.TG_NODE_TAGS)
    if not _be._ai_scan_lock.acquire(blocking=False):
        return False, "Сканирование узлов уже выполняется, подождите...", [], 0.0
    try:
        with _be._ai_probe_lock:
            _be.cleanup_stale_probe_files(min_age_sec=300)
        ok_c, col = _be._collect_scan_candidates()
        if not ok_c:
            return False, col.get("err", "Ошибка загрузки подписок"), [], round(time.monotonic() - t0, 1)

        candidates = col["candidates"]
        fetch_errors = col["fetch_errors"]
        batch_size = max(1, min(16, int(batch_size)))
        max_workers = max(1, min(8, int(max_workers)))
        timeout = max(1, int(timeout))

        unlimited_cands = []
        limited_cands = []
        for item in candidates:
            node = item["node"]
            rem = (node.get("remark") or "VLESS node").strip()
            if _be.is_limited_node(rem):
                limited_cands.append(item)
            else:
                unlimited_cands.append(item)

        unlimited_cands = _be._sort_tg_fast_candidates(unlimited_cands)
        limited_cands = _be._sort_tg_fast_candidates(limited_cands)

        def _scan_phase(phase_cands):
            pool_res = []
            fast_count = 0
            fast_hosts = set()
            alt_fast_found = False
            phase_total = len(phase_cands)
            tested = 0
            for start in range(0, phase_total, batch_size):
                raw_batch = phase_cands[start:start + batch_size]
                valid_batch = _be._filter_valid_xray_batch(raw_batch)
                if not valid_batch:
                    tested += len(raw_batch)
                    if progress_cb:
                        progress_cb(tested, phase_total, len(pool_res))
                    continue

                batch_obs = []
                meta_by_tag = {}
                for idx, item in enumerate(valid_batch):
                    tag = f"tgf{start + idx}"
                    batch_obs.append(_be._sanitize_outbound(item["node"]["outbound"], tag=tag))
                    meta_by_tag[tag] = item

                with _be._ai_probe_lock:
                    proc, tmp_cfg, node_ports = _be._start_temp_xray(batch_obs, gomemlimit=_be.get_xray_temp_gomemlimit())
                    try:
                        if proc.poll() is None:
                            def _probe_tg_one(np_item):
                                t, p = np_item
                                ok_tg, code, ms = _be._probe_tg_head(
                                    f"socks5h://127.0.0.1:{p}",
                                    timeout=timeout,
                                    connect_timeout=connect_timeout,
                                )
                                return t, ok_tg, code, ms

                            with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(node_ports))) as pool:
                                for t, ok_tg, code, ms in pool.map(_probe_tg_one, node_ports):
                                    if not ok_tg:
                                        continue
                                    item = meta_by_tag[t]
                                    node = item["node"]
                                    rem = (node.get("remark") or "VLESS node").strip()
                                    addr = _be._cand_host(item)
                                    pool_res.append({
                                        "remark": rem,
                                        "address": str(node.get("address") or addr).strip(),
                                        "sub_key": item["sub_key"],
                                        "src_label": item["src_label"],
                                        "transport": _be._node_transport_label(node),
                                        "limited": _be.is_limited_node(rem),
                                        "tg_ms": ms,
                                        "tg_code": code,
                                        "outbound": _be._sanitize_outbound(node["outbound"]),
                                    })
                                    if int(ms) <= _be.TG_FAST_MS:
                                        fast_count += 1
                                        if addr:
                                            fast_hosts.add(addr)
                                            if addr not in avoid_set:
                                                alt_fast_found = True
                    finally:
                        _be._stop_temp_xray(proc, tmp_cfg)

                tested += len(raw_batch)
                if len(pool_res) > 10:
                    pool_res.sort(key=lambda c: (bool(c.get("limited")), int(c.get("tg_ms") or 99999)))
                    del pool_res[10:]
                if progress_cb:
                    progress_cb(tested, phase_total, len(pool_res))
                if is_partial:
                    if fast_count >= 2 or (avoid_set and alt_fast_found):
                        break
                elif fast_count >= 3 and len(fast_hosts) >= 2:
                    break
            return pool_res

        # Фаза 1: безлимитные узлы с ранним выходом при >=3 быстрых (<=700 мс) на >=2 разных хостах
        tg_pool = _scan_phase(unlimited_cands)
        # Фаза 2 (фолбэк): только если Фаза 1 не нашла ни одного живого узла
        if not tg_pool and limited_cands:
            tg_pool = _scan_phase(limited_cands)

        tg_selected = _be._select_tg_candidates(tg_pool, limit=len(need_tags), avoid_hosts=avoid_set)
        if not tg_selected:
            elapsed = round(time.monotonic() - t0, 1)
            err_extra = f" (ошибки подписок: {'; '.join(fetch_errors[:2])})" if fetch_errors else ""
            return False, f"Рабочие узлы для Telegram не найдены{err_extra}.", [], elapsed

        for i, item in enumerate(tg_selected):
            item["tag"] = need_tags[i]
        ok_inst, inst_msg = (
            _be.ai_install_tg_candidates(tg_selected, target_tags=need_tags)
            if is_partial
            else _be.ai_install_tg_candidates(tg_selected)
        )
        elapsed = round(time.monotonic() - t0, 1)
        if not ok_inst:
            return False, inst_msg, [], elapsed

        installed_list = [
            {
                "tag": c.get("tag", need_tags[i]),
                "remark": str(c.get("remark") or "").strip(),
                "tg_ms": int(c.get("tg_ms") or 0),
                "limited": bool(c.get("limited")),
                "src_label": str(c.get("src_label") or "").strip(),
                "transport": str(c.get("transport") or "").strip(),
            }
            for i, c in enumerate(tg_selected)
        ]
        parts = [
            f"{it['tag']}: {it['remark']}{' ⚠️ лимит' if it['limited'] else ''} (~{it['tg_ms']} мс)"
            for it in installed_list
        ]
        summary_text = f"TG-пул обновлён за {elapsed:.1f} с: " + ", ".join(parts)
        return True, summary_text, installed_list, elapsed
    finally:
        _be._ai_scan_lock.release()


def ai_load_scan_payload():
    """Загружает сохранённые ИИ и TG-кандидаты из /run/ai-scan-candidates.json с проверкой TTL 30 мин."""
    if not os.path.exists(_be.AI_SCAN_CANDIDATES_FILE):
        return False, {}, "Список кандидатов не найден. Нажмите «🔎 Найти ИИ»."
    try:
        with open(_be.AI_SCAN_CANDIDATES_FILE, encoding="utf-8") as f:
            data = json.load(f)
        ts = int(data.get("ts") or 0)
        if not ts or (time.time() - ts > _be._AI_SCAN_TTL):
            return False, {}, "Список кандидатов устарел (>30 мин). Нажмите «🔎 Найти ИИ» заново."
        cands = data.get("candidates") or []
        tg_cands = data.get("tg_candidates") or []
        ok = bool(cands or tg_cands)
        return ok, {"ts": ts, "candidates": cands, "tg_candidates": tg_cands}, ("" if ok else "Список кандидатов пуст.")
    except Exception as e:
        return False, {}, f"Ошибка чтения кандидатов: {e}"


def _apply_tg_outbounds_to_cfg(cfg, tg_candidates, target_tags=None):
    """Заменяет tg1/tg2 (или только указанные target_tags) и удаляет устаревший tg3 в outbounds Xray."""
    slots = [t for t in (target_tags or _be.TG_NODE_TAGS) if t in _be.TG_NODE_TAGS]
    if not slots:
        slots = list(_be.TG_NODE_TAGS)
    items = [c for c in (tg_candidates or [])[:len(slots)] if isinstance(c, dict) and isinstance(c.get("outbound"), dict)]
    if not items:
        return False
    is_partial = len(slots) < len(_be.TG_NODE_TAGS)
    by_new_tag = {slots[i]: _be._sanitize_outbound(c["outbound"], tag=slots[i]) for i, c in enumerate(items)}
    old_obs = list(cfg.get("outbounds") or [])
    if is_partial:
        new_obs = []
        replaced_tags = set()
        inserted_missing = False
        for ob in old_obs:
            tag = ob.get("tag") if isinstance(ob, dict) else None
            if tag == "tg3":
                continue
            if tag in by_new_tag:
                new_obs.append(by_new_tag[tag])
                replaced_tags.add(tag)
                continue
            if not inserted_missing and tag in ("wg-direct", "block"):
                for t in slots:
                    if t in by_new_tag and t not in replaced_tags and not any(isinstance(o, dict) and o.get("tag") == t for o in old_obs):
                        new_obs.append(by_new_tag[t])
                        replaced_tags.add(t)
                inserted_missing = True
            new_obs.append(ob)
        for t in slots:
            if t in by_new_tag and t not in replaced_tags:
                new_obs.append(by_new_tag[t])
        cfg["outbounds"] = new_obs
        return True

    tg_obs = [by_new_tag[t] for t in slots if t in by_new_tag]
    drop_tags = set(_be.TG_NODE_TAGS) | {"tg3"}
    new_obs = []
    inserted = False
    for ob in old_obs:
        tag = ob.get("tag") if isinstance(ob, dict) else None
        if tag in drop_tags:
            if not inserted:
                new_obs.extend(tg_obs)
                inserted = True
            continue
        if not inserted and tag in ("wg-direct", "block"):
            new_obs.extend(tg_obs)
            inserted = True
        new_obs.append(ob)
    if not inserted:
        new_obs.extend(tg_obs)
    cfg["outbounds"] = new_obs
    return True


def ai_install_tg_candidates(tg_candidates, target_tags=None):
    """Устанавливает 1–2 TG-узла в слоты tg1/tg2 (либо только target_tags), сохраняет ai-tg-meta.json и перезапускает xray-ai."""
    slots = [t for t in (target_tags or _be.TG_NODE_TAGS) if t in _be.TG_NODE_TAGS]
    if not slots:
        slots = list(_be.TG_NODE_TAGS)
    is_partial = len(slots) < len(_be.TG_NODE_TAGS)
    valid_cands = [c for c in (tg_candidates or [])[:len(slots)] if isinstance(c, dict) and isinstance(c.get("outbound"), dict)]
    if not valid_cands:
        return False, "Не найдено рабочих TG-кандидатов для установки."

    with _be.ai_node_file_lock():
        if is_partial:
            existing_meta = _be.ai_tg_meta()
            tg_meta_payload = {"updated_at": int(time.time())}
            for t in _be.TG_NODE_TAGS:
                if t in existing_meta:
                    tg_meta_payload[t] = dict(existing_meta[t])
            for slot_tag, item in zip(slots, valid_cands):
                rem = str(item.get("remark") or slot_tag).strip()
                lim = item["limited"] if isinstance(item.get("limited"), bool) else _be.is_limited_node(rem)
                tg_meta_payload[slot_tag] = {
                    "remark": rem,
                    "sub_key": str(item.get("sub_key") or "").strip(),
                    "src_label": str(item.get("src_label") or "").strip(),
                    "transport": str(item.get("transport") or "").strip(),
                    "limited": bool(lim),
                }
        else:
            tg_meta_payload = _be._build_tg_meta_payload(valid_cands)
        if not os.path.exists(_be.XRAY_CFG):
            return False, f"Не найден {_be.XRAY_CFG}"
        try:
            with open(_be.XRAY_CFG, encoding="utf-8") as f:
                old_text = f.read()
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {_be.XRAY_CFG}: {e}"

        new_cfg = copy.deepcopy(cfg)
        _be._apply_tg_outbounds_to_cfg(new_cfg, valid_cands, target_tags=slots if is_partial else None)
        _be._ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + _be.N

        ok_app, err_app = _be._apply_xray_cfg_unlocked(old_text, new_text)
        if not ok_app:
            return False, f"Сбой обновления TG-узлов: {err_app}"

        try:
            _be._atomic_write(_be.AI_TG_META_FILE, json.dumps(tg_meta_payload, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
        except Exception as meta_e:
            try:
                _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
            except Exception as rb_e:
                sys.stderr.write(f"[ai_install_tg] Ошибка отката config.json при сбое meta: {rb_e}\n")
            return False, f"Сбой записи метаданных TG (выполнен откат): {_be._redact_sub_secrets(meta_e)}"
        names = [tg_meta_payload[t]["remark"] for t in _be.TG_NODE_TAGS if t in tg_meta_payload]
        any_lim = any(tg_meta_payload[t].get("limited") for t in _be.TG_NODE_TAGS if t in tg_meta_payload)
        lim_s = " (⚠️ лимит)" if any_lim else ""
        return True, f"TG-пул обновлён: {', '.join(names)}{lim_s}"


def ai_install_tg_from_scan():
    """Устанавливает подобранный TG-пул из последнего скана (/run/ai-scan-candidates.json)."""
    ok_p, payload, err_p = _be.ai_load_scan_payload()
    if not ok_p:
        return False, err_p
    tg_cands = payload.get("tg_candidates") or []
    if not tg_cands:
        return False, "В последнем скане нет рабочих TG-кандидатов."
    return _be.ai_install_tg_candidates(tg_cands)


def _ai_install_best_candidate_entry(chosen, tg_cands=None):
    """Устанавливает переданный dict кандидата в слот best (и опциональные tg1/tg2) без перечитывания кэша."""
    if not isinstance(chosen, dict) or not isinstance(chosen.get("outbound"), dict):
        return False, "Некорректный кандидат для установки."
    best_ob = _be._sanitize_outbound(chosen["outbound"], tag="best")
    best_rem = str(chosen.get("remark") or "Найденный").strip()
    best_lim = bool(chosen["limited"]) if isinstance(chosen.get("limited"), bool) else _be.is_limited_node(best_rem)
    meta = {
        "remark": best_rem,
        "sub_key": str(chosen.get("sub_key") or "").strip(),
        "src_label": str(chosen.get("src_label") or "").strip(),
        "transport": str(chosen.get("transport") or "").strip(),
        "limited": best_lim,
        "updated_at": int(time.time()),
    }
    tg_valid = [
        c for c in (tg_cands or [])[:len(_be.TG_NODE_TAGS)]
        if isinstance(c, dict) and isinstance(c.get("outbound"), dict)
    ]
    tg_meta_payload = _be._build_tg_meta_payload(tg_valid) if tg_valid else None

    with _be.ai_node_file_lock():
        if not os.path.exists(_be.XRAY_CFG):
            return False, f"Не найден {_be.XRAY_CFG}"
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            old_text = f.read()
        old_meta = None
        if os.path.exists(_be.AI_BEST_META_FILE):
            try:
                with open(_be.AI_BEST_META_FILE, encoding="utf-8") as mf:
                    old_meta = mf.read()
            except Exception:
                old_meta = None
        old_tg_meta = None
        if os.path.exists(_be.AI_TG_META_FILE):
            try:
                with open(_be.AI_TG_META_FILE, encoding="utf-8") as tmf:
                    old_tg_meta = tmf.read()
            except Exception:
                old_tg_meta = None
        try:
            cfg = json.loads(old_text)
        except Exception as e:
            return False, f"Ошибка чтения {_be.XRAY_CFG}: {e}"

        outbounds = list(cfg.get("outbounds", []))
        new_outbounds = []
        replaced = False
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == "best":
                new_outbounds.append(best_ob)
                replaced = True
            else:
                new_outbounds.append(ob)
        if not replaced:
            new_outbounds.insert(0, best_ob)
        new_cfg = dict(cfg)
        new_cfg["outbounds"] = new_outbounds
        if tg_valid:
            _be._apply_tg_outbounds_to_cfg(new_cfg, tg_valid)
        _be._ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode="best")
        new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + _be.N

        # Валидируем ДО захвата agh.lock / vpn-route.lock и не дублируем xray run -test
        ok_v, err_v = _be._validate_xray_cfg_text(new_text)
        if not ok_v:
            return False, f"Ошибка проверки xray: {err_v}"

        with _be.agh_file_lock():
            with _be.vpn_route_file_lock():
                _be._atomic_write(_be.XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
                _be._atomic_write(_be.XRAY_CFG, new_text, mode=0o600, root_own=True)

                prev_preserve_bak = getattr(_be._xray_all_tls, "preserve_bak", False)
                prev_validated_text = getattr(_be._xray_all_tls, "validated_text", None)
                _be._xray_all_tls.preserve_bak = True
                _be._xray_all_tls.validated_text = new_text
                try:
                    ok_sw, info_sw = _be._ai_set_mode_unlocked("best")
                finally:
                    _be._xray_all_tls.preserve_bak = prev_preserve_bak
                    _be._xray_all_tls.validated_text = prev_validated_text
                if not ok_sw:
                    _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
                    try:
                        sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
                    except (sp.TimeoutExpired, OSError) as rb_e:
                        sys.stderr.write(f"[ai_install_best] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
                    return False, f"Сбой активации best (выполнен откат): {info_sw}"
                _be._atomic_write(_be.AI_BEST_META_FILE, json.dumps(meta, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
                if tg_meta_payload is not None:
                    try:
                        _be._atomic_write(_be.AI_TG_META_FILE, json.dumps(tg_meta_payload, ensure_ascii=False, indent=2) + _be.N, mode=0o644, root_own=True)
                    except Exception as meta_e:
                        try:
                            if old_meta is not None:
                                _be._atomic_write(_be.AI_BEST_META_FILE, old_meta, mode=0o644, root_own=True)
                            elif os.path.exists(_be.AI_BEST_META_FILE):
                                os.unlink(_be.AI_BEST_META_FILE)
                        except OSError:
                            pass
                        try:
                            if old_tg_meta is not None:
                                _be._atomic_write(_be.AI_TG_META_FILE, old_tg_meta, mode=0o644, root_own=True)
                        except OSError:
                            pass
                        try:
                            _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
                            sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
                        except Exception as rb_e:
                            sys.stderr.write(f"[ai_install_best] Ошибка отката config.json при сбое tg-meta: {rb_e}\n")
                        return False, f"Сбой записи метаданных TG (выполнен откат): {_be._redact_sub_secrets(meta_e)}"
                lim_note = " (⚠️ лимит)" if best_lim else ""
                tg_note = ""
                if tg_meta_payload is not None:
                    tg_names = [tg_meta_payload[t]["remark"] for t in _be.TG_NODE_TAGS if t in tg_meta_payload]
                    tg_lim = " (⚠️ лимит)" if any(tg_meta_payload[t].get("limited") for t in _be.TG_NODE_TAGS if t in tg_meta_payload) else ""
                    tg_note = f"{_be.N}✈️ TG-пул: {', '.join(tg_names)}{tg_lim}"
                return True, f"Установлен и активирован: {meta['remark']}{lim_note}{tg_note}{_be.N}{info_sw}"


def ai_install_best_candidate(idx):
    """Записывает выбранный узел #idx в слот best (и свежие tg1/tg2 при наличии), сохраняет метаданные и включает best."""
    ok_p, payload, err_p = _be.ai_load_scan_payload()
    if not ok_p:
        return False, err_p
    cands = payload.get("candidates") or []
    if not cands:
        return False, "Список ИИ-кандидатов пуст. Нажмите «🔎 Найти ИИ»."
    try:
        idx_num = int(idx)
    except (TypeError, ValueError):
        return False, "Некорректный номер кандидата."
    chosen = next((c for c in cands if int(c.get("idx") or 0) == idx_num), None)
    if not chosen or not isinstance(chosen.get("outbound"), dict):
        return False, f"Кандидат #{idx_num} не найден."
    return _be._ai_install_best_candidate_entry(chosen, tg_cands=payload.get("tg_candidates") or [])


def _find_node_by_meta(parsed_by_key, meta):
    """Ищет актуальный сервер строго по сохранённому remark (сначала в исходной подписке)."""
    rem = str((meta or {}).get("remark") or "").strip()
    if not rem:
        return None
    rem_low = rem.lower()
    sub_key = str((meta or {}).get("sub_key") or "").strip()

    search_lists = []
    if sub_key and sub_key in parsed_by_key:
        search_lists.append(parsed_by_key[sub_key])
    for k, nodes in parsed_by_key.items():
        if k != sub_key:
            search_lists.append(nodes)

    for nodes in search_lists:
        for item in nodes:
            if (item.get("remark") or "").strip() == rem:
                return item
        for item in nodes:
            if (item.get("remark") or "").strip().lower() == rem_low:
                return item
    return None


def ai_sub_update():
    """Проверяет подписки Xray (основные и доп.), обновляет best и tg1/tg2 строго по remark из метаданных."""
    with _be._ai_sub_run_lock:
        env = {}
        try:
            with _be._ai_sub_file_lock():
                env = _be.load_env_file(_be.AI_SUB_ENV)
                sources = _be._ai_sub_sources(env)
                extras = _be._ai_sub_extra_entries(env)
                if not sources and not extras:
                    msg_txt = "Подписка не настроена. Задай URL: подписка https://... или подписка доп https://..."
                    _be._save_ai_sub_status(False, False, msg_txt)
                    return False, False, msg_txt
                all_jobs = _be._collect_all_sub_jobs(env)
        except Exception as exc:
            err_txt = _be._redact_sub_secrets(f"Ошибка подготовки обновления подписок: {exc}", env)
            with _be._ai_sub_file_lock():
                _be._save_ai_sub_status(False, False, err_txt)
            return False, False, err_txt

        try:
            return _be._ai_sub_update_inner(env, all_jobs)
        except Exception as exc:
            err_txt = _be._redact_sub_secrets(f"Внутренняя ошибка обновления подписок: {exc}", env)
            with _be._ai_sub_file_lock():
                _be._save_ai_sub_status(False, False, err_txt)
            return False, False, err_txt


def _ai_sub_update_inner(env, all_jobs):
    parsed_by_url = {}
    parsed_by_key = {}
    all_valid_nodes = []
    fetch_errors = []
    for job in all_jobs:
        u = job["url"]
        ok_f, valid_nodes, note = _be._fetch_sub_nodes(u, env)
        if not ok_f:
            clean_note = _be._redact_sub_secrets(note, env)[:140]
            fetch_errors.append(f"{_be._format_sub_job_label(job)}: {clean_note}")
            continue
        parsed_by_url[u] = valid_nodes
        all_valid_nodes.extend(valid_nodes)
        for sk in job["sub_keys"]:
            parsed_by_key[sk] = valid_nodes

    if not parsed_by_url:
        err = _be._redact_sub_secrets("; ".join(fetch_errors) or "Не удалось загрузить ни одну подписку", env)
        with _be._ai_sub_file_lock():
            _be._save_ai_sub_status(False, False, err)
        return False, False, err

    if not fetch_errors:
        fp_hash, fp_cnt = _be._compute_sub_fingerprint(all_valid_nodes)
        with _be._ai_sub_file_lock():
            _be._save_sub_fingerprint_if_changed(fp_hash, fp_cnt)

    res_tuple = None
    with _be.ai_node_file_lock():
        try:
            with open(_be.XRAY_CFG, encoding="utf-8") as f:
                cfg = json.load(f)
        except Exception as e:
            res_tuple = (False, False, _be._redact_sub_secrets(f"Ошибка чтения {_be.XRAY_CFG}: {e}", env))

        if res_tuple is None:
            outbounds = cfg.get("outbounds", [])
            cur_by_tag = {ob.get("tag"): ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")}
            selected = {}

            if "best" in cur_by_tag:
                best_item = _be._find_node_by_meta(parsed_by_key, _be.ai_best_meta())
                if best_item:
                    selected["best"] = (best_item.get("remark") or "best", _be._sanitize_outbound(best_item["outbound"], tag="best"))

            if _be.FAST_NODE_TAG in cur_by_tag:
                fast_item = _be._find_node_by_meta(parsed_by_key, _be.ai_fast_meta())
                if fast_item:
                    selected[_be.FAST_NODE_TAG] = (
                        fast_item.get("remark") or _be.FAST_NODE_TAG,
                        _be._sanitize_outbound(fast_item["outbound"], tag=_be.FAST_NODE_TAG),
                    )

            tg_meta_map = _be.ai_tg_meta()
            for tg_tag in _be.TG_NODE_TAGS:
                if tg_tag in cur_by_tag and tg_tag in tg_meta_map:
                    tg_item = _be._find_node_by_meta(parsed_by_key, tg_meta_map[tg_tag])
                    if tg_item:
                        selected[tg_tag] = (
                            tg_item.get("remark") or tg_tag,
                            _be._sanitize_outbound(tg_item["outbound"], tag=tg_tag),
                        )

            changed_tags = []
            new_outbounds = []
            seen_tags = set()
            for ob in outbounds:
                tag = ob.get("tag") if isinstance(ob, dict) else None
                if tag in selected:
                    seen_tags.add(tag)
                    _, new_ob = selected[tag]
                    if _be._outbound_cmp_key(ob) != _be._outbound_cmp_key(new_ob):
                        changed_tags.append(tag)
                    new_outbounds.append(new_ob)
                else:
                    new_outbounds.append(ob)
            for tag, (_, new_ob) in selected.items():
                if tag not in seen_tags:
                    changed_tags.append(tag)
                    new_outbounds.insert(0, new_ob)

            new_cfg = copy.deepcopy(cfg)
            new_cfg["outbounds"] = new_outbounds
            had_legacy_vnext = any(
                isinstance(ob, dict)
                and str(ob.get("protocol") or "").strip().lower() == "vless"
                and isinstance(ob.get("settings"), dict)
                and isinstance(ob["settings"].get("vnext"), list)
                for ob in outbounds
            )
            migrated_vnext = _be.migrate_xray_vnext_to_flat(new_cfg) or had_legacy_vnext
            if not selected and not migrated_vnext:
                if fetch_errors:
                    res_tuple = (False, False, _be._redact_sub_secrets("; ".join(fetch_errors), env))
                else:
                    res_tuple = (True, False, f"Подписок проверено: {len(parsed_by_url)} (изменений нет).")
            else:
                healed_yt = _be._ensure_xray_wg_direct_and_youtube_rule(new_cfg, ai_mode=None)
                if not changed_tags and not healed_yt and not migrated_vnext:
                    if fetch_errors:
                        res_tuple = (
                            False,
                            False,
                            _be._redact_sub_secrets(
                                f"Частичная ошибка ({'; '.join(fetch_errors)}); загружено подписок: {len(parsed_by_url)}/{len(all_jobs)}",
                                env,
                            ),
                        )
                    else:
                        res_tuple = (True, False, f"Изменений нет (проверено {len(selected)} узлов).")
                else:
                    new_text = json.dumps(new_cfg, indent=2, ensure_ascii=False) + _be.N
                    ok_v, err_v = _be._validate_xray_cfg_text(new_text)
                    if not ok_v:
                        res_tuple = (False, False, _be._redact_sub_secrets(f"Ошибка проверки xray run -test: {err_v}", env))
                    else:
                        old_text = json.dumps(cfg, indent=2, ensure_ascii=False) + _be.N
                        _be._atomic_write(_be.XRAY_CFG + ".bak", old_text, mode=0o600, root_own=True)
                        _be._atomic_write(_be.XRAY_CFG, new_text, mode=0o600, root_own=True)

                        try:
                            res = sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=20)
                            time.sleep(1.5)
                            ok_run = (res.returncode == 0 and _be.ai_service_active())
                            fail_msg = "Сбой запуска xray-ai с новой подпиской — выполнен откат"
                        except (sp.TimeoutExpired, OSError) as e:
                            ok_run = False
                            fail_msg = f"Таймаут/ошибка перезапуска xray-ai ({e}) — выполнен откат"
                        if not ok_run:
                            _be._atomic_write(_be.XRAY_CFG, old_text, mode=0o600, root_own=True)
                            try:
                                sp.run(["systemctl", "restart", "xray-ai"], stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=20)
                            except (sp.TimeoutExpired, OSError) as rb_e:
                                sys.stderr.write(f"[ai_sub_update] Ошибка перезапуска xray-ai при откате: {rb_e}\n")
                            res_tuple = (False, False, fail_msg)
                        elif fetch_errors:
                            upd_lbl = ", ".join(changed_tags) if changed_tags else ("миграция VLESS -> flat" if migrated_vnext else "правила/routing")
                            res_tuple = (
                                False,
                                True,
                                _be._redact_sub_secrets(
                                    f"Обновлены: {upd_lbl}; ошибки: {'; '.join(fetch_errors)}",
                                    env,
                                ),
                            )
                        else:
                            upd_lbl = ", ".join(changed_tags) if changed_tags else ("миграция VLESS -> flat" if migrated_vnext else "правила/routing")
                            res_tuple = (
                                True,
                                True,
                                f"Обновлены узлы: {upd_lbl} (проверено {len(selected)} узлов)",
                            )

    with _be._ai_sub_file_lock():
        _be._save_ai_sub_status(*res_tuple)
    return res_tuple


def _human_http_code(code):
    """Переводит HTTP/curl-код ответа в понятное человеку описание."""
    s = str(code or "").strip()
    if not s or s == "000":
        return "нет ответа / таймаут"
    if s == "403":
        return "доступ запрещён"
    if s == "401":
        return "ошибка авторизации"
    if s == "404":
        return "не найдено"
    if s == "429":
        return "слишком много запросов"
    if s in ("301", "302", "303", "307", "308"):
        return "перенаправление"
    if s.isdigit() and len(s) == 3 and s.startswith("5"):
        return "ошибка сервера"
    if s.isdigit() and len(s) == 3 and s.startswith("4"):
        return "ошибка запроса"
    return "сбой проверки"


def ai_watchdog_step(notify_fn, sleep_fn=time.sleep):
    """Один 12-часовой шаг сторожа ИИ: при 2/2 сбоях best автоматически подбирает и ставит новый живой узел из подписки."""
    mode = _be.ai_get_mode()
    if mode != "best":
        return "unknown_mode"

    def _is_usable_node(q):
        if q.get("google_ok"):
            return True
        if q.get("gem_ok") and not q.get("google_captcha") and (q.get("chatgpt_ok") or q.get("claude_ok")):
            return True
        return False

    q1 = _be.probe_node_quality(proxy_url=_be.AI_SOCKS, timeout=8, attempts=1, check_chatgpt=False, check_claude=False)
    if q1["google_ok"]:
        with _be._ai_state_lock:
            _be._ai_fail_alert_ts = 0.0
        return "xray_ok"
    if q1.get("gem_ok") and not q1.get("google_captcha"):
        q1_full = _be.probe_node_quality(proxy_url=_be.AI_SOCKS, timeout=8, attempts=1, check_chatgpt=True, check_claude=True)
        if _is_usable_node(q1_full):
            with _be._ai_state_lock:
                _be._ai_fail_alert_ts = 0.0
            return "xray_ok"

    sleep_fn(60)
    cur_mode = _be.ai_get_mode()
    if cur_mode != mode:
        return "mode_changed"

    q2 = _be.probe_node_quality(proxy_url=_be.AI_SOCKS, timeout=8, attempts=1, check_chatgpt=False, check_claude=False)
    if q2["google_ok"]:
        with _be._ai_state_lock:
            _be._ai_fail_alert_ts = 0.0
        return "xray_recovered"
    if q2.get("gem_ok") and not q2.get("google_captcha"):
        q2_full = _be.probe_node_quality(proxy_url=_be.AI_SOCKS, timeout=8, attempts=1, check_chatgpt=True, check_claude=True)
        if _is_usable_node(q2_full):
            with _be._ai_state_lock:
                _be._ai_fail_alert_ts = 0.0
            return "xray_recovered"

    if q2["google_ru"]:
        reason = "RU-блок Google"
    elif q2["google_captcha"]:
        reason = "Капча/блок Google"
    else:
        nb_raw = q2.get("nb_code")
        gem_raw = q2.get("gem_code")
        sys.stderr.write(f"[ai_watchdog] probe fail: nb_code={nb_raw!r} gem_code={gem_raw!r}\n")
        reason = f"обрыв/сбой (NotebookLM: {_be._human_http_code(nb_raw)}, Gemini: {_be._human_http_code(gem_raw)})"

    old_lbl = _be.ai_best_label()
    scan_kb = [[{"text": "🔎 Найти замену", "callback_data": "ai:scan"}]]

    def _alert_with_cooldown(text):
        now_m = time.monotonic()
        should_send = False
        with _be._ai_state_lock:
            if not _be._ai_fail_alert_ts or (now_m - _be._ai_fail_alert_ts >= _be._AI_FAIL_ALERT_COOLDOWN):
                _be._ai_fail_alert_ts = now_m
                should_send = True
        if should_send:
            notify_fn(text, k=True, inline_kb=scan_kb)

    if not _be.ai_sub_configured():
        _alert_with_cooldown(
            f"{chr(0x26a0)} Узел {old_lbl} дважды провалил проверку ({reason}).{_be.N}"
            f"Подписки не настроены — авто-подбор невозможен, найди новый Xray-узел вручную."
        )
        return "no_sub"

    ok_s, info_s = _be.ai_scan_nodes()
    if not ok_s and isinstance(info_s, dict) and info_s.get("busy"):
        return "scan_busy"

    top = (info_s.get("top") or []) if (ok_s and isinstance(info_s, dict)) else []
    top_full = (info_s.get("_top_full") or []) if (ok_s and isinstance(info_s, dict)) else []
    if top:
        cand = top[0]
        idx = int(cand.get("idx") or 1)
        cand_full = next((c for c in top_full if int(c.get("idx") or 0) == idx), None)
        if cand_full and isinstance(cand_full.get("outbound"), dict):
            ok_i, info_i = _be._ai_install_best_candidate_entry(cand_full, tg_cands=info_s.get("_tg_candidates_full") or [])
        else:
            ok_i, info_i = _be.ai_install_best_candidate(idx)
        if ok_i:
            with _be._ai_state_lock:
                _be._ai_fail_alert_ts = 0.0
            new_rem = str(cand.get("remark") or "новый узел").strip()
            lim_s = " ⚠️ лимит" if cand.get("limited") else ""
            g_mark = "Google ✅" if cand.get("google_ok") else "NotebookLM ⚠️, Gemini ✅"
            gpt_mark = "✅" if cand.get("chatgpt_ok") else ("капча" if cand.get("chatgpt_status") == "cf" else "❌")
            cl_mark = "✅" if cand.get("claude_ok") else "❌"
            notify_fn(
                f"{chr(0x267b)}{chr(0xfe0f)} Автозамена ИИ-узла: {old_lbl} дважды провалил проверку ({reason}).{_be.N}"
                f"Установлен: {new_rem}{lim_s} ({g_mark}, GPT {gpt_mark}, Claude {cl_mark}, ~{cand.get('ms', 0)} мс).",
                k=True,
                inline_kb=scan_kb,
            )
            return "auto_replaced"
        err_i = _be._redact_sub_secrets(str(info_i or "ошибка установки"))
        _alert_with_cooldown(
            f"{chr(0x26a0)} Узел {old_lbl} провалил проверку ({reason}).{_be.N}"
            f"Найден кандидат {cand.get('remark', '?')}, но установка не удалась: {err_i}"
        )
        return "replace_failed"

    err_s = _be._redact_sub_secrets(str((info_s or {}).get("err") if isinstance(info_s, dict) else "живые узлы не найдены"))
    _alert_with_cooldown(
        f"{chr(0x26a0)} Узел {old_lbl} дважды провалил проверку ({reason}).{_be.N}"
        f"Авто-подбор не нашёл живых ИИ-узлов ({err_s}). Текущий маршрут не изменён."
    )
    return "replace_failed"


def ai_tg_health_step(timeout=6, retry_delay=15, sleep_fn=None):
    """Проверяет tg1/tg2 через временный xray и при подтверждённом падении лечит только упавшие слоты."""
    if _be.tg_get_mode() != "xray":
        return "skip", ""
    if not _be.ai_sub_configured():
        return "skip", ""
    if not os.path.exists(_be.XRAY_CFG):
        return "fail", f"Не найден {_be.XRAY_CFG}"
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        return "fail", f"Ошибка чтения {_be.XRAY_CFG}: {e}"

    by_tag = {
        ob.get("tag"): ob
        for ob in cfg.get("outbounds", [])
        if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
    }
    present_tags = [t for t in _be.TG_NODE_TAGS if t in by_tag]
    missing_tags = [t for t in _be.TG_NODE_TAGS if t not in by_tag]

    failed_tags = []
    if present_tags:
        try:
            san_obs1 = [_be._sanitize_outbound(by_tag[t]) for t in present_tags]
            res1 = _be._probe_tg_slots_temp(san_obs1, timeout=timeout)
        except (ValueError, RecursionError, OSError):
            res1 = {}
        failed_tags = [t for t in present_tags if not res1.get(t, {}).get("ok")]

    if not failed_tags and not missing_tags:
        return "ok", ""

    if retry_delay and retry_delay > 0:
        (sleep_fn or time.sleep)(retry_delay)
    if _be.tg_get_mode() != "xray":
        return "skip", ""
    if not os.path.exists(_be.XRAY_CFG):
        return "fail", f"Не найден {_be.XRAY_CFG}"
    try:
        with open(_be.XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception as e:
        return "fail", f"Ошибка чтения {_be.XRAY_CFG}: {e}"
    by_tag = {
        ob.get("tag"): ob
        for ob in cfg.get("outbounds", [])
        if isinstance(ob, dict) and ob.get("tag") and ob.get("protocol") not in ("blackhole", "freedom")
    }
    missing_tags = [t for t in _be.TG_NODE_TAGS if t not in by_tag]
    recheck_tags = [t for t in failed_tags if t in by_tag]

    still_failed = []
    if recheck_tags:
        try:
            san_obs2 = [_be._sanitize_outbound(by_tag[t]) for t in recheck_tags]
            res2 = _be._probe_tg_slots_temp(san_obs2, timeout=timeout)
        except (ValueError, RecursionError, OSError):
            res2 = {}
        still_failed = [t for t in recheck_tags if not res2.get(t, {}).get("ok")]

    if not still_failed and not missing_tags:
        return "ok", ""

    bad_tags = [t for t in _be.TG_NODE_TAGS if t in still_failed or t in missing_tags]
    bad_lbl = ", ".join(bad_tags)
    if len(bad_tags) < len(_be.TG_NODE_TAGS):
        alive_hosts = []
        for t in _be.TG_NODE_TAGS:
            if t in by_tag and t not in bad_tags:
                h = _be._cand_host({"outbound": by_tag[t]})
                if h:
                    alive_hosts.append(h)
        ok_scan, summary, installed, _elapsed = _be.ai_scan_tg_fast(target_tags=bad_tags, avoid_hosts=alive_hosts)
    else:
        ok_scan, summary, installed, _elapsed = _be.ai_scan_tg_fast()
    if ok_scan:
        parts = [
            f"{it.get('tag', 'tg')}: {it.get('remark', 'Узел')}{' (лимит)' if it.get('limited') else ''} ~{int(it.get('tg_ms') or 0)} мс"
            for it in (installed or [])
        ]
        detail = ", ".join(parts) if parts else _be._redact_sub_secrets(str(summary or "TG-пул обновлён"))
        return "healed", f"после сбоя ({bad_lbl}) -> {detail}"

    if "уже выполняется" in str(summary):
        return "skip", ""
    clean_err = _be._redact_sub_secrets(str(summary or "Рабочие узлы для Telegram не найдены.")).strip()
    return "fail", f"Сбой {bad_lbl}: {clean_err}"


def ai_sub_tick(msg):
    """Раз в 12 часов проверяет обновление подписки Xray: успех пишет только в лог, ошибку шлёт в чат с кнопкой повтора."""
    if not _be.ai_sub_configured():
        return
    now = time.monotonic()
    with _be._ai_state_lock:
        if _be._t_ai_sub and (now - _be._t_ai_sub < 43200):
            return
        if _be._ai_sub_err_ts and (now - _be._ai_sub_err_ts < 21600):
            return
    ok, changed, info = _be.ai_sub_update()
    if ok:
        with _be._ai_state_lock:
            _be._t_ai_sub = now
            _be._ai_sub_err_ts = 0.0
        state_lbl = "обновлено" if changed else "без изменений"
        sys.stdout.write(f"[ai_sub_tick] OK ({state_lbl}): {_be._redact_sub_secrets(info)}\n")
        sys.stdout.flush()
    else:
        clean_info = _be._redact_sub_secrets(info)
        sys.stderr.write(f"[ai_sub_tick] Ошибка: {clean_info}\n")
        with _be._ai_state_lock:
            _be._ai_sub_err_ts = now
        msg(_be.format_ai_sub_error_alert(clean_info), k=True, inline_kb=_be.AI_SUB_RETRY_KB)
    # Автообновление слота fast только если подписки обновились успешно и fast отсутствует, лимитный или не отвечает 2/2
    if ok and os.path.exists(_be.XRAY_CFG) and _be.ai_fast_needs_refresh():
        ok_f, info_f = _be.ai_scan_fast_node()
        if ok_f:
            ch = info_f.get("chosen") or {}
            sys.stdout.write(
                f"[ai_sub_tick] fast обновлён: {ch.get('remark', 'fast')} ({ch.get('mbps', 0)} Мбит/с, {ch.get('ms', 0)} мс)\n"
            )
            sys.stdout.flush()
        elif not (isinstance(info_f, dict) and info_f.get("busy")):
            err_f = info_f.get("err", str(info_f)) if isinstance(info_f, dict) else str(info_f)
            sys.stderr.write(f"[ai_sub_tick] fast скан не удался: {_be._redact_sub_secrets(err_f)}\n")
