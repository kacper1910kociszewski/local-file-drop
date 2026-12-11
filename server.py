#!/usr/bin/env python3
"""Drag-and-drop file storage, shared on the local network.

Run:  python3 server.py
Open: http://127.0.0.1:2137        (this machine)
      http://<this-machine-LAN-IP>:2137   (other devices on the same network)

Bound to 0.0.0.0 by default so other devices on the network can reach it.
Set HOST=127.0.0.1 to restrict it to this machine only. Stdlib only,
no dependencies. Uploaded files persist in ./storage/ across refreshes
and restarts.
"""

import ipaddress
import json
import mimetypes
import os
import re
import socket
import tempfile
import threading
import time
import urllib.parse
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("HOST", "0.0.0.0")  # all interfaces: LAN-accessible
PORT = int(os.environ.get("PORT", "2137"))
BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
STORAGE_DIR.mkdir(exist_ok=True)
TMP_PREFIX = ".tmp-"
# Placeholder keeping storage/ in git; never listed/downloadable/deletable.
INTERNAL_STORAGE_FILES = {".gitkeep"}
# Who sent each file: {stored_filename: {name, surname, class, submitted_at}}.
# Kept outside storage/ so the folder only ever contains real uploads.
METADATA_PATH = BASE_DIR / "metadata.json"
_meta_lock = threading.Lock()
# Classes senders can choose from (managed by the host, seeded on first run).
CLASSES_PATH = BASE_DIR / "classes.json"
DEFAULT_CLASSES = ["1IP", "2IP", "3IP", "4IP", "5IP"]
_classes_lock = threading.Lock()

# Serialises the check-for-duplicate-name + rename step so two concurrent
# uploads of the same name can't both claim "file.txt".
_name_lock = threading.Lock()

CHUNK = 64 * 1024


def sanitize_filename(raw):
    """Return a safe basename, or None if unusable. Blocks path traversal."""
    if not raw:
        return None
    # Normalise windows separators, then keep only the final component.
    name = urllib.parse.unquote(str(raw)).replace("\\", "/")
    name = os.path.basename(name).strip()
    if name in ("", ".", "..") or "\x00" in name:
        return None
    return name


def unique_name(name):
    """'notes.txt' -> 'notes (1).txt' -> 'notes (2).txt' ... if taken."""
    stem, dot, ext = name.rpartition(".")
    # Names like ".env" or "noext": treat the whole thing as the stem.
    if not dot or not stem:
        stem, ext = name, ""
        suffix = ""
    else:
        suffix = "." + ext
    candidate = name
    i = 1
    while (STORAGE_DIR / candidate).exists():
        candidate = f"{stem} ({i}){suffix}"
        i += 1
    return candidate


def save_stream(src, length, raw_name):
    """Stream exactly `length` bytes from src into storage/, atomically.

    Writes to a temp file first, then renames into place so an interrupted
    upload never leaves a partial file in the listing.
    Returns (stored_name, bytes_written).
    """
    safe = sanitize_filename(raw_name)
    if safe is None:
        raise ValueError("invalid filename")
    tmp_path = STORAGE_DIR / f"{TMP_PREFIX}{os.getpid()}-{threading.get_ident()}-{os.urandom(6).hex()}"
    written = 0
    try:
        with open(tmp_path, "wb") as out:
            remaining = length
            while remaining > 0:
                chunk = src.read(min(CHUNK, remaining))
                if not chunk:
                    break
                out.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
        with _name_lock:
            stored = unique_name(safe)
            os.replace(tmp_path, STORAGE_DIR / stored)
        return stored, written
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def save_bytes(data, raw_name):
    import io
    return save_stream(io.BytesIO(data), len(data), raw_name)


def file_origin(sender):
    """'host' (public) or 'user' (host-only), from stored sender metadata.

    New uploads always carry an explicit origin set by the server from
    the connection type. Legacy entries without one are classified by
    their sender fields; files with no metadata at all predate sender
    tracking and are treated as host uploads.
    """
    origin = (sender.get("origin") or "").lower()
    if origin in ("host", "user"):
        return origin
    if sender.get("name") == "Host" and not sender.get("surname") \
            and not sender.get("class"):
        return "host"
    if sender.get("name") or sender.get("surname") or sender.get("class"):
        return "user"
    return "host"


def list_files(origin_filter=None):
    metadata = load_metadata()
    out = []
    for p in STORAGE_DIR.iterdir():
        if not p.is_file() or p.name.startswith(TMP_PREFIX) \
                or p.name in INTERNAL_STORAGE_FILES:
            continue
        sender = metadata.get(p.name, {})
        origin = file_origin(sender)
        if origin_filter in ("host", "user") and origin != origin_filter:
            continue
        st = p.stat()
        out.append({
            "name": p.name,
            "size": st.st_size,
            "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "modified_ts": st.st_mtime,
            "origin": origin,
            "sender_name": sender.get("name", ""),
            "sender_surname": sender.get("surname", ""),
            "sender_class": sender.get("class", ""),
            "sender_ip": sender.get("ip", ""),
            "submitted_at": sender.get("submitted_at"),
        })
    # Newest first.
    out.sort(key=lambda f: f["modified_ts"], reverse=True)
    return out


def resolve(name):
    """Sanitised path inside STORAGE_DIR, or None."""
    safe = sanitize_filename(name)
    if safe is None:
        return None
    path = (STORAGE_DIR / safe).resolve()
    if path.parent != STORAGE_DIR.resolve():
        return None
    return path


def load_metadata():
    try:
        data = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_metadata(data):
    """Caller must hold _meta_lock."""
    tmp = BASE_DIR / ".metadata.json.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, METADATA_PATH)


def record_sender(stored_name, sender):
    with _meta_lock:
        data = load_metadata()
        data[stored_name] = {
            "name": sender.get("name", ""),
            "surname": sender.get("surname", ""),
            "class": sender.get("class", ""),
            "origin": sender.get("origin", ""),
            "ip": sender.get("ip", ""),
            "submitted_at": datetime.now(timezone.utc).isoformat(),
        }
        _save_metadata(data)


def forget_sender(stored_name):
    with _meta_lock:
        data = load_metadata()
        if stored_name in data:
            del data[stored_name]
            _save_metadata(data)


def replace_previous_user_uploads(keep_name, sender):
    """One file per sender: remove this sender's earlier user uploads.

    Identity is name + surname (case-insensitive), so resending — even
    with a corrected class — replaces the same person's previous file.
    Only user-origin files are touched; host uploads are never replaced.
    Returns the removed file names.
    """
    if sender.get("origin") != "user":
        return []
    key = ((sender.get("name", "") or "").strip().lower(),
           (sender.get("surname", "") or "").strip().lower())
    if not all(key):
        return []
    metadata = load_metadata()
    replaced = []
    for p in STORAGE_DIR.iterdir():
        if not p.is_file() or p.name.startswith(TMP_PREFIX) or p.name == keep_name:
            continue
        existing = metadata.get(p.name, {})
        if file_origin(existing) != "user":
            continue
        other = ((existing.get("name", "") or "").strip().lower(),
                 (existing.get("surname", "") or "").strip().lower())
        if other == key:
            p.unlink()
            replaced.append(p.name)
    for name in replaced:
        forget_sender(name)
    return replaced


def clear_metadata():
    with _meta_lock:
        _save_metadata({})


def delete_all_files(origin_filter=None, class_filter=None):
    """Remove stored uploads (+ metadata), optionally scoped by origin/class.

    There is no "No class" category anymore: files with no class on
    record (legacy) count as "All". The legacy "__NO_CLASS__" token is
    therefore also accepted as "All" for backwards compatibility.
    None means no class filtering.
    """
    metadata = load_metadata()
    deleted = []
    for p in STORAGE_DIR.iterdir():
        if not p.is_file() or p.name.startswith(TMP_PREFIX) \
                or p.name in INTERNAL_STORAGE_FILES:
            continue
        sender = metadata.get(p.name, {})
        if origin_filter in ("host", "user") \
                and file_origin(sender) != origin_filter:
            continue
        if class_filter is not None:
            wanted = "All" if class_filter == "__NO_CLASS__" else class_filter
            have = (sender.get("class", "") or "").strip()
            # Exact class match only: a file tagged "All" belongs to the
            # general All classes view solely, never to a specific class
            # tab, so a class-scoped delete-all must not touch it (unless
            # the requested class is literally "All"). Legacy files with
            # no class on record count as All.
            matches = (have.lower() == "all" or have == "") \
                if wanted.lower() == "all" else have == wanted
            if not matches:
                continue
        p.unlink()
        deleted.append(p.name)
    if deleted:
        with _meta_lock:
            data = load_metadata()
            for name in deleted:
                data.pop(name, None)
            _save_metadata(data)
    return len(deleted)


def _save_classes(data):
    """Caller must hold _classes_lock."""
    tmp = BASE_DIR / ".classes.json.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, CLASSES_PATH)


def _load_classes_unlocked():
    try:
        raw = json.loads(CLASSES_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            cleaned, seen = [], set()
            for item in raw:
                name = str(item).strip()
                if name and name.lower() not in seen:
                    seen.add(name.lower())
                    cleaned.append(name)
            return cleaned
        raise ValueError("classes.json is not a list")
    except (OSError, ValueError):
        _save_classes(list(DEFAULT_CLASSES))
        return list(DEFAULT_CLASSES)


def load_classes():
    with _classes_lock:
        return _load_classes_unlocked()


def add_class(raw_name):
    name = str(raw_name or "").strip()
    if not name:
        raise ValueError("class name is required")
    if name.lower() == "all":
        raise ValueError("class already exists")
    if len(name) > 100:
        raise ValueError("class name is too long")
    with _classes_lock:
        data = _load_classes_unlocked()
        if any(c.lower() == name.lower() for c in data):
            raise ValueError("class already exists")
        data.append(name)
        _save_classes(data)
        return data


def remove_class(raw_name):
    name = str(raw_name or "").strip()
    with _classes_lock:
        data = _load_classes_unlocked()
        match = next((c for c in data if c.lower() == name.lower()), None)
        if match is None:
            raise KeyError(name)
        data.remove(match)
        _save_classes(data)
        return match, data


# --- Filesystem observer (pushes live updates to open pages via SSE) ---
_files_cond = threading.Condition()
_files_version = 0


def _storage_signature():
    """Snapshot of storage contents (+ metadata/classes files)."""
    items = []
    for p in sorted(STORAGE_DIR.iterdir(), key=lambda x: x.name):
        if p.is_file() and not p.name.startswith(TMP_PREFIX) \
                and p.name not in INTERNAL_STORAGE_FILES:
            st = p.stat()
            items.append((p.name, st.st_size, st.st_mtime_ns))
    for extra in (METADATA_PATH, CLASSES_PATH):
        try:
            st = extra.stat()
            items.append((extra.name, st.st_size, st.st_mtime_ns))
        except OSError:
            items.append((extra.name, None, None))
    return tuple(items)


def _watch_storage():
    """Poll the signature; bump the version (waking SSE clients) on change."""
    global _files_version
    last = _storage_signature()
    while True:
        time.sleep(0.5)
        try:
            sig = _storage_signature()
        except OSError:
            continue
        if sig != last:
            last = sig
            with _files_cond:
                _files_version += 1
                _files_cond.notify_all()


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Local File Drop</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #eef1f8; --card: #ffffff; --ink: #16202f; --muted: #68768c;
    --line: #dde4f0; --accent: #4f46e5; --accent2: #7c3aed; --danger: #dc2626;
    --shadow: 0 12px 32px rgba(22, 32, 54, .10);
  }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #0a1020; --card: #121b30; --ink: #e9eef8; --muted: #93a3bc;
            --line: #243250; --shadow: 0 12px 32px rgba(0, 0, 0, .4); }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
         color: var(--ink); line-height: 1.5; min-height: 100vh;
         background:
           radial-gradient(900px 420px at 85% -10%, rgba(124,58,237,.20), transparent 60%),
           radial-gradient(800px 400px at -10% 0%, rgba(79,70,229,.18), transparent 55%),
           var(--bg); }
  #hostView, #guestView { max-width: 860px; margin: 0 auto; padding: 2.2rem 1rem 3.5rem; }
  .hero { margin-bottom: 1.3rem; }
  .pill { display: inline-flex; align-items: center; gap: .45rem; font-size: .8rem;
          font-weight: 700; letter-spacing: .02em; color: var(--accent);
          background: rgba(79,70,229,.12); border: 1px solid rgba(79,70,229,.35);
          padding: .3rem .75rem; border-radius: 999px; }
  .pill i { width: .5rem; height: .5rem; border-radius: 50%; background: #22c55e;
            box-shadow: 0 0 0 4px rgba(34,197,94,.18); }
  h1 { font-size: clamp(1.9rem, 5vw, 2.7rem); line-height: 1.08; letter-spacing: -.03em;
       margin: .7rem 0 .4rem; }
  h1 .grad { background: linear-gradient(90deg, var(--accent), var(--accent2));
             -webkit-background-clip: text; background-clip: text; color: transparent; }
  h2 { font-size: 1.15rem; letter-spacing: -.01em; margin: 0; }
  .subtitle { color: var(--muted); margin: 0; max-width: 56ch; }
  .card { background: var(--card); border: 1px solid var(--line); border-radius: 20px;
          box-shadow: var(--shadow); padding: 1.3rem; margin-top: 1.1rem; }
  #drop, #guestDrop { border: 2px dashed rgba(99,102,241,.55); border-radius: 16px;
          padding: 2.1rem 1rem; text-align: center; cursor: pointer;
          background: rgba(79,70,229,.05);
          transition: transform .15s, background .15s, border-color .15s; }
  #drop:hover, #guestDrop:hover { transform: translateY(-2px); }
  #drop.over, #guestDrop.over { border-color: var(--accent); transform: scale(1.01);
          background: rgba(79,70,229,.14); }
  #drop p, #guestDrop p { margin: .3rem 0 0; color: var(--muted); font-size: .92rem; }
  .drop-icon { width: 54px; height: 54px; margin: 0 auto .7rem; display: grid;
          place-items: center; border-radius: 16px; color: #fff;
          background: linear-gradient(135deg, var(--accent), var(--accent2));
          box-shadow: 0 8px 20px rgba(79,70,229,.35); }
  label.field { display: block; margin: 1rem 0 .35rem; font-weight: 700; font-size: .9rem; }
  input[type="text"], select { width: 100%; padding: .7rem .85rem; border: 1.5px solid var(--line);
          border-radius: 12px; font: inherit; background: var(--card); color: var(--ink);
          transition: border-color .15s, box-shadow .15s; }
  input[type="text"]:focus, select:focus { outline: none; border-color: var(--accent);
          box-shadow: 0 0 0 4px rgba(79,70,229,.16); }
  button { font: inherit; font-weight: 600; padding: .5rem 1rem; border-radius: 999px;
           border: 1px solid transparent; cursor: pointer; color: #fff;
           background: linear-gradient(135deg, var(--accent), var(--accent2));
           box-shadow: 0 4px 14px rgba(79,70,229,.25);
           transition: transform .12s, filter .15s, opacity .15s; }
  button:hover { filter: brightness(1.08); transform: translateY(-1px); }
  button:active { transform: scale(.98); }
  button:disabled { opacity: .45; cursor: default; transform: none; filter: none; }
  button.delete { background: transparent; color: var(--danger); border-color: rgba(220,38,38,.4);
          box-shadow: none; }
  #sendBtn { margin-top: 1.1rem; width: 100%; padding: .85rem; font-size: 1.05rem;
          border-radius: 14px; }
  #sendBtn:disabled { cursor: wait; }
  button.danger-all { background: linear-gradient(135deg, #dc2626, #b91c1c); }
  .toolbar { display: flex; gap: .5rem; flex-wrap: wrap; }
  .tabs { display: inline-flex; gap: 4px; margin-top: 1.6rem; padding: 4px;
          background: var(--line); border-radius: 999px; }
  .tab { background: transparent; color: var(--muted); border: 0; box-shadow: none; }
  .tab:hover { filter: none; color: var(--ink); transform: none; }
  .tab.active { background: linear-gradient(135deg, var(--accent), var(--accent2));
          color: #fff; box-shadow: 0 4px 14px rgba(79,70,229,.3); }
  .sub-tabs { margin-top: .6rem; font-size: .88rem; }
  .sub-tabs .tab { padding: .35rem .8rem; }
  .overview { border: 1px solid rgba(79,70,229,.35); background: rgba(79,70,229,.07);
          border-radius: 16px; padding: 1rem 1.1rem; margin-top: .65rem; }
  .overview .name { font-weight: 800; }
  .overview .sub { color: var(--muted); font-size: .9em; margin-top: .15rem; }
  .overview-grid { display: flex; flex-wrap: wrap; gap: .45rem; margin-top: .7rem; }
  .stat-chip { background: var(--card); border: 1px solid var(--line); border-radius: 999px;
          padding: .35rem .75rem; font-weight: 700; font-size: .88rem; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 1rem;
         flex-wrap: wrap; margin-top: .9rem; }
  .file, .picked { display: flex; align-items: center; gap: .85rem; margin-top: .65rem;
          background: var(--card); border: 1px solid var(--line); border-radius: 16px;
          padding: .8rem .95rem; box-shadow: 0 3px 12px rgba(22,32,54,.05);
          transition: transform .13s, border-color .13s; }
  .file:hover { transform: translateY(-1px); border-color: rgba(79,70,229,.45); }
  .file .meta, .picked .meta { flex: 1; min-width: 0; }
  .file .name { font-weight: 700; overflow-wrap: anywhere; }
  .file .sub { color: var(--muted); font-size: .85em; }
  .file-icon { flex: none; width: 46px; height: 46px; border-radius: 13px; display: grid;
          place-items: center; font-size: .66rem; font-weight: 800; letter-spacing: .04em;
          background: #e0e7ff; color: #3730a3; }
  .file-icon.img { background: #ede9fe; color: #6d28d9; }
  .file-icon.archive { background: #fef3c7; color: #92400e; }
  .file-icon.doc { background: #dbeafe; color: #1d4ed8; }
  .file-icon.media { background: #fce7f3; color: #be185d; }
  .file-icon.audio { background: #dcfce7; color: #15803d; }
  .file-icon.code { background: #e2e8f0; color: #334155; }
  #list > p, #guestHostList > p, #guestFiles > p { color: var(--muted); text-align: center;
          padding: 1.6rem 1rem; border: 1.5px dashed var(--line); border-radius: 16px;
          margin-top: .65rem; }
  #uploads > div, #guestUploads > div { background: var(--card); border: 1px solid var(--line);
          border-radius: 12px; padding: .7rem .9rem; margin-top: .6rem; font-size: .92rem; }
  progress { width: 100%; height: .55rem; margin-top: .35rem; }
  progress::-webkit-progress-bar { background: var(--line); border-radius: 999px; }
  progress::-webkit-progress-value { background: linear-gradient(90deg, var(--accent), var(--accent2));
          border-radius: 999px; }
  progress::-moz-progress-bar { background: var(--accent); border-radius: 999px; }
  #status, #guestStatus, #classesStatus { min-height: 1.4em; color: var(--muted); margin-top: .6rem; }
  [hidden] { display: none !important; }
  .add-class-row { display: flex; gap: .5rem; margin-top: 1rem; }
  .add-class-row input { flex: 1; }
  .section-note { color: var(--muted); margin: .35rem 0 0; }
  @media (max-width: 560px) {
    .file .delete, .picked .delete { padding: .45rem .6rem; }
    .row { align-items: flex-start; flex-direction: column; }
  }
</style>
</head>
<body>
<div id="hostView" hidden>
  <header class="hero">
    <span class="pill"><i></i>Host &middot; this machine</span>
    <h1>Local File <span class="grad">Drop</span></h1>
    <p class="subtitle">Files people send you stay private in <strong>User uploads</strong>.
       Files you drop here become <strong>Host uploads</strong> — visible and downloadable by everyone on the network.</p>
  </header>
  <section class="card">
    <label class="field" for="hostClassSelect" style="margin-top:0">Class for these uploads</label>
    <select id="hostClassSelect" name="host_class" aria-label="Class for host uploads">
      <option value="All" selected>All</option>
    </select>
    <p class="section-note">Pick the class these files belong to before dropping them.
       The default is <strong>All</strong>: files appear only in the general All classes tab.</p>
    <div id="drop" tabindex="0" role="button" aria-label="Drop files here or click to browse" style="margin-top:1rem">
      <div class="drop-icon"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V5m0 0-4 4m4-4 4 4"/><path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg></div>
      <strong>Drag &amp; drop files here</strong>
      <p>or click to browse &mdash; they appear instantly under Host uploads</p>
    </div>
    <input type="file" id="picker" multiple hidden>
    <div id="status"></div>
    <div id="uploads"></div>
  </section>

  <div class="tabs" role="tablist" aria-label="File uploads">
    <button type="button" class="tab active" id="hostTabBtn" role="tab">Host uploads</button>
    <button type="button" class="tab" id="userTabBtn" role="tab">User uploads</button>
    <button type="button" class="tab" id="classesTabBtn" role="tab">Classes</button>
  </div>
  <div class="tabs sub-tabs" id="classTabs" role="tablist" aria-label="Filter by class"></div>
  <div class="row" id="listToolbarRow">
    <h2 id="listTitle">Host uploads</h2>
    <div class="toolbar">
      <button type="button" id="downloadAllBtn" title="Download ALL files (both tabs) as a .zip">Download all</button>
      <button type="button" id="deleteAllBtn" class="danger-all">Delete all</button>
    </div>
  </div>
  <div id="list"><p>Loading&hellip;</p></div>

  <section id="classesPanel" class="card" hidden>
    <h2>Classes</h2>
    <p class="section-note">These are the classes people can choose when sending you files.
       Add a new one, or remove one you no longer need (files already sent keep their class label).</p>
    <form id="addClassForm" class="add-class-row">
      <input type="text" id="newClassName" maxlength="100" required
             placeholder="New class name, e.g. 6IP" aria-label="New class name">
      <button type="submit">Add class</button>
    </form>
    <div id="classesStatus"></div>
    <div id="classesList"><p>Loading&hellip;</p></div>
  </section>
</div>

<div id="guestView" hidden>
  <header class="hero">
    <span class="pill"><i></i>Send file</span>
    <h1>Send a file to <span class="grad">the host</span></h1>
    <p class="subtitle">Fill in your details, add your file(s), then press
       <strong>Send file</strong>. Only the host can see what you send —
       files the host shares are listed under Host uploads below.</p>
  </header>
  <form id="sendForm" class="card">
    <label class="field" for="gName">Name</label>
    <input type="text" id="gName" name="sender_name" required autocomplete="given-name"
           maxlength="100" placeholder="e.g. Jan">
    <label class="field" for="gSurname">Surname</label>
    <input type="text" id="gSurname" name="sender_surname" required autocomplete="family-name"
           maxlength="100" placeholder="e.g. Kowalski">
    <label class="field" for="gClass">Class</label>
    <select id="gClass" name="sender_class" required>
      <option value="">Choose a class&hellip;</option>
    </select>
    <label class="field">File (only 1)</label>
    <div id="guestDrop" tabindex="0" role="button" aria-label="Drop files here or click to browse">
      <div class="drop-icon"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V5m0 0-4 4m4-4 4 4"/><path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg></div>
      <strong>Drag &amp; drop files here</strong>
      <p>or click to browse &mdash; one file only; sending again replaces your previous file</p>
    </div>
    <input type="file" id="guestPicker" hidden>
    <div id="guestFiles"></div>
    <div id="guestStatus"></div>
    <div id="guestUploads"></div>
    <button type="submit" id="sendBtn">Send file</button>
  </form>

  <section class="card">
    <h2>Host uploads</h2>
    <p class="section-note">Files the host has shared — anyone can download these.</p>
    <div class="tabs sub-tabs" id="guestClassTabs" role="tablist" aria-label="Filter host uploads by class"></div>
    <div id="guestHostList"><p>Loading&hellip;</p></div>
  </section>
</div>

<script>
// Replaced per-request by the server: true only for the host machine
// itself (loopback). Delete buttons are only rendered for the host;
// the server also enforces this (403) regardless of the UI.
const IS_HOST = __IS_HOST__;
const drop = document.getElementById('drop');
const picker = document.getElementById('picker');
const listEl = document.getElementById('list');
const statusEl = document.getElementById('status');
const uploadsEl = document.getElementById('uploads');
const downloadAllBtn = document.getElementById('downloadAllBtn');
const deleteAllBtn = document.getElementById('deleteAllBtn');
const guestDrop = document.getElementById('guestDrop');
const guestPicker = document.getElementById('guestPicker');
const guestFilesEl = document.getElementById('guestFiles');
const guestStatusEl = document.getElementById('guestStatus');
const guestUploadsEl = document.getElementById('guestUploads');
const sendForm = document.getElementById('sendForm');
const sendBtn = document.getElementById('sendBtn');
const hostTabBtn = document.getElementById('hostTabBtn');
const userTabBtn = document.getElementById('userTabBtn');
const listTitleEl = document.getElementById('listTitle');
const guestHostListEl = document.getElementById('guestHostList');
const classTabsEl = document.getElementById('classTabs');
const guestClassTabsEl = document.getElementById('guestClassTabs');
const classesTabBtn = document.getElementById('classesTabBtn');
const listToolbarRowEl = document.getElementById('listToolbarRow');
const classesPanelEl = document.getElementById('classesPanel');
const classesListEl = document.getElementById('classesList');
const classesStatusEl = document.getElementById('classesStatus');
const addClassForm = document.getElementById('addClassForm');
const newClassNameEl = document.getElementById('newClassName');
const gClassEl = document.getElementById('gClass');
const hostClassSelectEl = document.getElementById('hostClassSelect');

// Host page tab state: 'host' = public host uploads, 'user' = submissions.
let currentTab = 'host';
let hostFilesCache = [];
// Class sub-tab state ('all' = general tab, or a specific class label).
let currentClass = 'all';
let guestClass = 'all';
let guestHostCache = [];
let classesCache = [];

// Hosts see the file manager; everyone else only sees the send form.
document.getElementById('hostView').hidden = !IS_HOST;
document.getElementById('guestView').hidden = IS_HOST;

drop.addEventListener('click', () => picker.click());
drop.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); picker.click(); } });
picker.addEventListener('change', () => { uploadFiles(picker.files); picker.value = ''; });

['dragover', 'dragenter'].forEach(ev => drop.addEventListener(ev, e => {
  e.preventDefault(); drop.classList.add('over');
}));
['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => {
  e.preventDefault(); drop.classList.remove('over');
}));
drop.addEventListener('drop', e => uploadFiles(e.dataTransfer.files));
// Prevent the browser from navigating to a dropped file outside the zone.
window.addEventListener('dragover', e => e.preventDefault());
window.addEventListener('drop', e => e.preventDefault());

function fmtSize(n) {
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i];
}

function fileBadge(f) {
  const ext = ((f.name || '').split('.').pop() || '').toLowerCase();
  const groups = [
    ['img', ['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'heic', 'bmp', 'avif']],
    ['archive', ['zip', 'rar', '7z', 'tar', 'gz', 'bz2']],
    ['media', ['mp4', 'mov', 'mkv', 'webm', 'avi']],
    ['audio', ['mp3', 'wav', 'ogg', 'flac', 'm4a']],
    ['doc', ['pdf', 'doc', 'docx', 'txt', 'md', 'odt', 'xls', 'xlsx', 'ppt', 'pptx', 'csv']],
    ['code', ['py', 'js', 'ts', 'html', 'css', 'json', 'java', 'c', 'cpp', 'sh']],
  ];
  let cls = '';
  for (const [name, exts] of groups) if (exts.includes(ext)) { cls = ' ' + name; break; }
  const badge = document.createElement('div');
  badge.className = 'file-icon' + cls;
  badge.textContent = ext && ext.length <= 4 ? ext.toUpperCase() : 'FILE';
  return badge;
}

function uploadFiles(files) {
  for (const file of files) uploadOne(file);
}

function uploadOne(file, opts = {}) {
  const container = opts.container || uploadsEl;
  const statusBox = opts.status || statusEl;
  const wrap = document.createElement('div');
  const label = document.createElement('div');
  label.textContent = 'Uploading ' + file.name + ' (' + fmtSize(file.size) + ')';
  const bar = document.createElement('progress');
  bar.max = 100; bar.value = 0;
  wrap.append(label, bar);
  container.prepend(wrap);

  return new Promise(resolve => {
    let url = '/api/upload?name=' + encodeURIComponent(file.name);
    // Guests pass their form identity explicitly. Host uploads take the
    // class picked in the host selector (which defaults to All).
    const sender = opts.sender || (IS_HOST && hostClassSelectEl.value
      ? { name: 'Host', surname: '', class: hostClassSelectEl.value } : null);
    if (sender) {
      url += '&sender_name=' + encodeURIComponent(sender.name)
           + '&sender_surname=' + encodeURIComponent(sender.surname)
           + '&sender_class=' + encodeURIComponent(sender.class);
    }
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url);
    xhr.upload.addEventListener('progress', e => {
      if (e.lengthComputable) bar.value = Math.round(e.loaded / e.total * 100);
    });
    xhr.addEventListener('load', () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        bar.value = 100;
        statusBox.textContent = 'Saved: ' + file.name;
        try {
          const replaced = JSON.parse(xhr.responseText).replaced || [];
          if (opts.onReplaced) opts.onReplaced(replaced);
        } catch (e) { /* response without JSON: ignore */ }
        if (IS_HOST) { switchTab('host'); refreshList(); }
        setTimeout(() => wrap.remove(), 1500);
        resolve(true);
      } else {
        label.textContent = 'Failed: ' + file.name + ' (HTTP ' + xhr.status + ')';
        resolve(false);
      }
    });
    xhr.addEventListener('error', () => {
      label.textContent = 'Failed: ' + file.name + ' (network error)';
      resolve(false);
    });
    xhr.send(file);
  });
}

// ---- Guest send form (network visitors: submit only, never see files) ----
let guestQueue = [];

function renderGuestQueue() {
  guestFilesEl.replaceChildren();
  if (!guestQueue.length) {
    const p = document.createElement('p');
    p.textContent = 'No files chosen yet.';
    guestFilesEl.appendChild(p);
    return;
  }
  guestQueue.forEach((file, i) => {
    const row = document.createElement('div');
    row.className = 'picked';
    const meta = document.createElement('div');
    meta.className = 'meta';
    meta.textContent = file.name + ' (' + fmtSize(file.size) + ')';
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.className = 'delete';
    rm.textContent = 'Remove';
    rm.addEventListener('click', () => { guestQueue.splice(i, 1); renderGuestQueue(); });
    row.append(meta, rm);
    guestFilesEl.appendChild(row);
  });
}

function addGuestFiles(files) {
  const list = [...files];
  if (!list.length) return;
  // Only one file: a new choice replaces the queued one.
  guestQueue = [list[0]];
  guestStatusEl.textContent = list.length > 1
    ? 'Only 1 file can be sent — using the first one.'
    : '';
  renderGuestQueue();
}

guestDrop.addEventListener('click', () => guestPicker.click());
guestDrop.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); guestPicker.click(); } });
guestPicker.addEventListener('change', () => { addGuestFiles(guestPicker.files); guestPicker.value = ''; });
['dragover', 'dragenter'].forEach(ev => guestDrop.addEventListener(ev, e => {
  e.preventDefault(); guestDrop.classList.add('over');
}));
['dragleave', 'drop'].forEach(ev => guestDrop.addEventListener(ev, e => {
  e.preventDefault(); guestDrop.classList.remove('over');
}));
guestDrop.addEventListener('drop', e => addGuestFiles(e.dataTransfer.files));

sendForm.addEventListener('submit', async e => {
  e.preventDefault();
  const sender = {
    name: document.getElementById('gName').value.trim(),
    surname: document.getElementById('gSurname').value.trim(),
    class: document.getElementById('gClass').value.trim(),
  };
  if (!sender.name || !sender.surname || !sender.class) {
    guestStatusEl.textContent = 'Please fill in name, surname and class.';
    return;
  }
  if (!guestQueue.length) {
    guestStatusEl.textContent = 'Please choose a file.';
    return;
  }
  sendBtn.disabled = true;
  const files = [...guestQueue];
  let ok = 0;
  let replacedOld = [];
  for (const file of files) {
    if (await uploadOne(file, {
      sender, container: guestUploadsEl, status: guestStatusEl,
      onReplaced: r => { replacedOld = r; },
    })) ok++;
  }
  sendBtn.disabled = false;
  if (ok === files.length) {
    guestStatusEl.textContent = 'Thank you — your file was sent to the host.'
      + (replacedOld.length ? ' It replaced your previous file (' + replacedOld.join(', ') + ').' : '');
    guestQueue = [];
    renderGuestQueue();
    sendForm.reset();
  } else {
    guestStatusEl.textContent = 'Sent ' + ok + ' of ' + files.length + ' file(s). Please retry the rest.';
  }
});

async function refreshList() {
  let files;
  try {
    const res = await fetch('/api/files');
    files = await res.json();
  } catch {
    listEl.textContent = 'Could not load the file list.';
    return;
  }
  hostFilesCache = Array.isArray(files) ? files : [];
  renderList();
}

const ALL_CLASS_KEY = '__ALL__';
// There is no "No class" category: files with no class on record
// (older uploads) are treated as All.
function isAllClass(f) {
  const v = (f.sender_class || '').trim().toLowerCase();
  return v === 'all' || v === '';
}
function classKey(f) {
  const v = (f.sender_class || '').trim();
  if (v.toLowerCase() === 'all' || v === '') return ALL_CLASS_KEY;
  return v;
}
function classLabel(key) {
  if (key === ALL_CLASS_KEY) return 'All';
  return key;
}
// Exact matching: a specific class tab shows only files of that class.
// "All classes" is a general overview tab showing only files tagged All.
function matchesClassFilter(f, selected) {
  if (selected === 'all') return isAllClass(f);
  return classKey(f) === selected;
}
function classSort(a, b) {
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
}
// Sort by class, then sender surname/name, then newest first.
function sortFiles(files) {
  return [...files].sort((x, y) => {
    const byClass = classSort(classLabel(classKey(x)), classLabel(classKey(y)));
    if (byClass) return byClass;
    const sx = ((x.sender_surname || '') + ' ' + (x.sender_name || '')).trim();
    const sy = ((y.sender_surname || '') + ' ' + (y.sender_name || '')).trim();
    const bySender = sx.localeCompare(sy, undefined, { sensitivity: 'base' });
    if (bySender) return bySender;
    return new Date(y.modified || 0) - new Date(x.modified || 0);
  });
}
function mainTabFiles() {
  return hostFilesCache.filter(f => (f.origin || 'host') === currentTab);
}
function visibleFiles() {
  return sortFiles(mainTabFiles().filter(f => matchesClassFilter(f, currentClass)));
}
// Render "All classes" + one sub-tab per class present (with counts),
// so a class that appears more than once gets its own tab in both views.
function buildClassTabs(container, files, selected, onPick) {
  container.replaceChildren();
  if (!files.length) { container.style.display = 'none'; return; }
  container.style.display = '';
  const counts = new Map();
  let allTaggedCount = 0;
  for (const f of files) {
    if (isAllClass(f)) { allTaggedCount++; continue; }  // only in All classes.
    counts.set(classKey(f), (counts.get(classKey(f)) || 0) + 1);
  }
  const keys = [...counts.keys()].sort((a, b) => classSort(classLabel(a), classLabel(b)));
  const make = (key, label, count) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tab' + (key === selected ? ' active' : '');
    btn.textContent = label + ' (' + count + ')';
    btn.setAttribute('role', 'tab');
    btn.addEventListener('click', () => onPick(key));
    container.appendChild(btn);
  };
  make('all', 'All classes', allTaggedCount);
  for (const key of keys) make(key, classLabel(key), counts.get(key));
}
function renderClassTabs() {
  const files = mainTabFiles();
  if (currentClass !== 'all' && !files.some(f => classKey(f) === currentClass)) currentClass = 'all';
  buildClassTabs(classTabsEl, files, currentClass, key => { currentClass = key; renderList(); });
}

// General-info panel shown at the top of the "All classes" tab: counts
// per class for this section's files, plus how many are tagged All.
function makeOverview(files) {
  const wrap = document.createElement('div');
  wrap.className = 'overview';
  const title = document.createElement('div');
  title.className = 'name';
  title.textContent = 'General — all classes';
  const allCount = files.filter(isAllClass).length;
  const sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = files.length
    ? (files.length - allCount) + ' file(s) across classes · ' + allCount + ' tagged All (listed below). Open a class tab to see that class’s files.'
    : 'No files in this section yet. Files tagged All will be listed here.';
  wrap.append(title, sub);
  const grid = document.createElement('div');
  grid.className = 'overview-grid';
  const labels = new Set(classesCache);
  for (const f of files) if (!isAllClass(f)) labels.add(classLabel(classKey(f)));
  const sorted = [...labels].sort(classSort);
  if (!sorted.length) {
    const chip = document.createElement('div');
    chip.className = 'stat-chip';
    chip.textContent = 'No classes yet';
    grid.appendChild(chip);
  }
  for (const label of sorted) {
    const n = files.filter(f => !isAllClass(f) && classLabel(classKey(f)) === label).length;
    const chip = document.createElement('div');
    chip.className = 'stat-chip';
    chip.textContent = label + ': ' + n;
    grid.appendChild(chip);
  }
  wrap.appendChild(grid);
  return wrap;
}

function switchTab(tab) {
  currentTab = tab;
  currentClass = 'all';
  hostTabBtn.classList.toggle('active', tab === 'host');
  userTabBtn.classList.toggle('active', tab === 'user');
  classesTabBtn.classList.toggle('active', tab === 'classes');
  const isClasses = tab === 'classes';
  classesPanelEl.hidden = !isClasses;
  classTabsEl.hidden = isClasses;
  listEl.hidden = isClasses;
  listToolbarRowEl.hidden = isClasses;
  if (isClasses) { renderClassesPanel(); }
  else { renderList(); }
}
hostTabBtn.addEventListener('click', () => switchTab('host'));
userTabBtn.addEventListener('click', () => switchTab('user'));
classesTabBtn.addEventListener('click', () => switchTab('classes'));

function renderList() {
  const hostCount = hostFilesCache.filter(f => (f.origin || 'host') === 'host').length;
  const userCount = hostFilesCache.length - hostCount;
  hostTabBtn.textContent = 'Host uploads (' + hostCount + ')';
  userTabBtn.textContent = 'User uploads (' + userCount + ')';
  if (currentTab === 'classes') return;
  renderClassTabs();
  const files = visibleFiles();
  const label = currentTab === 'host' ? 'Host uploads' : 'User uploads';
  const scopeLabel = label + (currentClass !== 'all' ? ' · ' + classLabel(currentClass) : '');
  listTitleEl.textContent = scopeLabel;
  downloadAllBtn.disabled = !hostFilesCache.length;
  deleteAllBtn.disabled = !files.length;
  downloadAllBtn.title = 'Download ALL files (both tabs) as a .zip';
  deleteAllBtn.title = 'Delete all files in ' + scopeLabel;
  listEl.replaceChildren();
  if (currentClass === 'all') listEl.appendChild(makeOverview(mainTabFiles()));
  if (!files.length) {
    const p = document.createElement('p');
    p.textContent = currentClass === 'all'
      ? 'No files tagged All yet — pick a class tab above to see that class’s files.'
      : (currentTab === 'host'
        ? 'No host uploads in this class yet — files you drop above will appear here.'
        : 'No user uploads in this class yet — files sent via the form will appear here.');
    listEl.appendChild(p);
    return;
  }
  for (const f of files) {
    const row = document.createElement('div');
    row.className = 'file';

    const meta = document.createElement('div');
    meta.className = 'meta';
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = f.name;  // textContent: filenames can't inject markup
    const sub = document.createElement('div');
    sub.className = 'sub';
    const when = f.modified ? new Date(f.modified).toLocaleString() : '';
    sub.textContent = fmtSize(f.size) + (when ? ' · ' + when : '');
    meta.append(name, sub);
    const who = [f.sender_name, f.sender_surname].filter(Boolean).join(' ');
    if (currentTab === 'user' && (who || f.sender_class || f.sender_ip)) {
      const from = document.createElement('div');
      from.className = 'sub';
      from.textContent = 'From: ' + who + (f.sender_class ? ' · Class: ' + f.sender_class : '')
        + ' · IP: ' + (f.sender_ip || 'unknown');
      meta.appendChild(from);
    }

    const dl = document.createElement('button');
    dl.textContent = 'Download';
    dl.addEventListener('click', async () => {
      const a = document.createElement('a');
      a.href = '/download/' + encodeURIComponent(f.name);
      a.download = f.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
    });

    const del = document.createElement('button');
    del.className = 'delete';
    del.textContent = 'Delete';
    del.addEventListener('click', async () => {
      if (!confirm('Delete "' + f.name + '"?')) return;
      await fetch('/api/files/' + encodeURIComponent(f.name), { method: 'DELETE' });
      refreshList();
    });

    row.append(fileBadge(f), meta, dl);
    if (IS_HOST) row.append(del);
    listEl.appendChild(row);
  }
}

downloadAllBtn.addEventListener('click', () => {
  const a = document.createElement('a');
  // No ?origin= parameter: always zips EVERY file (both tabs).
  a.href = '/download-all';
  a.download = 'files.zip';
  document.body.appendChild(a);
  a.click();
  a.remove();
});

deleteAllBtn.addEventListener('click', async () => {
  const label = currentTab === 'host' ? 'Host uploads' : 'User uploads';
  const scopeLabel = label + (currentClass !== 'all' ? ' · ' + classLabel(currentClass) : '');
  if (!confirm('Delete ALL files in ' + scopeLabel + ' (' + visibleFiles().length + ')? This cannot be undone.')) return;
  // In the general All classes tab, "Delete all" means the All-tagged files.
  const classParam = currentClass === 'all' ? 'All' : currentClass;
  let url = '/api/files?origin=' + currentTab + '&class=' + encodeURIComponent(classParam);
  await fetch(url, { method: 'DELETE' });
  refreshList();
});

function populateClassSelects() {
  const addOptions = (select, firstValue, firstLabel, includeAll = true) => {
    const prev = select.value;
    select.replaceChildren();
    const first = document.createElement('option');
    first.value = firstValue;
    first.textContent = firstLabel;
    select.appendChild(first);
    for (const cls of classesCache) {
      const opt = document.createElement('option');
      opt.value = cls;
      opt.textContent = cls;
      select.appendChild(opt);
    }
    // Built-in extra choice for everyone: files tagged All appear only in All classes.
    if (includeAll) {
      const allOpt = document.createElement('option');
      allOpt.value = 'All';
      allOpt.textContent = 'All';
      select.appendChild(allOpt);
    }
    if (prev === 'All' || classesCache.includes(prev)) select.value = prev;
    else if (prev === firstValue) select.value = firstValue;
  };
  addOptions(gClassEl, '', 'Choose a class…');
  // Host selector: All is the first/default option, no "No class".
  addOptions(hostClassSelectEl, 'All', 'All', false);
}

async function loadClasses() {
  try {
    const res = await fetch('/api/classes');
    const data = await res.json();
    classesCache = Array.isArray(data) ? data : (data.classes || []);
  } catch {
    classesCache = [];
  }
  classesTabBtn.textContent = 'Classes (' + classesCache.length + ')';
  populateClassSelects();
  renderClassesPanel();
  if (currentTab !== 'classes') {
    if (IS_HOST) renderList(); else renderGuestHostList();
  }
  return classesCache;
}

function renderClassesPanel() {
  classesListEl.replaceChildren();
  if (!classesCache.length) {
    const p = document.createElement('p');
    p.textContent = 'No classes yet — add one above.';
    classesListEl.appendChild(p);
    return;
  }
  for (const cls of classesCache) {
    const row = document.createElement('div');
    row.className = 'file';
    const badge = document.createElement('div');
    badge.className = 'file-icon doc';
    badge.textContent = cls.slice(0, 4).toUpperCase();
    const meta = document.createElement('div');
    meta.className = 'meta';
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = cls;
    const sub = document.createElement('div');
    sub.className = 'sub';
    const n = hostFilesCache.filter(f => (f.origin || 'host') === 'user'
      && (f.sender_class || '').trim() === cls).length;
    sub.textContent = n + ' user upload(s)';
    meta.append(name, sub);
    const rm = document.createElement('button');
    rm.type = 'button';
    rm.className = 'delete';
    rm.textContent = 'Remove';
    rm.addEventListener('click', async () => {
      if (!confirm('Remove class "' + cls + '"? People will no longer be able to choose it for new files.')) return;
      const res = await fetch('/api/classes?name=' + encodeURIComponent(cls), { method: 'DELETE' });
      const data = await res.json().catch(() => ({}));
      classesStatusEl.textContent = res.ok ? 'Removed class ' + cls + '.' : (data.error || 'Could not remove class.');
      await loadClasses();
    });
    row.append(badge, meta, rm);
    classesListEl.appendChild(row);
  }
}

addClassForm.addEventListener('submit', async e => {
  e.preventDefault();
  const name = newClassNameEl.value.trim();
  if (!name) return;
  try {
    const res = await fetch('/api/classes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      classesStatusEl.textContent = data.error || 'Could not add class.';
      return;
    }
    newClassNameEl.value = '';
    classesStatusEl.textContent = 'Added class ' + name + '.';
    await loadClasses();
  } catch {
    classesStatusEl.textContent = 'Could not add class (network error).';
  }
});

async function refreshGuestHostFiles() {
  try {
    const res = await fetch('/api/host-files');
    const files = await res.json();
    guestHostCache = Array.isArray(files) ? files : [];
  } catch {
    guestHostListEl.textContent = 'Could not load host uploads.';
    return;
  }
  renderGuestHostList();
}

function renderGuestHostList() {
  if (guestClass !== 'all' && !guestHostCache.some(f => classKey(f) === guestClass)) guestClass = 'all';
  buildClassTabs(guestClassTabsEl, guestHostCache, guestClass, key => { guestClass = key; renderGuestHostList(); });
  let files = sortFiles(guestHostCache.filter(f => matchesClassFilter(f, guestClass)));
  guestHostListEl.replaceChildren();
  if (guestClass === 'all') guestHostListEl.appendChild(makeOverview(guestHostCache));
  if (!files.length) {
    const p = document.createElement('p');
    p.textContent = guestClass === 'all'
      ? 'No host files tagged All yet — pick a class tab above to see that class’s files.'
      : 'No host uploads in this class yet.';
    guestHostListEl.appendChild(p);
    return;
  }
  for (const f of files) {
    const row = document.createElement('div');
    row.className = 'file';
    const meta = document.createElement('div');
    meta.className = 'meta';
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = f.name;
    const sub = document.createElement('div');
    sub.className = 'sub';
    const when = f.modified ? new Date(f.modified).toLocaleString() : '';
    sub.textContent = fmtSize(f.size) + (when ? ' · ' + when : '');
    meta.append(name, sub);
    const dl = document.createElement('button');
    dl.textContent = 'Download';
    dl.addEventListener('click', () => {
      const a = document.createElement('a');
      a.href = '/download/' + encodeURIComponent(f.name);
      a.download = f.name;
      document.body.appendChild(a);
      a.click();
      a.remove();
    });
    row.append(fileBadge(f), meta, dl);
    guestHostListEl.appendChild(row);
  }
}

// Hosts load the tabs; guests get the send form + public host uploads.
// Both load the class list (guest dropdown / host Classes tab).
loadClasses();
if (IS_HOST) refreshList(); else refreshGuestHostFiles();

// Live updates: the server observes storage and pushes a generic
// 'files-changed' event (no file details) whenever anything appears,
// disappears, or the class list changes. Re-fetching goes through the
// normal permission-checked APIs, so guests never learn about user files.
try {
  const events = new EventSource('/api/events');
  events.addEventListener('files-changed', () => {
    loadClasses();
    if (IS_HOST) refreshList(); else refreshGuestHostFiles();
  });
} catch (e) { /* live updates unavailable; manual refresh still works */ }
renderGuestQueue();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalFileDrop/1.0"

    # -- helpers ---------------------------------------------------------
    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error_json(self, code, msg):
        self.send_json(code, {"error": msg})

    def is_host(self):
        """True only if the request came from this machine (loopback).

        Based on the actual TCP peer address -- headers such as
        X-Forwarded-For are never trusted, so this can't be spoofed
        by a network visitor.
        """
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def require_host(self, msg="only the host can do that"):
        """Send 403 and return False unless the request is from the host."""
        if self.is_host():
            return True
        self.send_error_json(403, msg)
        return False

    def delete_scope(self, parsed):
        """(origin_filter, class_filter) from ?origin=..&class=.. params."""
        query = urllib.parse.parse_qs(parsed.query)
        origin = query.get("origin", ["all"])[0]
        class_filter = query.get("class", [None])[0]
        return (origin if origin in ("host", "user") else None,
                class_filter if class_filter else None)

    def sender_from(self, mapping):
        """Pull sender identity (name/surname/class) out of query or form fields."""
        def first(*keys):
            for k in keys:
                v = mapping.get(k)
                if isinstance(v, list):
                    v = v[0] if v else ""
                if v and str(v).strip():
                    return str(v).strip()
            return ""
        return {
            "name": first("sender_name", "from_name"),
            "surname": first("sender_surname", "surname", "from_surname"),
            "class": first("sender_class", "class", "from_class"),
        }

    def validate_sender(self, sender):
        """Network senders must identify themselves; the host need not.

        Also stamps the origin ('host' for loopback uploads, 'user' for
        network uploads) from the actual connection -- a sender-supplied
        origin field is never trusted.
        """
        for field in ("name", "surname", "class"):
            sender[field] = (sender.get(field) or "").strip()
            if len(sender[field]) > 100:
                raise ValueError(f"{field} is too long")
        if self.is_host():
            if not any(sender[f] for f in ("name", "surname", "class")):
                sender.update({"name": "Host", "surname": "", "class": "All"})
            elif not sender["class"]:
                # No class chosen: default to the general All classes tab.
                sender["class"] = "All"
        elif not all(sender[f] for f in ("name", "surname", "class")):
            raise ValueError("name, surname and class are required")
        elif sender["class"] != "All" and sender["class"] not in load_classes():
            # Senders must pick a class the host offers (or the built-in
            # "All"), not invent one.
            raise ValueError("choose a class from the list")
        sender["origin"] = "host" if self.is_host() else "user"
        # Real sender address from the TCP peer (headers are never trusted).
        sender["ip"] = self.client_address[0] if self.client_address else ""
        return sender

    def stream_events(self):
        """SSE stream: notify open pages when stored files/classes change.

        Events are generic ('changed' with no payload data), so guests
        learn *that* something changed -- never file names or senders.
        The client re-fetches through the normal permission-checked APIs.
        """
        if self.command != "GET":
            self.send_error_json(405, "method not allowed")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            self.wfile.write(b"event: ready\ndata: connected\n\n")
            self.wfile.flush()
            with _files_cond:
                seen = _files_version
            while True:
                with _files_cond:
                    _files_cond.wait(timeout=5)
                    changed = _files_version != seen
                    seen = _files_version
                if changed:
                    self.wfile.write(b"event: files-changed\ndata: changed\n\n")
                else:
                    self.wfile.write(b": ping\n\n")  # heartbeat
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # -- routing ---------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/":
            flag = "true" if self.is_host() else "false"
            body = PAGE.replace("__IS_HOST__", flag).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        elif path == "/api/files":
            # Host sees everything; network visitors only ever get the
            # public host uploads (user uploads stay host-only).
            if self.is_host():
                self.send_json(200, list_files())
            else:
                self.send_json(200, list_files("host"))
        elif path == "/api/host-files":
            # Public alias: host uploads, visible to everyone.
            self.send_json(200, list_files("host"))
        elif path == "/api/classes":
            # Public: senders need the list to choose from.
            self.send_json(200, {"classes": load_classes()})
        elif path == "/api/events":
            self.stream_events()
        elif path == "/download-all":
            origin = urllib.parse.parse_qs(parsed.query).get("origin", ["all"])[0]
            self.download_all(origin if origin in ("host", "user") else None)
        elif path.startswith("/download/"):
            self.download(urllib.parse.unquote(path[len("/download/"):]))
        else:
            self.send_error_json(404, "not found")

    do_HEAD = do_GET

    def do_DELETE(self):
        # Only the host machine itself may delete. Network visitors
        # (LAN IP) get 403 even if they craft the request manually.
        if not self.is_host():
            self.send_error_json(403, "only the host can delete files")
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/classes" or parsed.path.startswith("/api/classes/"):
            query = urllib.parse.parse_qs(parsed.query)
            name = (query.get("name") or [""])[0] or \
                urllib.parse.unquote(parsed.path[len("/api/classes/"):])
            try:
                removed, classes = remove_class(name)
                self.send_json(200, {"removed": removed, "classes": classes})
            except KeyError:
                self.send_error_json(404, "class not found")
            except ValueError as e:
                self.send_error_json(400, str(e))
        elif parsed.path == "/api/files":
            origin, class_filter = self.delete_scope(parsed)
            self.send_json(200, {"deleted_all": delete_all_files(origin, class_filter)})
        elif parsed.path.startswith("/api/files/"):
            name = urllib.parse.unquote(parsed.path[len("/api/files/"):])
            path = resolve(name)
            if path is None or not path.is_file():
                self.send_error_json(404, "not found")
                return
            path.unlink()
            forget_sender(path.name)
            self.send_json(200, {"deleted": path.name})
        else:
            self.send_error_json(404, "not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/classes":
            # Host-only: add a class senders can choose.
            if not self.require_host("only the host can manage classes"):
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                name = ""
                if raw:
                    try:
                        name = str(json.loads(raw.decode("utf-8")).get("name", ""))
                    except (ValueError, AttributeError, UnicodeDecodeError):
                        name = ""
                if not name:
                    query = urllib.parse.parse_qs(parsed.query)
                    name = (query.get("name") or [""])[0]
                self.send_json(201, {"classes": add_class(name)})
            except ValueError as e:
                self.send_error_json(400, str(e))
            except Exception as e:
                self.send_error_json(500, str(e))
            return
        if parsed.path == "/api/delete-all":
            if self.require_host("only the host can delete files"):
                origin, class_filter = self.delete_scope(parsed)
                self.send_json(200, {"deleted_all": delete_all_files(origin, class_filter)})
            return
        if parsed.path != "/api/upload":
            self.send_error_json(404, "not found")
            return
        ctype = self.headers.get("Content-Type", "")
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if ctype.startswith("multipart/form-data"):
                stored = self.handle_multipart(ctype, self.sender_from(query))
                if not stored:
                    self.send_error_json(400, "no file part found")
                    return
                self.send_json(201, {"files": stored})
            else:
                # Raw body: filename from ?name=... or X-Filename header.
                # Sender identity from ?sender_name=&sender_surname=&sender_class=
                sender = self.validate_sender(self.sender_from(query))
                raw_name = (query.get("name") or query.get("filename") or
                            [self.headers.get("X-Filename", "")])[0]
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0 and not raw_name:
                    self.send_error_json(400, "missing filename")
                    return
                stored, size = save_stream(self.rfile, length, raw_name)
                record_sender(stored, sender)
                replaced = replace_previous_user_uploads(stored, sender)
                self.send_json(201, {"name": stored, "size": size, "sender": sender,
                                     "replaced": replaced})
        except ValueError as e:
            self.send_error_json(400, str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # keep server alive, report plainly
            self.send_error_json(500, str(e))

    # -- uploads ---------------------------------------------------------
    def handle_multipart(self, ctype, sender=None):
        """Support `curl -F file=@x` / browser FormData as well as raw POST.

        Reads the whole body (fine for a localhost tool); raw uploads from
        the page itself are streamed and never buffered like this.
        Text fields (sender_name/sender_surname/sender_class) are collected
        and validated before any file is saved.
        """
        m = re.search(r"boundary=(?:\"([^\"]+)\"|([^;]+))", ctype)
        if not m:
            raise ValueError("missing multipart boundary")
        boundary = (m.group(1) or m.group(2)).strip().encode()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        fields = {}
        file_parts = []  # (filename, bytes)
        for part in body.split(b"--" + boundary):
            head, sep, data = part.partition(b"\r\n\r\n")
            if not sep:
                head, sep, data = part.partition(b"\n\n")
            if not sep:
                continue
            head_text = head.decode("utf-8", "replace")
            # Strip the CRLF that precedes the next boundary.
            if data.endswith(b"\r\n"):
                data = data[:-2]
            elif data.endswith(b"\n"):
                data = data[:-1]
            nm = re.search(r'name="([^"]+)"', head_text, re.I)
            fm = re.search(
                r'filename\*?=(?:UTF-8\'\'|")?([^"\r\n;]+)"?', head_text, re.I)
            if fm and nm:
                file_parts.append(
                    (urllib.parse.unquote(fm.group(1).strip()), data))
            elif nm:
                fields[nm.group(1)] = data.decode("utf-8", "replace")
        merged = dict(sender or {})
        for k, v in self.sender_from(fields).items():
            if v:
                merged[k] = v
        sender = self.validate_sender(merged)
        if sender.get("origin") == "user" and len(file_parts) > 1:
            raise ValueError("only 1 file can be sent")
        stored = []
        for filename, data in file_parts:
            name, size = save_bytes(data, filename)
            record_sender(name, sender)
            replaced = replace_previous_user_uploads(name, sender)
            stored.append({"name": name, "size": size, "sender": sender,
                           "replaced": replaced})
        return stored

    # -- downloads -------------------------------------------------------
    def download(self, raw_name):
        path = resolve(raw_name)
        if path is None or not path.is_file() \
                or path.name in INTERNAL_STORAGE_FILES:
            self.send_error_json(404, "not found")
            return
        # Host uploads are public (everyone may download them); user
        # uploads are host-only.
        if not self.is_host():
            sender = load_metadata().get(path.name, {})
            if file_origin(sender) != "host":
                self.send_error_json(403, "only the host can download this file")
                return
        size = path.stat().st_size
        quoted = urllib.parse.quote(path.name)
        # Headers must be latin-1 safe: ASCII fallback in filename=,
        # the real (unicode) name percent-encoded in filename*= (RFC 5987).
        ascii_name = (path.name.encode("ascii", "replace").decode("ascii")
                      .replace('"', "_").replace("\\", "_"))
        disposition = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quoted}"
        digest = os.urandom(8).hex()
        self.send_response(200)
        self.send_header("Content-Type",
                         mimetypes.guess_type(path.name)[0] or "application/octet-stream")
        self.send_header("Content-Disposition", disposition)
        self.send_header("Content-Length", str(size))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("ETag", f'"{digest}-{size}"')
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def download_all(self, origin_filter=None):
        """Host-only: stream stored files (optionally one origin) as one .zip."""
        if not self.require_host("only the host can download files"):
            return
        files = list_files(origin_filter)
        if not files:
            self.send_error_json(404, "no files to download")
            return
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-download-",
                                        suffix=".zip", dir=BASE_DIR)
        os.close(fd)
        try:
            with zipfile.ZipFile(tmp_name, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in files:
                    zf.write(STORAGE_DIR / f["name"], arcname=f["name"])
            size = os.path.getsize(tmp_name)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="files-{stamp}.zip"')
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command == "HEAD":
                return
            try:
                with open(tmp_name, "rb") as fh:
                    while True:
                        chunk = fh.read(CHUNK)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
        finally:
            Path(tmp_name).unlink(missing_ok=True)


def lan_ip():
    """Best-effort LAN IPv4 address of this machine, or None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # UDP connect: sends no traffic
            return s.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def main():
    threading.Thread(target=_watch_storage, daemon=True,
                     name="storage-observer").start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"Serving on http://127.0.0.1:{PORT}  (this machine)")
    ip = lan_ip()
    if HOST in ("0.0.0.0", "") and ip:
        print(f"Serving on http://{ip}:{PORT}  (other devices on this network)")
    print(f"Storage: {STORAGE_DIR}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
