# Local File Drop

A small drag-and-drop file sharing app that runs entirely on your own
computer. People on your local network send you files through a form;
only you (the host) can see, download, and delete the files they send.
Files you upload yourself are shared publicly with everyone on the network.

No accounts, no database, no dependencies — pure Python 3 standard library.

## Quick start

**Requirements:** Python 3.9 or newer (`python3 --version` to check).
On Windows, use `py` instead of `python3` in the commands below.

```bash
git clone https://github.com/kacper1910kociszewski/local-file-drop.git
cd local-file-drop
python3 server.py
```

Then open:

- **On this machine (host):** <http://127.0.0.1:2137>
- **On other devices on the same network:** `http://<this-machine-LAN-IP>:2137`
  — the server prints the LAN address when it starts

Stop the server with `Ctrl+C`.

### Options

```bash
PORT=8080 python3 server.py            # use a different port
HOST=127.0.0.1 python3 server.py       # host machine only (no LAN access)
PORT=8080 HOST=127.0.0.1 python3 server.py
```

## How it works

**Senders** (network visitors) see a form: name, surname, a class chosen
from a dropdown, and one file (drag & drop or picker). They never see a
file list — submitted files are visible to the host only. Each sender can
have **only one file** at a time: sending again (same name + surname)
replaces their previous file.

**The host** sees two upload tabs plus a Classes tab:

- **Host uploads** — files the host dropped in. Public: everyone on the
  network can see and download them.
- **User uploads** — files sent through the form. Host-only, each showing
  who sent it (name, surname, class, and **IP address**).
- **Classes** — manage the class list (add/remove). Seeded with
  `1IP`–`5IP`; senders must pick one of these (or the built-in **All**).

Inside each uploads tab, files are grouped by class sub-tabs, sorted by
class → sender → newest:

- a file tagged with a class (e.g. `1IP`) appears **only** in that class tab
- **All classes** is a general overview tab (per-class counts) listing
  only files explicitly tagged **All** — it is not a dump of every file
- the host upload box has a class selector (defaults to **All**) so host
  files can be filed under a class too

The host can download/delete files individually, **Download all**
(everything, as one `.zip`), or **Delete all** for the visible tab/class.
Only the host can delete.

Open pages update **live**: a background observer watches the storage
folder and pushes an event (Server-Sent Events) whenever a file appears,
disappears, or the class list changes — no manual refreshes.

## Files & data

| Path | What it is |
|---|---|
| `server.py` | The whole app (server + page) |
| `storage/` | Uploaded files (created automatically; git-ignored) |
| `metadata.json` | Who sent what (name, surname, class, IP) — git-ignored |
| `classes.json` | The class list senders can choose from (seeded if missing) |

Uploaded files and sender metadata are local runtime data and are
deliberately **not** committed to git (see `.gitignore`).

## API summary

| Route | Description |
|---|---|
| `GET /` | Page (host manager, or send form for visitors) |
| `POST /api/upload?name=<file>&sender_name=..&sender_surname=..&sender_class=..` | Send a file (raw body or multipart) |
| `GET /api/files` | File list — host gets all, visitors only host uploads |
| `GET /api/host-files` | Public host uploads |
| `GET /download/<name>` | Download a file (user uploads: host only) |
| `GET /download-all` | Host only: everything as a `.zip` |
| `GET /api/classes` / `POST` / `DELETE` | List / add / remove classes (manage = host only) |
| `DELETE /api/files/<name>`, `DELETE /api/files?origin=..&class=..` | Host only: delete files |
| `GET /api/events` | SSE stream pushing `files-changed` events |

## Security notes

- There is **no password**. Anyone who can reach port 2137 on your LAN can
  submit a file (with any name/class they type), and can see/download the
  host uploads. User uploads and all deletions are restricted to the host
  machine (`127.0.0.1`) by the server.
- Only run it on networks you trust. **Never** expose it to the internet
  (no port forwarding / tunnels) without adding authentication first.
- Sender IP addresses are recorded from the actual connection (headers
  are never trusted) and kept only in the local `metadata.json`.

## Troubleshooting

- **Port already in use:** run with another port, e.g. `PORT=8080 python3 server.py`.
- **Other device can't connect:** it must be on the same network, and this
  machine's firewall may need to allow incoming connections for Python.
  Use the LAN address printed at startup.
- **`python3` not found:** install Python 3 from <https://www.python.org>
  (on Windows, tick “Add to PATH” during setup).
