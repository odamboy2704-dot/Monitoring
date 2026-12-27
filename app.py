import os
import re
import uuid
import sqlite3
import hashlib
import secrets
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory, abort

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "monitoring.db")

ADMIN_CODE = os.environ.get("ADMIN_CODE", "Matematik20")
ALLOWED_EXT = {".mp4", ".webm", ".mov", ".ogg", ".m4v"}

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024  # 500 MB limit


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    computed = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return secrets.compare_digest(computed, digest)


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            username TEXT NOT NULL UNIQUE,
            phone TEXT DEFAULT '',
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS videos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            source_type TEXT NOT NULL, -- 'upload' | 'url'
            video_url TEXT DEFAULT '',
            file_name TEXT DEFAULT '',
            file_size INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS watch_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            video_id INTEGER NOT NULL,
            seconds_watched INTEGER NOT NULL DEFAULT 0,
            watched_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(video_id) REFERENCES videos(id) ON DELETE CASCADE
        )
    """)

    # Seed demo user if empty
    cur.execute("SELECT COUNT(*) AS c FROM users")
    if cur.fetchone()["c"] == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            "INSERT INTO users (full_name, username, phone, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            ("Sardorbek Karimov", "sardor", "+998 90 123 45 67", hash_password("1234"), now),
        )
        cur.execute(
            "INSERT INTO users (full_name, username, phone, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            ("Madina Rustamova", "madina", "+998 91 765 43 21", hash_password("1234"), now),
        )

    # Seed demo videos if empty
    cur.execute("SELECT COUNT(*) AS c FROM videos")
    if cur.fetchone()["c"] == 0:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cur.execute(
            "INSERT INTO videos (title, description, source_type, video_url, file_name, file_size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "1-dars: Kvadrat tenglamalar va tahlili",
                "Prezident maktabi va imtihonlarga tayyorgarlik uchun asosiy mavzu.",
                "url",
                "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
                "",
                0,
                now,
            ),
        )
        cur.execute(
            "INSERT INTO videos (title, description, source_type, video_url, file_name, file_size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "2-dars: Funksiya grafiklari (Demo MP4)",
                "Ochiq test MP4 oqimi orqali ko'rish monitoringini tekshirish.",
                "url",
                "https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/BigBuckBunny.mp4",
                "",
                0,
                now,
            ),
        )

    # Seed demo watch logs if empty
    cur.execute("SELECT COUNT(*) AS c FROM watch_logs")
    if cur.fetchone()["c"] == 0:
        cur.execute("SELECT id FROM users ORDER BY id ASC")
        users = [r["id"] for r in cur.fetchall()]
        cur.execute("SELECT id FROM videos ORDER BY id ASC")
        videos = [r["id"] for r in cur.fetchall()]
        if len(users) >= 2 and len(videos) >= 2:
            samples = [
                (users[0], videos[0], 420, "2026-12-26 14:10:00"),
                (users[0], videos[1], 185, "2026-12-26 16:40:00"),
                (users[1], videos[0], 610, "2026-12-27 09:20:00"),
            ]
            cur.executemany(
                "INSERT INTO watch_logs (user_id, video_id, seconds_watched, watched_at) VALUES (?, ?, ?, ?)",
                samples,
            )

    conn.commit()
    conn.close()


def get_auth_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1].strip()
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        """
        SELECT u.id, u.full_name, u.username, u.phone, u.created_at
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (token,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def require_admin():
    code = request.headers.get("X-Admin-Code", "").strip()
    if code != ADMIN_CODE:
        abort(403, description="Admin kodi noto'g'ri.")


@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    safe_name = os.path.basename(filename)
    full_path = os.path.join(UPLOAD_DIR, safe_name)
    if not os.path.isfile(full_path):
        abort(404)
    return send_from_directory(UPLOAD_DIR, safe_name, conditional=True)


# ---------------- AUTH ----------------
@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    username = (data.get("username") or "").strip().lower()
    phone = (data.get("phone") or "").strip()
    password = data.get("password") or ""

    if len(full_name) < 2 or len(username) < 3 or len(password) < 4:
        return jsonify({"error": "Ism, login (kamida 3 belgi) va parol (kamida 4 belgi) kiriting."}), 400
    if not re.match(r"^[a-z0-9_.-]+$", username):
        return jsonify({"error": "Login faqat lotin harflari, raqam va _, ., - dan iborat bo'lsin."}), 400

    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "Bu login allaqachon band."}), 409

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (full_name, username, phone, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
        (full_name, username, phone, hash_password(password), now),
    )
    user_id = cur.lastrowid
    token = secrets.token_hex(32)
    cur.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)", (token, user_id, now))
    conn.commit()
    user = dict(conn.execute("SELECT id, full_name, username, phone, created_at FROM users WHERE id = ?", (user_id,)).fetchone())
    conn.close()
    return jsonify({"token": token, "user": user}), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        conn.close()
        return jsonify({"error": "Login yoki parol noto'g'ri."}), 401

    token = secrets.token_hex(32)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)", (token, row["id"], now))
    conn.commit()
    user = {
        "id": row["id"],
        "full_name": row["full_name"],
        "username": row["username"],
        "phone": row["phone"],
        "created_at": row["created_at"],
    }
    conn.close()
    return jsonify({"token": token, "user": user})


@app.get("/api/auth/me")
def me():
    user = get_auth_user()
    if not user:
        return jsonify({"error": "Avtorizatsiya talab qilinadi."}), 401
    return jsonify({"user": user})


# ---------------- VIDEOS ----------------
@app.get("/api/videos")
def list_videos():
    conn = get_db()
    rows = conn.execute(
        """
        SELECT v.*,
               COALESCE(SUM(w.seconds_watched), 0) AS total_seconds,
               COUNT(DISTINCT w.user_id) AS viewers_count
        FROM videos v
        LEFT JOIN watch_logs w ON w.video_id = v.id
        GROUP BY v.id
        ORDER BY v.id DESC
        """
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        item = dict(r)
        if item["source_type"] == "upload" and item["file_name"]:
            item["stream_url"] = f"/uploads/{item['file_name']}"
        else:
            item["stream_url"] = item["video_url"]
        result.append(item)
    return jsonify({"videos": result})


@app.post("/api/admin/verify")
def admin_verify():
    data = request.get_json(silent=True) or {}
    code = (data.get("code") or "").strip()
    if code != ADMIN_CODE:
        return jsonify({"error": "Admin kodi noto'g'ri."}), 403
    return jsonify({"ok": True})


@app.post("/api/admin/videos")
def admin_add_video():
    require_admin()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if request.content_type and "multipart/form-data" in request.content_type:
        title = (request.form.get("title") or "").strip()
        description = (request.form.get("description") or "").strip()
        source_type = (request.form.get("source_type") or "upload").strip()
        if not title:
            return jsonify({"error": "Video sarlavhasi majburiy."}), 400

        if source_type == "file":
            file = request.files.get("video_file")
            if not file or not file.filename:
                return jsonify({"error": "Video fayl tanlanmadi."}), 400
            ext = os.path.splitext(file.filename)[1].lower()
            if ext not in ALLOWED_EXT:
                return jsonify({"error": "Faqat MP4, WEBM, MOV, OGG, M4V fayllar ruxsat etiladi."}), 400
            safe_name = f"{uuid.uuid4().hex}{ext}"
            save_path = os.path.join(UPLOAD_DIR, safe_name)
            file.save(save_path)
            size = os.path.getsize(save_path)

            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO videos (title, description, source_type, video_url, file_name, file_size, created_at) VALUES (?, ?, 'upload', '', ?, ?, ?)",
                (title, description, safe_name, size, now),
            )
            vid = cur.lastrowid
            conn.commit()
            conn.close()
            return jsonify({"id": vid, "message": "Video fayl yuklandi."}), 201
        else:
            video_url = (request.form.get("video_url") or "").strip()
            if not video_url:
                return jsonify({"error": "Video havolasi majburiy."}), 400
            conn = get_db()
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO videos (title, description, source_type, video_url, file_name, file_size, created_at) VALUES (?, ?, 'url', ?, '', 0, ?)",
                (title, description, video_url, now),
            )
            vid = cur.lastrowid
            conn.commit()
            conn.close()
            return jsonify({"id": vid, "message": "Video havola qo'shildi."}), 201

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    description = (data.get("description") or "").strip()
    video_url = (data.get("video_url") or "").strip()
    if not title or not video_url:
        return jsonify({"error": "Sarlavha va havola majburiy."}), 400

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO videos (title, description, source_type, video_url, file_name, file_size, created_at) VALUES (?, ?, 'url', ?, '', 0, ?)",
        (title, description, video_url, now),
    )
    vid = cur.lastrowid
    conn.commit()
    conn.close()
    return jsonify({"id": vid, "message": "Video qo'shildi."}), 201


@app.delete("/api/admin/videos/<int:video_id>")
def admin_delete_video(video_id):
    require_admin()
    conn = get_db()
    row = conn.execute("SELECT * FROM videos WHERE id = ?", (video_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Video topilmadi."}), 404

    if row["source_type"] == "upload" and row["file_name"]:
        path = os.path.join(UPLOAD_DIR, os.path.basename(row["file_name"]))
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass

    conn.execute("DELETE FROM watch_logs WHERE video_id = ?", (video_id,))
    conn.execute("DELETE FROM videos WHERE id = ?", (video_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------------- WATCH TRACKING ----------------
@app.post("/api/watch/log")
def log_watch():
    user = get_auth_user()
    if not user:
        return jsonify({"error": "Avtorizatsiya talab qilinadi."}), 401

    data = request.get_json(silent=True) or {}
    video_id = data.get("video_id")
    seconds = int(data.get("seconds_watched") or 0)
    if not video_id or seconds <= 0:
        return jsonify({"error": "Noto'g'ri ma'lumot."}), 400
    seconds = min(seconds, 300)

    conn = get_db()
    vid_row = conn.execute("SELECT id FROM videos WHERE id = ?", (video_id,)).fetchone()
    if not vid_row:
        conn.close()
        return jsonify({"error": "Video topilmadi."}), 404

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO watch_logs (user_id, video_id, seconds_watched, watched_at) VALUES (?, ?, ?, ?)",
        (user["id"], int(video_id), seconds, now),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ---------------- ADMIN ANALYTICS ----------------
@app.get("/api/admin/overview")
def admin_overview():
    require_admin()
    conn = get_db()

    total_users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    total_videos = conn.execute("SELECT COUNT(*) AS c FROM videos").fetchone()["c"]
    total_seconds = conn.execute("SELECT COALESCE(SUM(seconds_watched), 0) AS s FROM watch_logs").fetchone()["s"]
    total_sessions = conn.execute("SELECT COUNT(*) AS c FROM watch_logs").fetchone()["c"]

    users = [dict(r) for r in conn.execute("SELECT id, full_name, username, phone, created_at FROM users ORDER BY id DESC").fetchall()]
    videos = [dict(r) for r in conn.execute("SELECT id, title, source_type, file_size, created_at FROM videos ORDER BY id DESC").fetchall()]

    # Per-user breakdown
    user_breakdown = []
    for u in users:
        rows = conn.execute(
            """
            SELECT v.id AS video_id, v.title,
                   COALESCE(SUM(w.seconds_watched), 0) AS total_seconds,
                   COUNT(w.id) AS sessions_count,
                   MAX(w.watched_at) AS last_watched
            FROM watch_logs w
            JOIN videos v ON v.id = w.video_id
            WHERE w.user_id = ?
            GROUP BY v.id
            ORDER BY total_seconds DESC
            """,
            (u["id"],),
        ).fetchall()
        items = [dict(r) for r in rows]
        u_total = sum(x["total_seconds"] for x in items)
        user_breakdown.append({
            **u,
            "total_seconds": u_total,
            "videos": items,
        })

    # Per-video breakdown
    video_breakdown = []
    for v in videos:
        rows = conn.execute(
            """
            SELECT u.id AS user_id, u.full_name, u.username, u.phone,
                   COALESCE(SUM(w.seconds_watched), 0) AS total_seconds,
                   COUNT(w.id) AS sessions_count,
                   MAX(w.watched_at) AS last_watched
            FROM watch_logs w
            JOIN users u ON u.id = w.user_id
            WHERE w.video_id = ?
            GROUP BY u.id
            ORDER BY total_seconds DESC
            """,
            (v["id"],),
        ).fetchall()
        items = [dict(r) for r in rows]
        v_total = sum(x["total_seconds"] for x in items)
        video_breakdown.append({
            **v,
            "total_seconds": v_total,
            "viewers": items,
        })

    # Detailed logs
    logs = [
        dict(r)
        for r in conn.execute(
            """
            SELECT w.id, w.seconds_watched, w.watched_at,
                   u.full_name, u.username, u.phone,
                   v.title AS video_title
            FROM watch_logs w
            JOIN users u ON u.id = w.user_id
            JOIN videos v ON v.id = w.video_id
            ORDER BY w.id DESC
            LIMIT 300
            """
        ).fetchall()
    ]

    conn.close()
    return jsonify({
        "summary": {
            "total_users": total_users,
            "total_videos": total_videos,
            "total_seconds": total_seconds,
            "total_sessions": total_sessions,
        },
        "users": users,
        "user_breakdown": user_breakdown,
        "video_breakdown": video_breakdown,
        "logs": logs,
    })


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
