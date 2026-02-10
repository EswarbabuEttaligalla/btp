"""
Main Application - ECC Three-Party Authentication Protocol Demo
- Port 4000: Smartphone User Interface
- Port 6000: Protocol Monitoring Dashboard
"""

import json
import copy
import hashlib
import secrets
import time
import threading
import os
import socket
import traceback
from functools import wraps
from collections import defaultdict, deque
from threading import RLock
from flask import Flask, render_template, request, jsonify, session, g, redirect, has_request_context
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, DuplicateKeyError
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash
from ecc_protocol import (
    hash_password,
    encrypt_data,
    decrypt_data,
    run_full_protocol,
    EllipticCurve,
    DEMO_CURVE,
    ECPoint,
    ec_multiply,
)

# ─── App Setup ───────────────────────────────────────────────────────────────

USER_PORT = int(os.getenv("USER_APP_PORT", "4000"))
DEFAULT_MONITOR_PORT = int(os.getenv("MONITOR_APP_PORT", "6060"))
ACTIVE_MONITOR_PORT = DEFAULT_MONITOR_PORT
# Default to running smartphone + dashboard together.
MONITOR_ENABLED = os.getenv("ENABLE_MONITOR_DASHBOARD", "true").lower() == "true"
PUBLIC_MONITOR_ACCESS = os.getenv("PUBLIC_MONITOR_ACCESS", "false").lower() == "true"


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        value = int(os.getenv(name, str(default)).strip())
    except Exception:
        value = int(default)
    return max(minimum, value)


APP_ENV = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "production")).strip().lower()
IS_DEVELOPMENT_MODE = APP_ENV in {"dev", "development", "local", "test"}

# IDS + OTP policy (defaults target strong secure behavior).
SECURITY_MAX_FAILED_ATTEMPTS = _env_int("SECURITY_MAX_FAILED_ATTEMPTS", 5)
SECURITY_ACCOUNT_LOCK_SECONDS = _env_int("SECURITY_ACCOUNT_LOCK_SECONDS", 1800)
OTP_VERIFY_MAX_ATTEMPTS = _env_int("OTP_VERIFY_MAX_ATTEMPTS", SECURITY_MAX_FAILED_ATTEMPTS)
OTP_BLOCK_SECONDS = _env_int("OTP_BLOCK_SECONDS", SECURITY_ACCOUNT_LOCK_SECONDS)
OTP_RESEND_LIMIT = _env_int("OTP_RESEND_LIMIT", 3)
OTP_EXPIRY_SECONDS = _env_int("OTP_EXPIRY_SECONDS", 300)
OTP_VERIFIED_SECONDS = _env_int("OTP_VERIFIED_SECONDS", 900)
MAX_SECRET_CACHE_PER_USER = _env_int("MAX_SECRET_CACHE_PER_USER", 20)

# Chromium/Firefox block certain ports (for example 6000) as unsafe.
UNSAFE_BROWSER_PORTS = {
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 77, 79,
    87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135,
    137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531,
    532, 540, 548, 554, 556, 563, 587, 601, 636, 993, 995, 1719, 1720, 1723,
    2049, 3659, 4045, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
    6697, 10080,
}


def _is_browser_safe_port(port: int) -> bool:
    return port not in UNSAFE_BROWSER_PORTS


def _is_port_available(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Check against all interfaces because monitor binds 0.0.0.0.
        sock.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _select_monitor_port() -> int:
    if _is_browser_safe_port(DEFAULT_MONITOR_PORT) and _is_port_available(DEFAULT_MONITOR_PORT):
        return DEFAULT_MONITOR_PORT

    # Prefer browser-safe fallback range near 6060 to avoid blocked ports such as 6000.
    for candidate in range(6060, 6100):
        if _is_browser_safe_port(candidate) and _is_port_available(candidate):
            return candidate

    for candidate in range(DEFAULT_MONITOR_PORT + 1, DEFAULT_MONITOR_PORT + 200):
        if _is_browser_safe_port(candidate) and _is_port_available(candidate):
            return candidate
    raise RuntimeError("No free monitor port found in the fallback range")

# User App (port 4000)
shared_secret = os.getenv("APP_SESSION_SECRET") or secrets.token_hex(32)
user_app = Flask(__name__, template_folder='templates', static_folder='static')
user_app.secret_key = shared_secret
# Local development in this project uses HTTP localhost (ports 4000/6000).
# Force non-secure cookies so browser sends session cookies and auth works.
session_cookie_secure = False
user_app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=session_cookie_secure,
    PERMANENT_SESSION_LIFETIME=1800
)
CORS(
    user_app,
    resources={
        r"/api/*": {
            "origins": [
                f"http://localhost:{USER_PORT}",
                f"http://127.0.0.1:{USER_PORT}",
                f"http://localhost:{DEFAULT_MONITOR_PORT}",
                f"http://127.0.0.1:{DEFAULT_MONITOR_PORT}",
            ]
        }
    },
    supports_credentials=True
)

# Monitor App (port 6000)
monitor_app = Flask(__name__, template_folder='templates', static_folder='static')
monitor_app.secret_key = shared_secret
monitor_app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Strict',
    SESSION_COOKIE_SECURE=session_cookie_secure,
    PERMANENT_SESSION_LIFETIME=1800
)
CORS(
    monitor_app,
    resources={
        r"/api/*": {
            "origins": [
                f"http://localhost:{USER_PORT}",
                f"http://127.0.0.1:{USER_PORT}",
                f"http://localhost:{DEFAULT_MONITOR_PORT}",
                f"http://127.0.0.1:{DEFAULT_MONITOR_PORT}",
            ]
        }
    },
    supports_credentials=True
)
try:
    socketio = SocketIO(monitor_app, cors_allowed_origins="*", async_mode='eventlet')
except Exception as socketio_error:
    # Eventlet can be incompatible with newer Python runtimes (for example 3.13).
    # Fall back to threading mode so auth and API endpoints still work.
    print(f"[!] SocketIO eventlet mode unavailable ({socketio_error}). Falling back to threading mode.")
    socketio = SocketIO(monitor_app, cors_allowed_origins="*", async_mode='threading')


@user_app.errorhandler(Exception)
def handle_user_app_exception(err):
    if isinstance(err, HTTPException):
        return err
    if request.path.startswith('/api/'):
        print(f"[API][user_app] {request.path} failed: {repr(err)}")
        return jsonify({"success": False, "message": f"Server error: {type(err).__name__}"}), 500
    raise err


@monitor_app.errorhandler(Exception)
def handle_monitor_app_exception(err):
    if isinstance(err, HTTPException):
        return err
    if request.path.startswith('/api/'):
        print(f"[API][monitor_app] {request.path} failed: {repr(err)}")
        return jsonify({"success": False, "message": f"Server error: {type(err).__name__}"}), 500
    raise err

# ─── MongoDB Setup ───────────────────────────────────────────────────────────

# Try to connect to MongoDB, fall back to in-memory storage
try:
    mongo_client = MongoClient('mongodb://localhost:27017/', serverSelectionTimeoutMS=3000)
    mongo_client.server_info()
    db = mongo_client['ecc_protocol_db']
    users_collection = db['users']
    sessions_collection = db['protocol_sessions']
    sensor_records_collection = db['sensor_records']
    ids_alerts_collection = db['ids_alerts']
    replay_cache_collection = db['replay_cache']
    recovery_tokens_collection = db['recovery_tokens']
    key_versions_collection = db['key_versions']
    rotation_jobs_collection = db['key_rotation_jobs']
    security_events_collection = db['security_events']
    USE_MONGO = True
    print("[OK] Connected to MongoDB")
except (ConnectionFailure, Exception) as e:
    USE_MONGO = False
    print(f"[!] MongoDB not available ({e}). Using in-memory storage.")
    in_memory_users = {}
    in_memory_sessions = []
    in_memory_sensor_records = []
    in_memory_ids_alerts = []
    in_memory_replay_cache = []
    in_memory_recovery_tokens = []
    in_memory_key_versions = []
    in_memory_rotation_jobs = []
    in_memory_security_events = []


state_lock = RLock()


def store_user(username, password_hash, frozen=False, failed_attempts=0, email=None):
    if USE_MONGO:
        existing = users_collection.find_one({"username": username}) or {}
        email_value = email if email is not None else existing.get("email")
        users_collection.update_one(
            {"username": username},
            {"$set": {"username": username, "password_hash": password_hash, "created_at": existing.get("created_at", time.time()),
                      "frozen": frozen, "failed_attempts": failed_attempts, "email": email_value}},
            upsert=True
        )
    else:
        existing = in_memory_users.get(username, {})
        email_value = email if email is not None else existing.get("email")
        in_memory_users[username] = {"username": username, "password_hash": password_hash, 
                                      "created_at": existing.get("created_at", time.time()), "frozen": frozen,
                                      "failed_attempts": failed_attempts, "email": email_value}


def get_user(username):
    if USE_MONGO:
        return users_collection.find_one({"username": username})
    else:
        return in_memory_users.get(username)


def store_session_data(data):
    if USE_MONGO:
        sessions_collection.insert_one(copy.deepcopy(data))
    else:
        in_memory_sessions.append(data)


def get_latest_session_data(username):
    if USE_MONGO:
        doc = sessions_collection.find_one({"username": username}, sort=[("start_time", -1)])
        if doc:
            doc["_id"] = str(doc.get("_id"))
        return doc

    for item in reversed(in_memory_sessions):
        if item.get("username") == username:
            return item
    return None


def get_latest_any_session_data():
    if USE_MONGO:
        doc = sessions_collection.find_one({}, sort=[("start_time", -1)])
        if doc:
            doc["_id"] = str(doc.get("_id"))
        return doc
    if in_memory_sessions:
        return in_memory_sessions[-1]
    return None


def update_latest_session_data(username, mutator):
    """Mutate and persist the latest protocol session for a user."""
    if not username:
        return None

    if USE_MONGO:
        doc = sessions_collection.find_one({"username": username}, sort=[("start_time", -1)])
        if not doc:
            return None
        mutator(doc)
        sessions_collection.replace_one({"_id": doc["_id"]}, doc)
        serializable = dict(doc)
        serializable["_id"] = str(serializable.get("_id"))
        return serializable

    with state_lock:
        for idx in range(len(in_memory_sessions) - 1, -1, -1):
            item = in_memory_sessions[idx]
            if item.get("username") == username:
                mutator(item)
                return item
    return None


def store_sensor_record(data):
    if USE_MONGO:
        sensor_records_collection.insert_one(data)
    else:
        in_memory_sensor_records.append(data)


def get_sensor_records(username, limit=20):
    if USE_MONGO:
        docs = list(sensor_records_collection.find({"username": username}).sort("timestamp", -1).limit(limit))
        for doc in docs:
            doc["_id"] = str(doc.get("_id"))
        return docs
    return [r for r in reversed(in_memory_sensor_records) if r.get("username") == username][:limit]


def store_ids_alert(data):
    if USE_MONGO:
        ids_alerts_collection.insert_one(data)
    else:
        in_memory_ids_alerts.append(data)


def store_security_event(event):
    if USE_MONGO:
        security_events_collection.insert_one(event)
    else:
        in_memory_security_events.append(event)


def get_security_events(username=None, limit=50):
    if USE_MONGO:
        query = {"username": username} if username else {}
        docs = list(security_events_collection.find(query).sort("timestamp", -1).limit(limit))
        for doc in docs:
            doc["_id"] = str(doc.get("_id"))
        return docs
    data = list(reversed(in_memory_security_events))
    if username:
        data = [e for e in data if e.get("username") == username]
    return data[:limit]


def get_ids_alerts(limit=30):
    if USE_MONGO:
        docs = list(ids_alerts_collection.find({}).sort("timestamp", -1).limit(limit))
        for doc in docs:
            doc["_id"] = str(doc.get("_id"))
        return docs
    return list(reversed(in_memory_ids_alerts))[:limit]


def cache_replay_nonce(username, nonce_id, ttl_seconds=180):
    now = time.time()
    expires_at = now + ttl_seconds
    if USE_MONGO:
        replay_cache_collection.create_index("expires_at", expireAfterSeconds=0)
        replay_cache_collection.create_index([("username", 1), ("nonce_id", 1)], unique=True)
        existing = replay_cache_collection.find_one({"username": username, "nonce_id": nonce_id, "expires_at": {"$gt": now}})
        if existing:
            return False
        try:
            replay_cache_collection.insert_one({
                "username": username,
                "nonce_id": nonce_id,
                "created_at": now,
                "expires_at": expires_at
            })
        except DuplicateKeyError:
            return False
        return True

    # In-memory TTL cache fallback
    fresh = []
    for item in in_memory_replay_cache:
        if item["expires_at"] > now:
            fresh.append(item)
    in_memory_replay_cache[:] = fresh
    for item in in_memory_replay_cache:
        if item["username"] == username and item["nonce_id"] == nonce_id:
            return False
    in_memory_replay_cache.append({"username": username, "nonce_id": nonce_id, "expires_at": expires_at})
    return True


def cleanup_replay_cache():
    now = time.time()
    if USE_MONGO:
        replay_cache_collection.delete_many({"expires_at": {"$lte": now}})
        return
    with state_lock:
        in_memory_replay_cache[:] = [x for x in in_memory_replay_cache if x.get("expires_at", 0) > now]


def _root_master_key():
    key_hex = os.getenv("APP_ROOT_MASTER_KEY_HEX", "").strip()
    if len(key_hex) == 64:
        return bytes.fromhex(key_hex)
    # Stable development fallback to keep wrapped KEKs decryptable across restarts.
    return hashlib.sha256(b"btp-local-dev-root-master").digest()


def _wrap_material(material: bytes, wrapping_key: bytes):
    from Crypto.Cipher import AES
    nonce = secrets.token_bytes(12)
    cipher = AES.new(wrapping_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(material)
    return {
        "ciphertext": ciphertext.hex(),
        "nonce": nonce.hex(),
        "tag": tag.hex(),
    }


def _unwrap_material(ciphertext_hex: str, nonce_hex: str, tag_hex: str, wrapping_key: bytes):
    from Crypto.Cipher import AES
    cipher = AES.new(wrapping_key, AES.MODE_GCM, nonce=bytes.fromhex(nonce_hex))
    return cipher.decrypt_and_verify(bytes.fromhex(ciphertext_hex), bytes.fromhex(tag_hex))


def get_kek_versions():
    if USE_MONGO:
        docs = list(key_versions_collection.find({}).sort("created_at", 1))
        for doc in docs:
            doc["_id"] = str(doc.get("_id"))
        return docs
    return sorted(in_memory_key_versions, key=lambda d: d.get("created_at", 0))


def save_kek_version(doc):
    clean_doc = dict(doc)
    clean_doc.pop("_id", None)
    if USE_MONGO:
        key_versions_collection.update_one({"version": clean_doc["version"]}, {"$set": clean_doc}, upsert=True)
    else:
        existing = [x for x in in_memory_key_versions if x.get("version") == clean_doc["version"]]
        for e in existing:
            in_memory_key_versions.remove(e)
        in_memory_key_versions.append(clean_doc)


def get_active_kek_doc():
    versions = get_kek_versions()
    active = [v for v in versions if v.get("active")]
    if active:
        return sorted(active, key=lambda d: d.get("created_at", 0))[-1]
    return versions[-1] if versions else None


def get_kek_doc(version):
    if USE_MONGO:
        doc = key_versions_collection.find_one({"version": version})
        if doc:
            doc["_id"] = str(doc.get("_id"))
        return doc
    for item in in_memory_key_versions:
        if item.get("version") == version:
            return item
    return None


def create_kek_version(triggered_by="system", activate=True):
    with state_lock:
        versions = get_kek_versions()
        next_num = len(versions) + 1
        version = f"v{next_num}"
        key_material = secrets.token_bytes(32)
        wrapped = _wrap_material(key_material, _root_master_key())
        if activate and versions:
            for item in versions:
                item["active"] = False
                save_kek_version(item)
        doc = {
            "version": version,
            "active": bool(activate),
            "created_at": _now(),
            "created_by": triggered_by,
            "status": "active" if activate else "inactive",
            "wrapped_key": wrapped
        }
        save_kek_version(doc)
        return doc


def _active_kek_version():
    active = get_active_kek_doc()
    if active:
        return active.get("version", "v1")
    created = create_kek_version(triggered_by="bootstrap", activate=True)
    return created["version"]


def _base_kek_for_version(version):
    doc = get_kek_doc(version)
    if not doc:
        # Self-heal inconsistent key-version metadata to keep protocol runtime available.
        active = get_active_kek_doc()
        if active:
            doc = active
        else:
            doc = create_kek_version(triggered_by="auto-recover", activate=True)
    wrapped = doc.get("wrapped_key") or {}
    try:
        return _unwrap_material(
            wrapped.get("ciphertext", ""),
            wrapped.get("nonce", ""),
            wrapped.get("tag", ""),
            _root_master_key()
        )
    except Exception:
        # Recovery path: key metadata exists but unwrap failed (e.g., stale dev key).
        fresh = create_kek_version(triggered_by="auto-recover-unwrap", activate=True)
        fresh_wrapped = fresh.get("wrapped_key") or {}
        return _unwrap_material(
            fresh_wrapped.get("ciphertext", ""),
            fresh_wrapped.get("nonce", ""),
            fresh_wrapped.get("tag", ""),
            _root_master_key()
        )


def derive_user_kek(username, version=None):
    key_version = version or _active_kek_version()
    master = _base_kek_for_version(key_version)
    return hashlib.sha256(master + username.encode("utf-8") + f"|kek-{key_version}".encode("utf-8")).digest()


def wrap_data_key(data_key: bytes, kek: bytes, key_version: str):
    from Crypto.Cipher import AES
    nonce = secrets.token_bytes(12)
    cipher = AES.new(kek, AES.MODE_GCM, nonce=nonce)
    wrapped, tag = cipher.encrypt_and_digest(data_key)
    return {
        "wrapped_key": wrapped.hex(),
        "wrap_nonce": nonce.hex(),
        "wrap_tag": tag.hex(),
        "kek_version": key_version,
    }


def unwrap_data_key(wrapped_key_hex: str, wrap_nonce_hex: str, wrap_tag_hex: str, kek: bytes):
    from Crypto.Cipher import AES
    cipher = AES.new(kek, AES.MODE_GCM, nonce=bytes.fromhex(wrap_nonce_hex))
    return cipher.decrypt_and_verify(bytes.fromhex(wrapped_key_hex), bytes.fromhex(wrap_tag_hex))


def store_recovery_token(token_doc):
    if USE_MONGO:
        recovery_tokens_collection.insert_one(token_doc)
    else:
        in_memory_recovery_tokens.append(token_doc)


def get_recovery_token_by_hash(token_hash):
    now = _now()
    if USE_MONGO:
        doc = recovery_tokens_collection.find_one({
            "token_hash": token_hash,
            "used": False,
            "expires_at": {"$gt": now}
        })
        if doc:
            doc["_id"] = str(doc.get("_id"))
        return doc
    for token_doc in in_memory_recovery_tokens:
        if (
            token_doc.get("token_hash") == token_hash
            and not token_doc.get("used")
            and token_doc.get("expires_at", 0) > now
        ):
            return token_doc
    return None


def mark_recovery_token_used(token_hash):
    if USE_MONGO:
        recovery_tokens_collection.update_one(
            {"token_hash": token_hash},
            {"$set": {"used": True, "used_at": _now()}}
        )
    else:
        for token_doc in in_memory_recovery_tokens:
            if token_doc.get("token_hash") == token_hash:
                token_doc["used"] = True
                token_doc["used_at"] = _now()


def cleanup_recovery_tokens():
    now = _now()
    if USE_MONGO:
        recovery_tokens_collection.delete_many({"expires_at": {"$lte": now}})
        return
    with state_lock:
        in_memory_recovery_tokens[:] = [x for x in in_memory_recovery_tokens if x.get("expires_at", 0) > now and not x.get("used")]


def save_rotation_job(job):
    if USE_MONGO:
        rotation_jobs_collection.update_one({"job_id": job["job_id"]}, {"$set": job}, upsert=True)
    else:
        existing = [j for j in in_memory_rotation_jobs if j.get("job_id") == job.get("job_id")]
        for item in existing:
            in_memory_rotation_jobs.remove(item)
        in_memory_rotation_jobs.append(job)


def get_latest_rotation_job():
    if USE_MONGO:
        doc = rotation_jobs_collection.find_one({}, sort=[("started_at", -1)])
        if doc:
            doc["_id"] = str(doc.get("_id"))
        return doc
    if not in_memory_rotation_jobs:
        return None
    return sorted(in_memory_rotation_jobs, key=lambda j: j.get("started_at", 0))[-1]


def iterate_sensor_records():
    if USE_MONGO:
        return list(sensor_records_collection.find({}))
    return list(in_memory_sensor_records)


def update_sensor_record(record_id, update_doc):
    if USE_MONGO:
        sensor_records_collection.update_one({"record_id": record_id}, {"$set": update_doc})
    else:
        for rec in in_memory_sensor_records:
            if rec.get("record_id") == record_id:
                rec.update(update_doc)
                return


def run_kek_rotation(triggered_by, reencrypt_payload=False):
    with state_lock:
        old_version = _active_kek_version()
        new_doc = create_kek_version(triggered_by=triggered_by, activate=True)
        new_version = new_doc["version"]
        job = {
            "job_id": secrets.token_hex(8),
            "started_at": _now(),
            "started_by": triggered_by,
            "old_version": old_version,
            "new_version": new_version,
            "reencrypt_payload": bool(reencrypt_payload),
            "status": "running",
            "processed": 0,
            "failed": 0,
            "migration_status": "in_progress"
        }
        save_rotation_job(job)

        records = iterate_sensor_records()
        for rec in records:
            wrapped = rec.get("wrapped_dek") or {}
            rec_user = rec.get("username")
            prev_version = wrapped.get("kek_version", old_version)
            try:
                old_kek = derive_user_kek(rec_user, version=prev_version)
                dek = unwrap_data_key(
                    wrapped.get("wrapped_key", ""),
                    wrapped.get("wrap_nonce", ""),
                    wrapped.get("wrap_tag", ""),
                    old_kek
                )
                new_kek = derive_user_kek(rec_user, version=new_version)
                new_wrapped = wrap_data_key(dek, new_kek, new_version)
                update_doc = {
                    "wrapped_dek": new_wrapped,
                    "kek_version": new_version,
                    "migration": {
                        "status": "rewrapped",
                        "old_kek_version": prev_version,
                        "new_kek_version": new_version,
                        "migrated_at": _now()
                    }
                }

                if reencrypt_payload:
                    dec = decrypt_data(rec.get("storage_encrypted_message", ""), dek.hex(), return_plaintext=True)
                    if dec.get("decryption_status") == "SUCCESS":
                        enc = encrypt_data(dec.get("decrypted_plaintext", "{}"), dek.hex())
                        update_doc.update({
                            "storage_ciphertext": enc.get("ciphertext", ""),
                            "storage_nonce": enc.get("nonce", ""),
                            "storage_tag": enc.get("tag", ""),
                            "storage_encrypted_message": enc.get("encrypted_message", ""),
                            "migration_payload_reencrypted": True
                        })

                update_sensor_record(rec.get("record_id"), update_doc)
                job["processed"] += 1
            except Exception:
                job["failed"] += 1

        job["status"] = "completed" if job["failed"] == 0 else "completed_with_errors"
        job["migration_status"] = "done"
        job["finished_at"] = _now()
        save_rotation_job(job)
        if key_rotation_policy["enabled"]:
            key_rotation_policy["next_run_at"] = _now() + int(key_rotation_policy["interval_seconds"])
        return job


def scheduled_key_rotation_loop():
    while True:
        try:
            if key_rotation_policy["enabled"]:
                now = _now()
                next_run = key_rotation_policy.get("next_run_at")
                if next_run is None:
                    key_rotation_policy["next_run_at"] = now + int(key_rotation_policy["interval_seconds"])
                elif now >= next_run:
                    run_kek_rotation(triggered_by="scheduler", reencrypt_payload=False)
        except Exception as exc:
            print(f"[!] Scheduled key rotation error: {exc}")
        time.sleep(20)


def housekeeping_loop():
    while True:
        try:
            cleanup_replay_cache()
            cleanup_recovery_tokens()
            cleanup_signup_verification_state()
            cleanup_otp_state()
        except Exception as exc:
            print(f"[!] Housekeeping error: {exc}")
        time.sleep(30)


# ─── Protocol State (shared between apps) ───────────────────────────────────

ids_state = {
    "ip_requests": defaultdict(deque),
    "failed_decryptions": defaultdict(int),
    "decryption_failures": defaultdict(deque),
    "blocked_ips": {},
    "blocked_users": {},
    "blocked_devices": {},
}

key_rotation_policy = {
    "enabled": False,
    "interval_seconds": 86400,
    "next_run_at": None,
}

# Temporary secure-channel verification state for signup + OTP flows.
signup_verification_state = {}
otp_state = {}
execution_secret_cache = defaultdict(dict)


def _hash_one_time_code(code: str) -> str:
    return hashlib.sha256(str(code).encode("utf-8")).hexdigest()


def _generate_6_digit_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _runtime_is_development_mode() -> bool:
    if IS_DEVELOPMENT_MODE:
        return True
    return bool(user_app.config.get("TESTING") or monitor_app.config.get("TESTING"))


def _codes_debug_enabled(env_key: str) -> bool:
    # Debug secrets are only exposed when explicitly enabled and environment is development-like.
    return _runtime_is_development_mode() and os.getenv(env_key, "false").lower() == "true"


def _sanitize_purpose(raw_value: str) -> str:
    purpose = (raw_value or "history_access").strip().lower()
    allowed = {"history_access", "dashboard_privileged"}
    return purpose if purpose in allowed else "history_access"


def cleanup_signup_verification_state():
    now = _now()
    with state_lock:
        stale_keys = [
            email for email, entry in signup_verification_state.items()
            if entry.get("expires_at", 0) <= now
        ]
        for key in stale_keys:
            signup_verification_state.pop(key, None)


def cleanup_otp_state():
    now = _now()
    with state_lock:
        stale_keys = []
        for key, entry in otp_state.items():
            expires_at = entry.get("expires_at", 0)
            verified_until = entry.get("verified_until", 0)
            blocked_until = entry.get("blocked_until", 0)
            if expires_at <= now and verified_until <= now and blocked_until <= now:
                stale_keys.append(key)
        for key in stale_keys:
            otp_state.pop(key, None)


def _is_otp_verified(username: str, purpose: str) -> bool:
    entry = otp_state.get((username, purpose)) or {}
    return entry.get("verified_until", 0) > _now()


def _emit_username_from_payload(data):
    if not isinstance(data, dict):
        return None
    if data.get("username"):
        return data.get("username")
    ctx = data.get("context") or {}
    if isinstance(ctx, dict):
        return ctx.get("username")
    return None


def emit_protocol_event(event_name, data, username=None):
    """Send protocol event to monitoring dashboard via SocketIO"""
    try:
        event_user = username or _emit_username_from_payload(data)
        if event_user:
            socketio.emit(event_name, data, namespace='/', room=f"user:{event_user}")
        if PUBLIC_MONITOR_ACCESS:
            socketio.emit(event_name, data, namespace='/', room="public-monitor")
    except Exception as e:
        print(f"[!] SocketIO emit error: {e}")


def _now() -> float:
    return time.time()


def _ids_status_from_action(severity: str, action: str) -> str:
    action_text = (action or "").lower()
    blocked_keywords = ("block", "reject", "deny", "frozen", "terminate")
    if any(token in action_text for token in blocked_keywords):
        return "blocked"
    if severity in ("critical", "high", "medium"):
        return "warning"
    return "safe"


def _ids_story(alert_type: str, action: str, context: dict):
    story_map = {
        "failed_login": {
            "attacker_attempt": "Try multiple wrong passwords to force account takeover.",
            "attacker_view": "Only login failure responses and no credential material.",
            "system_response": "Failed-attempt counter increments and account policy is enforced."
        },
        "replay_attack": {
            "attacker_attempt": "Resend an old request with duplicated nonce/timestamp.",
            "attacker_view": "Observed ciphertext and stale metadata that cannot be re-used.",
            "system_response": "Nonce replay cache check fails, packet is rejected immediately."
        },
        "request_rate": {
            "attacker_attempt": "Flood endpoints with abnormal request bursts.",
            "attacker_view": "Rate-limit errors with no privileged responses.",
            "system_response": "Traffic baseline exceeded, source is throttled or blocked."
        },
        "invalid_decryption": {
            "attacker_attempt": "Send tampered ciphertext or invalid key material.",
            "attacker_view": "Ciphertext only; plaintext/session keys remain hidden.",
            "system_response": "Authenticated decryption fails and IDS raises escalation policy."
        },
        "tampering_detected": {
            "attacker_attempt": "Modify encrypted payload in transit.",
            "attacker_view": "Modified ciphertext without valid authentication tag.",
            "system_response": "Integrity validation fails and message is rejected."
        }
    }
    story = story_map.get(alert_type, {
        "attacker_attempt": "Perform unauthorized or suspicious protocol interaction.",
        "attacker_view": "Only limited metadata and no sensitive cryptographic secrets.",
        "system_response": "IDS policy evaluates request and applies protective action."
    })
    if context.get("reading_id") and alert_type == "replay_attack":
        story["attacker_attempt"] = f"Resend cached reading {context.get('reading_id')} with duplicated nonce/timestamp."
    if action:
        story["system_response"] = f"{story['system_response']} Action: {action}."
    return story


def _safe_ids_metadata(context: dict) -> dict:
    allowed = {
        "username", "device_id", "ip", "endpoint", "failed_attempts", "failures_5m",
        "requests_30s", "reading_id", "nonce_id", "execution_id", "job_id",
        "new_version", "interval_seconds"
    }
    safe = {}
    for key, value in (context or {}).items():
        if key in allowed:
            safe[key] = value
    return safe


def create_ids_alert(alert_type: str, severity: str, message: str, action: str, context=None):
    ctx = dict(context or {})
    if has_request_context() and not ctx.get("username"):
        ctx["username"] = get_authenticated_username()

    alert = {
        "id": secrets.token_hex(6),
        "timestamp": _now(),
        "type": alert_type,
        "severity": severity,
        "message": message,
        "action": action,
        "context": ctx
    }
    story = _ids_story(alert_type, action, ctx)
    event = {
        "event_id": alert["id"],
        "attack_type": alert_type,
        "timestamp": alert["timestamp"],
        "severity": severity,
        "status": _ids_status_from_action(severity, action),
        "message": message,
        "action": action,
        "user_id": ctx.get("username"),
        "device_id": ctx.get("device_id"),
        "ip": ctx.get("ip"),
        "attacker_attempt": story["attacker_attempt"],
        "attacker_view": story["attacker_view"],
        "system_response": story["system_response"],
        "metadata": _safe_ids_metadata(ctx),
    }
    alert["event"] = event

    store_ids_alert(alert)
    store_security_event({
        "event_id": alert["id"],
        "timestamp": alert["timestamp"],
        "username": ctx.get("username"),
        "ip": ctx.get("ip"),
        "device_id": ctx.get("device_id"),
        "type": alert_type,
        "severity": severity,
        "action": action,
        "message": message
    })
    emit_protocol_event('ids_event', event, username=ctx.get("username"))
    emit_protocol_event('ids_alert', alert)
    return alert


def get_authenticated_username():
    return session.get("username")


def _is_stored_password_hash(value: str) -> bool:
    return isinstance(value, str) and (value.startswith("scrypt:") or value.startswith("pbkdf2:"))


def _verify_user_secret(stored_hash: str, incoming_secret_hash: str) -> bool:
    if not stored_hash or not incoming_secret_hash:
        return False
    if _is_stored_password_hash(stored_hash):
        return check_password_hash(stored_hash, incoming_secret_hash)
    # Backward compatibility with legacy unsalted hash rows.
    return secrets.compare_digest(stored_hash, incoming_secret_hash)


def _monitor_redirect_to_phone_login():
    host = request.host.split(':')[0]
    return redirect(f"http://{host}:{USER_PORT}/", code=302)


def require_monitor_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        username = get_authenticated_username()
        if not username:
            print(f"[Auth][monitor] Anonymous access to {request.path}; redirecting to smartphone login.")
            return _monitor_redirect_to_phone_login()
        g.username = username
        return fn(*args, **kwargs)
    return wrapper


def require_monitor_api_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        username = get_authenticated_username()
        if not username:
            print(f"[Auth][monitor-api] Unauthorized API access to {request.path}")
            return jsonify({"success": False, "message": "Authentication required"}), 401
        g.username = username
        return fn(*args, **kwargs)
    return wrapper


def get_device_id(payload=None):
    body = payload or {}
    return request.headers.get("X-Device-ID") or body.get("device_id") or "unknown-device"


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        username = get_authenticated_username()
        if not username:
            return jsonify({"success": False, "message": "Authentication required"}), 401

        blocked_until = ids_state["blocked_users"].get(username)
        if blocked_until and blocked_until > _now():
            session.clear()
            return jsonify({"success": False, "message": "User temporarily blocked due to security policy"}), 403

        device_id = get_device_id(request.json if request.is_json else {})
        blocked_dev = ids_state["blocked_devices"].get((username, device_id))
        if blocked_dev and blocked_dev > _now():
            return jsonify({"success": False, "message": "Device temporarily blocked due to security policy"}), 403

        g.username = username
        return fn(*args, **kwargs)

    return wrapper


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(24)
        session["csrf_token"] = token
    return token


def require_csrf(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        sent = request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf_token", "")
        origin = request.headers.get("Origin", "")
        referer = request.headers.get("Referer", "")
        host = request.host_url.rstrip('/')

        if origin and not origin.startswith(host):
            return jsonify({"success": False, "message": "Invalid request origin"}), 403
        if referer and not referer.startswith(host):
            return jsonify({"success": False, "message": "Invalid request origin"}), 403

        if not expected or not sent or sent != expected:
            return jsonify({"success": False, "message": "CSRF validation failed"}), 403
        return fn(*args, **kwargs)

    return wrapper


def track_request_rate(ip_addr: str, endpoint: str, username: str = None, device_id: str = None):
    now = _now()
    win = ids_state["ip_requests"][ip_addr]
    win.append(now)
    while win and now - win[0] > 30:
        win.popleft()

    if len(win) > 40:
        block_seconds = 180 if len(win) > 120 else 60
        ids_state["blocked_ips"][ip_addr] = now + block_seconds
        context = {"ip": ip_addr, "requests_30s": len(win), "endpoint": endpoint}
        if username:
            context["username"] = username
        if device_id:
            context["device_id"] = device_id
        create_ids_alert(
            alert_type="request_rate",
            severity="high",
            message=f"High request rate detected from {ip_addr} on {endpoint}",
            action=f"IP temporarily blocked for {block_seconds}s",
            context=context
        )


def run_ids_attack_simulation(attack_type: str, username: str, ip_addr: str, device_id: str = "dashboard-sim"):
    latest = get_latest_session_data(username)
    now = time.time()
    result = {
        "attack_type": attack_type,
        "timestamp": now,
        "status": "UNKNOWN",
        "details": "No simulation executed",
        "attacker_attempt": "",
        "attacker_view": "",
        "system_response": "",
    }

    if attack_type == "bruteforce":
        simulated_attempts = SECURITY_MAX_FAILED_ATTEMPTS + 1
        alert = create_ids_alert(
            alert_type="failed_login",
            severity="high",
            message=f"Simulated brute-force login attempts against {username}",
            action=(
                "Authentication attempts rejected; "
                f"account lock workflow triggered after threshold>{SECURITY_MAX_FAILED_ATTEMPTS} (simulation)"
            ),
            context={"username": username, "ip": ip_addr, "device_id": device_id, "failed_attempts": simulated_attempts}
        )
        result.update({
            "status": "BLOCKED",
            "details": "Repeated failed credentials detected and blocked by IDS policy.",
            "attacker_attempt": alert["event"]["attacker_attempt"],
            "attacker_view": alert["event"]["attacker_view"],
            "system_response": alert["event"]["system_response"],
        })
    elif attack_type == "replay":
        nonce_id = f"sim-replay:{username}:{int(now)}"
        cache_replay_nonce(username, nonce_id)
        accepted = cache_replay_nonce(username, nonce_id)
        if not accepted:
            alert = create_ids_alert(
                alert_type="replay_attack",
                severity="high",
                message="Replay attack detected during simulation",
                action="Duplicate nonce/timestamp rejected",
                context={"username": username, "ip": ip_addr, "device_id": device_id, "nonce_id": nonce_id}
            )
            result.update({
                "status": "BLOCKED",
                "details": "Nonce reuse was detected and the replayed message was rejected.",
                "attacker_attempt": alert["event"]["attacker_attempt"],
                "attacker_view": alert["event"]["attacker_view"],
                "system_response": alert["event"]["system_response"],
            })
    elif attack_type == "tampering":
        alert = create_ids_alert(
            alert_type="tampering_detected",
            severity="high",
            message="Ciphertext tampering simulation triggered (MAC check failed)",
            action="Tampered payload rejected (MAC/tag verification failed)",
            context={"username": username, "ip": ip_addr, "device_id": device_id}
        )
        result.update({
            "status": "BLOCKED",
            "details": "MAC check failed: authenticated decryption rejected modified ciphertext.",
            "attacker_attempt": alert["event"]["attacker_attempt"],
            "attacker_view": alert["event"]["attacker_view"],
            "system_response": alert["event"]["system_response"],
        })
    elif attack_type == "flooding":
        sim_ip = f"sim-{ip_addr}"
        for _ in range(45):
            track_request_rate(sim_ip, "/api/ids/simulate:flooding", username=username, device_id=device_id)
        blocked = ip_is_blocked(sim_ip)
        result.update({
            "status": "BLOCKED" if blocked else "WARNING",
            "details": "Abnormal request burst generated and evaluated by IDS rate limiter.",
            "attacker_attempt": "Send high-frequency bursts to overwhelm endpoint processing.",
            "attacker_view": "Only rate-limit or blocked responses, no privileged data exposure.",
            "system_response": "Per-IP request window exceeded and temporary block policy enforced.",
        })

    if latest and latest.get("execution_id"):
        result["execution_id"] = latest.get("execution_id")
    return result


def _safe_preview(value: str, width: int = 16) -> str:
    text = str(value or "")
    if not text:
        return "N/A"
    if len(text) <= width * 2:
        return text
    return f"{text[:width]}...{text[-width:]}"


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _cache_execution_secret(username: str, execution_id: str, secret_payload: dict):
    if not username or not execution_id or not isinstance(secret_payload, dict):
        return
    with state_lock:
        user_cache = execution_secret_cache.setdefault(username, {})
        payload = copy.deepcopy(secret_payload)
        payload["cached_at"] = _now()
        user_cache[execution_id] = payload

        if len(user_cache) > MAX_SECRET_CACHE_PER_USER:
            ordered = sorted(user_cache.items(), key=lambda item: item[1].get("cached_at", 0))
            for old_execution_id, _ in ordered[:-MAX_SECRET_CACHE_PER_USER]:
                user_cache.pop(old_execution_id, None)


def _get_execution_secret(username: str, execution_id: str = ""):
    with state_lock:
        user_cache = execution_secret_cache.get(username) or {}
        if execution_id and execution_id in user_cache:
            return copy.deepcopy(user_cache.get(execution_id))
        if not user_cache:
            return None
        latest_execution_id, latest_doc = max(
            user_cache.items(),
            key=lambda item: item[1].get("cached_at", 0)
        )
        _ = latest_execution_id
        return copy.deepcopy(latest_doc)


def _int_from_hex_or_int(value):
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        raise ValueError("Missing integer value")
    if text.startswith("0x") or text.startswith("0X"):
        return int(text, 16)
    if text.isdigit() or (text.startswith("-") and text[1:].isdigit()):
        return int(text, 10)
    return int(text, 16)


def _point_from_public_dict(point_dict: dict) -> ECPoint:
    if not isinstance(point_dict, dict):
        raise ValueError("Invalid public point")
    x = _int_from_hex_or_int(point_dict.get("x"))
    y = _int_from_hex_or_int(point_dict.get("y"))
    return ECPoint(x, y)


def _curve_from_secret_doc(secret_doc: dict) -> EllipticCurve:
    curve_doc = (secret_doc or {}).get("curve") or {}
    required = ["name", "p", "a", "b", "Gx", "Gy", "n"]
    if any(key not in curve_doc for key in required):
        return DEMO_CURVE
    return EllipticCurve(
        name=str(curve_doc.get("name") or DEMO_CURVE.name),
        p=int(curve_doc.get("p")),
        a=int(curve_doc.get("a")),
        b=int(curve_doc.get("b")),
        Gx=int(curve_doc.get("Gx")),
        Gy=int(curve_doc.get("Gy")),
        n=int(curve_doc.get("n")),
        h=int(curve_doc.get("h", 1)),
    )


def _mask_secret(value, width: int = 12) -> str:
    return _safe_preview(str(value or ""), width=width)


def _sanitize_key_generation_for_client(keygen: dict) -> dict:
    payload = copy.deepcopy(keygen or {})
    for party in ("user_keys", "sensor_keys"):
        section = payload.get(party) or {}
        private_raw = section.get("private_key")
        section["private_key_masked"] = _mask_secret(private_raw, width=8)
        section["private_key"] = "server-hidden"
        payload[party] = section
    return payload


def _sanitize_phase4_for_client(phase4: dict) -> dict:
    payload = copy.deepcopy(phase4 or {})

    for side in ("user_computation", "sensor_computation"):
        comp = payload.get(side) or {}
        shared = comp.get("shared_secret") or {}
        if shared:
            shared["x"] = _mask_secret(shared.get("x"), width=12)
            shared["y"] = _mask_secret(shared.get("y"), width=12)
            comp["shared_secret"] = shared
        comp["private_key_used"] = "server-hidden"
        payload[side] = comp

    pqc = payload.get("pqc_kem") or {}
    pqc["user_shared_secret"] = _mask_secret(pqc.get("user_shared_secret"), width=10)
    pqc["sensor_shared_secret"] = _mask_secret(pqc.get("sensor_shared_secret"), width=10)
    payload["pqc_kem"] = pqc

    skd = payload.get("session_key_derivation") or {}
    skd["shared_secret_x"] = _mask_secret(skd.get("shared_secret_x"), width=12)
    skd["pqc_secret"] = _mask_secret(skd.get("pqc_secret"), width=10)
    skd["hybrid_input_hex"] = _mask_secret(skd.get("hybrid_input_hex"), width=12)
    skd["session_key"] = _mask_secret(skd.get("session_key") or payload.get("session_key"), width=12)
    skd["session_key_security_note"] = "Session key shown as masked preview; full key remains server-side."
    payload["session_key_derivation"] = skd
    payload["session_key"] = "server-hidden"

    return payload


def _sanitize_phase5_for_client(phase5: dict) -> dict:
    payload = copy.deepcopy(phase5 or {})
    ecc_baseline = payload.get("ecc_baseline_encryption") or {}
    if "derived_key" in ecc_baseline:
        ecc_baseline["derived_key"] = _mask_secret(ecc_baseline.get("derived_key"), width=10)
    payload["ecc_baseline_encryption"] = ecc_baseline
    return payload


def _sanitize_protocol_data_for_client(protocol_data: dict) -> dict:
    payload = copy.deepcopy(protocol_data or {})
    payload.pop("_server_only", None)

    phases = payload.get("phases") or {}
    if "key_generation" in phases:
        phases["key_generation"] = _sanitize_key_generation_for_client(phases.get("key_generation") or {})
    if "phase4" in phases:
        phases["phase4"] = _sanitize_phase4_for_client(phases.get("phase4") or {})
    if "phase5" in phases:
        phases["phase5"] = _sanitize_phase5_for_client(phases.get("phase5") or {})
    payload["phases"] = phases

    shor_ecc = payload.get("shor_attack") or {}
    shor_result = shor_ecc.get("result") or {}
    if "actual_private_key" in shor_result:
        shor_result["actual_private_key"] = "server-hidden"
    shor_ecc["result"] = shor_result
    payload["shor_attack"] = shor_ecc

    return payload


def _hex_to_bytes(value: str, expected_len: int = 32) -> bytes:
    text = str(value or "")
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        return b""
    if len(text) % 2:
        text = "0" + text
    try:
        out = bytes.fromhex(text)
    except ValueError:
        return b""
    if expected_len and len(out) < expected_len:
        out = (b"\x00" * (expected_len - len(out))) + out
    return out


def _value_or(value, fallback="N/A"):
    if value is None:
        return fallback
    if isinstance(value, str):
        text = value.strip()
        return text if text else fallback
    return value


def _format_step_time(timestamp_value):
    try:
        if not timestamp_value:
            return "Pending"
        return time.strftime("%H:%M:%S", time.localtime(float(timestamp_value)))
    except Exception:
        return "Pending"


def _normalize_step_status(raw_status: str) -> str:
    status = str(raw_status or "pending").strip().lower()
    allowed = {"pending", "action_required", "active", "complete", "failed"}
    return status if status in allowed else "pending"


def _make_workflow_step(step: int, title: str, event: str, timestamp_value, status: str, data: dict):
    normalized_status = _normalize_step_status(status)
    try:
        timestamp_numeric = float(timestamp_value) if timestamp_value else 0.0
    except Exception:
        timestamp_numeric = 0.0
    return {
        "step": step,
        "title": title,
        "event": _value_or(event),
        "timestamp": timestamp_numeric,
        "time": _format_step_time(timestamp_value),
        "status": normalized_status,
        "data": data or {},
    }


def _extract_ids_events(ids_snapshot: dict):
    items = []
    for raw in ids_snapshot.get("recent_alerts") or []:
        payload = raw.get("event") if isinstance(raw, dict) and isinstance(raw.get("event"), dict) else raw
        if not isinstance(payload, dict):
            continue
        items.append({
            "time": _format_step_time(payload.get("timestamp")),
            "attack_type": _value_or(payload.get("attack_type") or payload.get("type")),
            "action": _value_or(payload.get("action")),
            "status": _value_or(payload.get("status") or payload.get("severity")),
        })
    return items


def _build_ordered_workflow(protocol_data: dict):
    phases = protocol_data.get("phases") or {}
    phase1 = phases.get("phase1") or {}
    keygen = phases.get("key_generation") or {}
    phase4 = phases.get("phase4") or {}
    phase5 = phases.get("phase5") or {}
    ids_snapshot = phases.get("ids") or {}
    shor_ecc = protocol_data.get("shor_attack") or {}
    shor_hybrid = protocol_data.get("shor_hybrid_attack") or {}

    user_keys = keygen.get("user_keys") or {}
    sensor_keys = keygen.get("sensor_keys") or {}
    user_public = user_keys.get("public_key") or {}
    sensor_public = sensor_keys.get("public_key") or {}
    shared_secret = ((phase4.get("user_computation") or {}).get("shared_secret") or {})
    pqc = phase4.get("pqc_kem") or {}
    skd = phase4.get("session_key_derivation") or {}
    ecc_baseline = phase5.get("ecc_baseline_encryption") or {}
    hybrid_encryption = phase5.get("hybrid_encryption") or phase5.get("encryption") or {}

    shor_ecc_result = shor_ecc.get("result") or {}
    shor_ecc_target = shor_ecc.get("target") or {}
    shor_ecc_search = shor_ecc.get("brute_force_search") or {}
    shor_ecc_attacker = shor_ecc.get("attacker_view") or {}
    shor_hybrid_ecc = shor_hybrid.get("ecc_attack") or {}
    shor_hybrid_attack = shor_hybrid.get("hybrid_key_attack") or {}
    shor_hybrid_verdict = shor_hybrid.get("verdict") or {}
    shor_hybrid_attacker = shor_hybrid.get("attacker_view") or {}
    shor_mode_label = _value_or(shor_ecc.get("attack_label"), "Educational Demo (Small Curve)")

    step1_ts = phase1.get("timestamp") or protocol_data.get("start_time")
    step2_ts = keygen.get("timestamp") or step1_ts
    step3_ts = phase4.get("timestamp") or step2_ts
    step4_ts = (ecc_baseline.get("timestamp") or phase5.get("timestamp") or step3_ts)
    step7_ts = phase4.get("timestamp") or step3_ts
    step8_ts = phase4.get("timestamp") or step7_ts
    step9_ts = phase5.get("timestamp") or step8_ts
    step12_ts = ids_snapshot.get("timestamp") or protocol_data.get("end_time") or _now()

    step5_complete = bool(shor_ecc)
    step10_complete = bool(shor_hybrid)
    ecc_broken = bool(shor_ecc_result.get("keys_match"))
    hybrid_status_text = str(shor_hybrid_verdict.get("hybrid_key_status") or "").lower()
    hybrid_secure = ("secure" in hybrid_status_text) and ("risk" not in hybrid_status_text)

    steps = [
        _make_workflow_step(
            1,
            "System Initialization",
            "Curve and generator parameters initialized",
            step1_ts,
            "complete",
            {
                "curve_name": _value_or(phase1.get("curve_name")),
                "curve_equation": _value_or(phase1.get("curve_equation")),
                "generator_point": phase1.get("generator_point") or {"x": "N/A", "y": "N/A"},
                "prime_p": _value_or(phase1.get("prime_p")),
                "coefficient_a": _value_or(phase1.get("coefficient_a")),
                "coefficient_b": _value_or(phase1.get("coefficient_b")),
                "initial_state": "System initialized",
            },
        ),
        _make_workflow_step(
            2,
            "ECC Key Generation",
            "ECC private and public keys generated",
            step2_ts,
            "complete",
            {
                "ecc_private": _value_or(user_keys.get("private_key_masked") or _mask_secret(user_keys.get("private_key"), width=8)),
                "ecc_public": {
                    "x": _value_or(user_public.get("x")),
                    "y": _value_or(user_public.get("y")),
                },
            },
        ),
        _make_workflow_step(
            3,
            "ECC Shared Secret Generation",
            "Shared secret computed from private x peer public",
            step3_ts,
            "complete",
            {
                "formula": "ECC_private x ECC_public_peer -> ECC_shared_secret",
                "ecc_shared_secret": {
                    "x": _value_or(shared_secret.get("x")),
                    "y": _value_or(shared_secret.get("y")),
                },
            },
        ),
        _make_workflow_step(
            4,
            "Data Encryption using ECC (Baseline)",
            "Sample payload encrypted with ECC-derived AES key",
            step4_ts,
            "complete",
            {
                "plaintext": _value_or(ecc_baseline.get("original_plaintext")),
                "ciphertext": _value_or(ecc_baseline.get("ciphertext")),
                "nonce": _value_or(ecc_baseline.get("nonce") or ecc_baseline.get("iv")),
                "tag": _value_or(ecc_baseline.get("tag")),
                "key_source": _value_or(ecc_baseline.get("key_source")),
            },
        ),
        _make_workflow_step(
            5,
            "Shor Attack on ECC",
            (
                f"{shor_mode_label}: {_value_or(shor_ecc.get('assessment'))}"
                if step5_complete else
                "Awaiting button: Run Shor Attack (ECC)"
            ),
            shor_ecc.get("timestamp"),
            "complete" if step5_complete else "action_required",
            {
                "demo_curve": _value_or((shor_ecc.get("demo_curve") or {}).get("name"), "Educational Demo (Small Curve)"),
                "attack_label": shor_mode_label,
                "public_key": shor_ecc_target.get("public_key_Q") or {"x": "N/A", "y": "N/A"},
                "recovered_private_key": _value_or(shor_ecc_result.get("recovered_private_key"), "Not yet recovered"),
                "time_taken_ms": _value_or(shor_ecc_search.get("time_taken_ms"), "Not executed"),
                "result": "ECC is broken" if ecc_broken else ("Attack pending" if not step5_complete else "Recovery failed"),
            },
        ),
        _make_workflow_step(
            6,
            "Attacker View (ECC Only)",
            "Attacker perspective on ECC-only baseline",
            shor_ecc.get("timestamp"),
            "complete" if step5_complete else "pending",
            {
                "public_key": shor_ecc_attacker.get("public_key") or shor_ecc_target.get("public_key_Q") or {"x": "N/A", "y": "N/A"},
                "ciphertext": _value_or(shor_ecc_attacker.get("ciphertext") or ecc_baseline.get("ciphertext")),
                "recovered_private_key": _value_or(
                    shor_ecc_attacker.get("recovered_private_key") or shor_ecc_result.get("recovered_private_key"),
                    "Not recovered"
                ),
                "can_recover_private_key": "YES" if ecc_broken else ("NO" if step5_complete else "PENDING"),
                "can_derive_shared_secret": "YES" if ecc_broken else ("NO" if step5_complete else "PENDING"),
                "result": "System compromised" if ecc_broken else ("Pending" if not step5_complete else "System not compromised"),
            },
        ),
        _make_workflow_step(
            7,
            "PQC Key Generation",
            "PQC KEM key exchange generated",
            step7_ts,
            "complete",
            {
                "algorithm": _value_or(pqc.get("algorithm")),
                "pqc_public": _value_or(pqc.get("sensor_public_key")),
                "pqc_ciphertext": _value_or(pqc.get("ciphertext")),
                "pqc_shared_secret": _value_or(pqc.get("user_shared_secret")),
                "mode": "Simulation Mode" if bool(pqc.get("simulation_mode") or pqc.get("runtime_fallback")) else "Live Mode",
            },
        ),
        _make_workflow_step(
            8,
            "Hybrid Key Derivation",
            "HKDF combined ECC and PQC secrets",
            step8_ts,
            "complete",
            {
                "ecc_secret": _value_or(skd.get("shared_secret_x")),
                "pqc_secret": _value_or(skd.get("pqc_secret")),
                "hkdf_input": _value_or(skd.get("hybrid_input_hex")),
                "salt": _value_or(skd.get("hkdf_salt_hex")),
                "final_session_key": _value_or(skd.get("session_key") or phase4.get("session_key")),
                "explanation": "Non-separable hybrid key",
            },
        ),
        _make_workflow_step(
            9,
            "Data Encryption using Hybrid Key",
            "AES-GCM encryption with hybrid session key",
            step9_ts,
            "complete",
            {
                "plaintext": _value_or(hybrid_encryption.get("original_plaintext")),
                "ciphertext": _value_or(hybrid_encryption.get("ciphertext")),
                "nonce": _value_or(hybrid_encryption.get("nonce") or hybrid_encryption.get("iv")),
                "tag": _value_or(hybrid_encryption.get("tag")),
            },
        ),
        _make_workflow_step(
            10,
            "Shor Attack on Hybrid",
            "Hybrid attack attempted with ECC-only recovery" if step10_complete else "Awaiting button: Run Shor Attack (Hybrid)",
            shor_hybrid.get("timestamp"),
            "complete" if step10_complete else "action_required",
            {
                "attack_label": _value_or(shor_hybrid.get("attack_label"), "Hybrid Shor Attempt"),
                "ecc_private_recovered": _value_or(shor_hybrid_ecc.get("recovered_private_key"), "Not executed"),
                "ecc_secret_derived": "YES" if shor_hybrid_ecc.get("ecc_shared_secret_recovered") else ("NO" if step10_complete else "PENDING"),
                "pqc_secret_unknown": "YES" if not bool(shor_hybrid_attack.get("pqc_secret_available")) else "NO",
                "pqc_private_key_recovered": "NO",
                "session_key_attempt": _value_or(((shor_hybrid_attack.get("attack_with_fake_pqc") or {}).get("result")), "Not executed"),
                "result": "Hybrid remains secure" if hybrid_secure else ("Pending" if not step10_complete else "Hybrid at risk"),
            },
        ),
        _make_workflow_step(
            11,
            "Attacker View (Hybrid System)",
            "Attacker perspective on hybrid encrypted system",
            shor_hybrid.get("timestamp"),
            "complete" if step10_complete else "pending",
            {
                "public_keys": shor_hybrid_attacker.get("public_keys") or {"user": user_public or {"x": "N/A", "y": "N/A"}, "sensor": sensor_public or {"x": "N/A", "y": "N/A"}},
                "ciphertext": _value_or(shor_hybrid_attacker.get("ciphertext") or hybrid_encryption.get("ciphertext")),
                "can_derive_pqc_secret": "NO",
                "can_derive_session_key": "NO" if hybrid_secure else ("PENDING" if not step10_complete else "YES"),
                "result": "System secure" if hybrid_secure else ("Pending" if not step10_complete else "System compromised"),
            },
        ),
        _make_workflow_step(
            12,
            "IDS Console",
            "Real-time IDS events and policy actions",
            step12_ts,
            "active",
            {
                "ids_events": _extract_ids_events(ids_snapshot),
                "active_alerts": int(ids_snapshot.get("active_alerts") or 0),
                "blocked_ips": ids_snapshot.get("blocked_ips") or [],
            },
        ),
    ]

    timeline = [
        {
            "step": step["step"],
            "event": step["event"],
            "time": step["time"],
            "status": step["status"],
        }
        for step in steps
    ]

    timeline_step = _make_workflow_step(
        13,
        "Time Log / Event Timeline",
        "Ordered timeline generated",
        protocol_data.get("end_time") or _now(),
        "complete",
        {"timeline": timeline},
    )
    steps.append(timeline_step)

    return {
        "ordered": True,
        "generated_at": _now(),
        "step_count": len(steps),
        "steps": steps,
    }


def _workflow_summary_from_steps(steps):
    summary = []
    for step in steps:
        if int(step.get("step", 0)) == 13:
            continue
        summary.append({
            "step": f"{step.get('step')}. {step.get('title')}",
            "value": step.get("status"),
            "details": step.get("event"),
        })
    return summary


def _refresh_session_workflow(protocol_data: dict):
    workflow = _build_ordered_workflow(protocol_data)
    protocol_data["workflow"] = workflow
    protocol_data["pipeline_summary"] = _workflow_summary_from_steps(workflow.get("steps") or [])
    return workflow


def _attach_shor_result_to_latest_session(username: str, key_name: str, result_payload: dict):
    def _mutate(doc):
        doc[key_name] = result_payload
        _refresh_session_workflow(doc)

    return update_latest_session_data(username, _mutate)


def _recover_private_key_bruteforce(curve: EllipticCurve, target_public: ECPoint, max_iterations: int = 5000):
    generator = ECPoint(curve.Gx, curve.Gy)
    upper_bound = min(int(curve.n), int(max_iterations))
    start = time.perf_counter()
    recovered = None
    iterations = 0

    for guess in range(1, upper_bound):
        iterations += 1
        candidate_point, _ = ec_multiply(curve, guess, generator, log_steps=False)
        if candidate_point == target_public:
            recovered = guess
            break

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    return recovered, iterations, elapsed_ms


def _build_shor_attack_result(username: str):
    latest = get_latest_session_data(username)
    if not latest:
        raise ValueError("Run protocol once before Shor attack demo.")

    execution_id = latest.get("execution_id", "")
    secret_doc = _get_execution_secret(username, execution_id) or {}
    phase4 = (latest.get("phases") or {}).get("phase4") or {}
    keygen = (latest.get("phases") or {}).get("key_generation") or {}
    live_pub = (keygen.get("user_keys") or {}).get("public_key") or {}
    real_shared_secret = ((phase4.get("user_computation") or {}).get("shared_secret") or {})
    phase5 = (latest.get("phases") or {}).get("phase5") or {}
    ecc_baseline = phase5.get("ecc_baseline_encryption") or {}

    is_real_attack_attempt = bool(secret_doc.get("ecc_attack_mode"))
    recovered = None
    iterations = 0
    elapsed_ms = 0.0
    keys_match = False
    target_public = None

    if is_real_attack_attempt:
        curve = _curve_from_secret_doc(secret_doc)
        try:
            target_public = _point_from_public_dict(live_pub)
        except Exception as exc:
            raise ValueError(f"Invalid protocol public key for Shor attack: {exc}")

        recovered, iterations, elapsed_ms = _recover_private_key_bruteforce(curve, target_public, max_iterations=curve.n)
        actual_private = secret_doc.get("user_private_key_int")
        keys_match = recovered is not None and actual_private is not None and int(recovered) == int(actual_private)
        attack_label = "Real Attack Attempt (Protocol Small-Curve Mode)"
        assessment = (
            "ECC key recovered from protocol public key in small-curve demo mode."
            if keys_match else
            "Recovery failed in real attack attempt."
        )
        status_text = "ECC is broken (demo attack mode)" if keys_match else "Recovery failed"
    else:
        curve = DEMO_CURVE
        generator = ECPoint(curve.Gx, curve.Gy)
        target_private = secrets.randbelow(min(curve.n - 1, 450)) + 2
        target_public, _ = ec_multiply(curve, target_private, generator, log_steps=False)
        recovered, iterations, elapsed_ms = _recover_private_key_bruteforce(curve, target_public, max_iterations=curve.n)
        keys_match = recovered == target_private
        attack_label = "Educational Demo (Small Curve)"
        assessment = "Educational brute-force demonstration only; not a break of production ECC session keys."
        status_text = "Educational recovery succeeded" if keys_match else "Educational recovery failed"

    recovered_value = recovered if recovered is not None else "NOT_FOUND"

    return {
        "timestamp": _now(),
        "execution_id": execution_id,
        "attack_mode": "real" if is_real_attack_attempt else "educational",
        "attack_label": attack_label,
        "demo_curve": {
            "name": curve.name,
            "p": hex(curve.p),
            "a": hex(curve.a),
            "b": hex(curve.b),
            "generator": ECPoint(curve.Gx, curve.Gy).to_dict(),
        },
        "target": {
            "public_key_Q": target_public.to_dict() if target_public else {"x": "N/A", "y": "N/A"},
            "real_protocol_public_key": live_pub,
            "real_protocol_shared_secret": {
                "x": _mask_secret(real_shared_secret.get("x"), width=12),
                "y": _mask_secret(real_shared_secret.get("y"), width=12),
            },
        },
        "brute_force_search": {
            "total_iterations": iterations,
            "elapsed_ms": elapsed_ms,
            "time_taken_ms": elapsed_ms,
        },
        "result": {
            "actual_private_key": "server-hidden",
            "recovered_private_key": recovered_value,
            "keys_match": keys_match,
            "status": status_text,
        },
        "attacker_view": {
            "public_key": target_public.to_dict() if target_public else {"x": "N/A", "y": "N/A"},
            "ciphertext": _value_or(ecc_baseline.get("ciphertext")),
            "recovered_private_key": recovered_value,
            "can_recover_private_key": keys_match,
            "can_derive_shared_secret": keys_match,
            "result": (
                "System compromised in demo attack mode"
                if (is_real_attack_attempt and keys_match)
                else ("Educational demonstration" if not is_real_attack_attempt else "System not compromised")
            ),
        },
        "assessment": assessment,
    }


def _build_shor_hybrid_attack_result(username: str):
    latest = get_latest_session_data(username)
    if not latest:
        raise ValueError("Run protocol once before Shor hybrid attack demo.")

    execution_id = latest.get("execution_id", "")
    secret_doc = _get_execution_secret(username, execution_id) or {}
    shor_result = _build_shor_attack_result(username)
    attack_mode = shor_result.get("attack_mode", "educational")

    phase4 = (latest.get("phases") or {}).get("phase4") or {}
    session_derivation = phase4.get("session_key_derivation") or {}
    keygen = (latest.get("phases") or {}).get("key_generation") or {}
    phase5 = (latest.get("phases") or {}).get("phase5") or {}

    recovered_private = (shor_result.get("result") or {}).get("recovered_private_key")
    try:
        recovered_private_int = int(recovered_private)
    except Exception:
        recovered_private_int = None

    ecc_secret_bytes = b""
    ecc_secret_point = None
    sensor_pub_dict = ((keygen.get("sensor_keys") or {}).get("public_key") or {})

    if recovered_private_int is not None and attack_mode == "real":
        try:
            curve = _curve_from_secret_doc(secret_doc)
            sensor_pub_point = _point_from_public_dict(sensor_pub_dict)
            ecc_secret_point, _ = ec_multiply(curve, recovered_private_int, sensor_pub_point, log_steps=False)
            if ecc_secret_point and not ecc_secret_point.is_infinity():
                ecc_secret_bytes = int(ecc_secret_point.x).to_bytes(32, 'big')
        except Exception:
            ecc_secret_bytes = b""

    real_hybrid_key = str(secret_doc.get("session_key") or phase4.get("session_key") or session_derivation.get("session_key") or "")
    hkdf_salt_hex = str(secret_doc.get("hkdf_salt_hex") or session_derivation.get("hkdf_salt_hex") or "")
    hkdf_info = str(secret_doc.get("hkdf_info") or session_derivation.get("hkdf_info") or "Hybrid-ECC-PQC")
    real_pqc_secret_hex = str(secret_doc.get("pqc_user_secret") or ((phase4.get("pqc_kem") or {}).get("user_shared_secret") or ""))

    pqc_guess_len = 32
    try:
        if real_pqc_secret_hex:
            pqc_guess_len = max(32, len(bytes.fromhex(real_pqc_secret_hex)))
    except Exception:
        pqc_guess_len = 32

    guessed_pqc_secret = secrets.token_bytes(pqc_guess_len)
    attacker_derived_key = "UNAVAILABLE"

    if ecc_secret_bytes and hkdf_salt_hex and real_hybrid_key:
        try:
            from Crypto.Hash import SHA256
            from Crypto.Protocol.KDF import HKDF

            attacker_derived_key = HKDF(
                master=ecc_secret_bytes + guessed_pqc_secret,
                key_len=32,
                salt=bytes.fromhex(hkdf_salt_hex),
                hashmod=SHA256,
                context=hkdf_info.encode("utf-8"),
            ).hex()
        except Exception:
            attacker_derived_key = "UNAVAILABLE"

    hybrid_match = bool(
        real_hybrid_key
        and attacker_derived_key != "UNAVAILABLE"
        and secrets.compare_digest(attacker_derived_key, real_hybrid_key)
    )

    ecc_secret_recovered = bool(ecc_secret_bytes)
    failed_without_pqc = not hybrid_match

    verdict_message = (
        "ECC secret derived, but HKDF cannot reproduce the hybrid key without PQC secret."
        if failed_without_pqc else
        "Unexpected hybrid key match; verify implementation immediately."
    )

    user_pub = (keygen.get("user_keys") or {}).get("public_key") or {}
    sensor_pub = sensor_pub_dict
    hybrid_encryption = phase5.get("hybrid_encryption") or phase5.get("encryption") or {}

    return {
        "timestamp": _now(),
        "execution_id": execution_id,
        "attack_mode": attack_mode,
        "attack_label": "Real Attack Attempt" if attack_mode == "real" else "Educational Demo (Small Curve)",
        "ecc_attack": {
            "ecc_key_recovered": bool(shor_result.get("result", {}).get("keys_match")),
            "recovered_private_key": shor_result.get("result", {}).get("recovered_private_key"),
            "ecc_shared_secret_recovered": ecc_secret_recovered,
            "ecc_shared_secret_preview": _mask_secret(hex(ecc_secret_point.x) if ecc_secret_point else "", width=12),
            "public_key_Q": shor_result.get("target", {}).get("public_key_Q", {}),
        },
        "hybrid_key_attack": {
            "method": "HKDF(ECC_secret || PQC_secret, salt=nonce_user||nonce_sensor, info=Hybrid-ECC-PQC)",
            "hkdf_structure_used": True,
            "pqc_secret_available": False,
            "pqc_secret_status": "MISSING",
            "ecc_secret_derived": ecc_secret_recovered,
            "attack_with_fake_pqc": {
                "derived_key": _mask_secret(attacker_derived_key, width=12),
                "result": "FAILED - HKDF output mismatch without PQC secret" if failed_without_pqc else "UNEXPECTED MATCH"
            },
            "hkdf_salt": _value_or(hkdf_salt_hex),
            "hkdf_info": _value_or(hkdf_info),
            "real_hybrid_key_preview": _safe_preview(real_hybrid_key or "UNAVAILABLE"),
            "hybrid_key_match": hybrid_match,
        },
        "verdict": {
            "ecc_status": "ECC secret recovered" if ecc_secret_recovered else "ECC secret not recovered",
            "hybrid_key_status": "Hybrid remains secure" if failed_without_pqc else "Hybrid At Risk",
            "message": verdict_message,
        },
        "attacker_view": {
            "public_keys": {
                "user": user_pub,
                "sensor": sensor_pub,
            },
            "ciphertext": _value_or(hybrid_encryption.get("ciphertext")),
            "can_derive_pqc_secret": False,
            "can_derive_session_key": hybrid_match,
            "result": "System secure" if failed_without_pqc else "System compromised",
        },
        "assessment": "Hybrid remains secure" if failed_without_pqc else "Review Required",
    }


def ip_is_blocked(ip_addr: str) -> bool:
    expires = ids_state["blocked_ips"].get(ip_addr)
    return bool(expires and expires > _now())


def record_decryption_failure(username: str, device_id: str, ip_addr: str, execution_id: str = ""):
    now = _now()
    key = (username, device_id, ip_addr)
    dq = ids_state["decryption_failures"][key]
    dq.append(now)
    while dq and now - dq[0] > 300:
        dq.popleft()

    failures = len(dq)
    if failures >= 5:
        ids_state["blocked_users"][username] = now + 900
        ids_state["blocked_devices"][(username, device_id)] = now + 900
        severity = "critical"
        action = "User and device blocked for 15 minutes"
    elif failures >= 3:
        ids_state["blocked_devices"][(username, device_id)] = now + 300
        severity = "high"
        action = "Device blocked for 5 minutes"
    else:
        severity = "medium"
        action = "Failure recorded"

    create_ids_alert(
        alert_type="invalid_decryption",
        severity=severity,
        message=f"Authenticated decryption failure for {username}",
        action=action,
        context={"username": username, "ip": ip_addr, "device_id": device_id, "execution_id": execution_id, "failures_5m": failures}
    )


def derive_storage_key(_session_key_hex: str, username: str) -> str:
    # Kept for compatibility with older call sites; now based on KEK material.
    return derive_user_kek(username).hex()


# ═══════════════════════════════════════════════════════════════════════════
#  PORT 4000: SMARTPHONE USER INTERFACE
# ═══════════════════════════════════════════════════════════════════════════

@user_app.route('/')
def user_home():
    return render_template(
        'smartphone.html',
        csrf_token=get_csrf_token(),
        user_port=USER_PORT,
        monitor_port=ACTIVE_MONITOR_PORT,
        monitor_enabled=MONITOR_ENABLED,
        host_name=request.host.split(':')[0]
    )


@user_app.route('/templates/smartphone.html')
def user_home_template_alias():
    # Support users opening the template-like path while still serving via Flask.
    return user_home()


@user_app.route('/templates/dashboard.html')
def user_dashboard_alias():
    # Keep smartphone-only behavior unless monitor is explicitly enabled.
    if not MONITOR_ENABLED:
        return redirect('/', code=302)
    host = request.host.split(':')[0]
    monitor_url = f"http://{host}:{ACTIVE_MONITOR_PORT}/"
    return redirect(monitor_url, code=302)


@user_app.route('/favicon.ico')
def user_favicon():
    # Quiet browser favicon requests for the demo app.
    return ("", 204)


@user_app.route('/api/csrf', methods=['GET'])
def csrf_token_api():
    return jsonify({"success": True, "csrf_token": get_csrf_token()})


@user_app.route('/api/signup/send_code', methods=['POST'])
@require_csrf
def signup_send_code():
    ip_addr = request.remote_addr or "unknown"
    payload = request.json or {}
    email = (payload.get("email") or "").strip().lower()
    username = (payload.get("username") or "").strip()

    track_request_rate(ip_addr, "/api/signup/send_code", username=username)
    if ip_is_blocked(ip_addr):
        return jsonify({"success": False, "message": "Too many requests. Try again later."}), 429

    if not email or "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"success": False, "message": "Valid email is required."}), 422

    now = _now()
    with state_lock:
        prev = signup_verification_state.get(email) or {}
        window_start = prev.get("window_start", now)
        resend_count = (prev.get("resend_count", 0) + 1) if now - window_start <= 600 else 1
        if resend_count > 5:
            return jsonify({
                "success": False,
                "message": "Too many verification requests. Please wait before retrying.",
                "resend_disabled": True
            }), 429

        code = _generate_6_digit_code()
        signup_verification_state[email] = {
            "email": email,
            "username": username,
            "code_hash": _hash_one_time_code(code),
            "created_at": now,
            "expires_at": now + 600,
            "verified": False,
            "verified_at": None,
            "attempts": 0,
            "resend_count": resend_count,
            "window_start": window_start,
        }

    debug_code = code if _codes_debug_enabled("DEBUG_SIGNUP_CODE") else None
    if not debug_code:
        print(f"[Signup][SimulatedEmail] email={email} code={code}")

    create_ids_alert(
        alert_type="signup_email_code_sent",
        severity="low",
        message=f"Signup email verification code sent for {email}",
        action="Verification code generated",
        context={"username": username, "ip": ip_addr}
    )

    response = {
        "success": True,
        "message": "Verification code sent (simulated secure email).",
        "expires_in_seconds": 600,
    }
    if debug_code:
        response["debug_code"] = debug_code
    return jsonify(response)


@user_app.route('/api/signup/verify_code', methods=['POST'])
@require_csrf
def signup_verify_code():
    payload = request.json or {}
    email = (payload.get("email") or "").strip().lower()
    code = (payload.get("code") or "").strip()

    if not email or not code:
        return jsonify({"success": False, "message": "Email and verification code are required."}), 422

    now = _now()
    with state_lock:
        entry = signup_verification_state.get(email)
        if not entry or entry.get("expires_at", 0) <= now:
            return jsonify({"success": False, "message": "Verification code expired or not found."}), 403

        attempts = entry.get("attempts", 0) + 1
        if not secrets.compare_digest(entry.get("code_hash", ""), _hash_one_time_code(code)):
            entry["attempts"] = attempts
            if attempts >= 5:
                signup_verification_state.pop(email, None)
                return jsonify({"success": False, "message": "Too many invalid attempts. Request a new code."}), 403
            return jsonify({"success": False, "message": "Invalid verification code."}), 403

        entry["verified"] = True
        entry["verified_at"] = now
        entry["attempts"] = attempts

    return jsonify({"success": True, "message": "Email code verified."})


@user_app.route('/api/signup', methods=['POST'])
@require_csrf
def signup():
    ip_addr = request.remote_addr or "unknown"
    data = request.json or {}
    username = (data or {}).get('username', '').strip()
    email = (data or {}).get('email', '').strip().lower()
    credential_hash = ((data or {}).get('password_hash') or (data or {}).get('hpwu') or '').strip()

    track_request_rate(ip_addr, "/api/signup", username=username)
    if ip_is_blocked(ip_addr):
        return jsonify({"success": False, "message": "Too many requests. Try again later."}), 429

    if not username or not credential_hash:
        print(f"[Signup] Rejected: missing fields (username_present={bool(username)}, secret_present={bool(credential_hash)})")
        return jsonify({"success": False, "message": "Username and password hash are required"}), 422

    if len(credential_hash) != 64 or any(c not in '0123456789abcdefABCDEF' for c in credential_hash):
        print(f"[Signup] Rejected: invalid password_hash format for username={username}")
        return jsonify({"success": False, "message": "Invalid password hash format. Expected 64-char SHA-256 hex."}), 422

    if email:
        verification_entry = signup_verification_state.get(email) or {}
        is_verified = bool(verification_entry.get("verified")) and verification_entry.get("expires_at", 0) > _now()
        if not is_verified:
            return jsonify({"success": False, "message": "Email verification required before signup."}), 403

    if get_user(username):
        print(f"[Signup] Rejected: username exists ({username})")
        return jsonify({"success": False, "message": "Username already exists"}), 409

    # Phase 2: Registration (Server-side - as per paper)
    # Server generates B1 = h(IDu || rk || b) and B2 = h(HPWu || IDu) ⊕ B1
    b = secrets.token_hex(16)  # Random value b
    rk = os.getenv("APP_REGISTRATION_SECRET", hashlib.sha256(_root_master_key() + b"|registration").hexdigest())
    
    # B1 = h(IDu || rk || b)
    B1 = hash_password(username + rk + b)
    # B2 = h(HPWu || IDu) ⊕ B1 (XOR operation, here we use hash as simplification)
    B2_hash = hash_password(credential_hash + username)
    B2 = format(int(B2_hash, 16) ^ int(B1, 16), '064x')  # XOR operation
    
    # A2 = h(IDu || HPWu || B2) - verification value (computed by client later)
    # We'll send B2 to client so they can compute A2
    
    # Store only B1 and B2 on server (no actual password)
    store_user(username, generate_password_hash(credential_hash), email=email if email else None)
    if email:
        with state_lock:
            signup_verification_state.pop(email, None)
    
    reg_data = {
        "phase": "Phase 2: Registration",
        "username": username,
        "hpwu_hash": credential_hash[:32] + "...",
        "B1": B1,
        "B2": B2,
        "identity_id": hashlib.sha256(username.encode()).hexdigest()[:16]
    }
    
    # Emit to dashboard
    emit_protocol_event('registration', reg_data)

    return jsonify({
        "success": True,
        "message": "Registration successful!",
        "registration_data": {
            "username": username,
            "B2": B2,  # Send to client for local storage
            "A2": hash_password(username + credential_hash + B2),  # Client will verify this
            "identity_id": reg_data["identity_id"]
        }
    })


@user_app.route('/api/login', methods=['POST'])
@require_csrf
def login():
    ip_addr = request.remote_addr or "unknown"
    data = request.json or {}
    username = data.get('username', '').strip()
    credential_hash = (data.get('password_hash') or data.get('hpwu') or '').strip()
    _verified_client_flag = data.get('verified', False)

    track_request_rate(ip_addr, "/api/login", username=username)
    if ip_is_blocked(ip_addr):
        return jsonify({"success": False, "message": "Too many requests. Try again later."}), 429

    if not username or not credential_hash:
        return jsonify({"success": False, "message": "Username and password hash required"}), 400

    user = get_user(username)
    if not user:
        create_ids_alert(
            alert_type="unauthorized_access",
            severity="medium",
            message=f"Unknown user login attempt: {username}",
            action="Attempt rejected",
            context={"ip": ip_addr, "username": username}
        )
        return jsonify({"success": False, "message": "User not found"}), 404

    blocked_until = ids_state["blocked_users"].get(username, 0)
    if blocked_until and blocked_until > _now():
        remaining_seconds = max(1, int(blocked_until - _now()))
        return jsonify({
            "success": False,
            "message": f"Account temporarily locked due to repeated failures. Try again in {remaining_seconds}s.",
            "locked": True,
            "retry_after_seconds": remaining_seconds,
        }), 403

    # Legacy compatibility: thaw stale frozen accounts into timed IDS lock model.
    if user.get('frozen', False):
        ids_state["blocked_users"][username] = _now() + SECURITY_ACCOUNT_LOCK_SECONDS
        store_user(username, user.get("password_hash", ""), frozen=False, failed_attempts=user.get("failed_attempts", 0), email=user.get("email"))
        return jsonify({
            "success": False, 
            "message": f"Account temporarily locked due to repeated failures. Try again in {SECURITY_ACCOUNT_LOCK_SECONDS}s.",
            "locked": True,
            "retry_after_seconds": SECURITY_ACCOUNT_LOCK_SECONDS,
        }), 403

    # Server-side credential verification (never trust client-side flags).
    if _verify_user_secret(user.get("password_hash", ""), credential_hash):
        if not _is_stored_password_hash(user.get("password_hash", "")):
            # Seamless migration from legacy unsalted credential rows.
            store_user(
                username,
                generate_password_hash(credential_hash),
                frozen=False,
                failed_attempts=0,
                email=user.get("email")
            )
        # Reset failed attempts on successful login
        refreshed = get_user(username) or user
        store_user(username, refreshed["password_hash"], frozen=False, failed_attempts=0, email=refreshed.get("email"))
        ids_state["failed_decryptions"][username] = 0
        ids_state["blocked_users"].pop(username, None)
        
        login_data = {
            "phase": "Phase 3: Login & Verification",
            "timestamp": time.time(),
            "username": username,
            "hpwu_hash": credential_hash[:32] + "...",
            "verification": "Client-side A2 verification passed",
            "authentication_result": "SUCCESS",
            "status": "User authenticated locally on device"
        }
        
        # Emit to dashboard
        emit_protocol_event('login', login_data)
        
        session.clear()
        session["username"] = username
        session["login_at"] = int(time.time())
        session["sid"] = secrets.token_hex(12)
        session.permanent = True
        get_csrf_token()
        return jsonify({
            "success": True,
            "message": "Login successful!",
            "login_data": {
                "username": username,
                "verified": True,
                "local_verification": "Server-side hash verification passed"
            }
        })
    else:
        # Increment failed attempts
        failed_attempts = user.get('failed_attempts', 0) + 1
        lock_now = failed_attempts > SECURITY_MAX_FAILED_ATTEMPTS
        store_user(
            username,
            user["password_hash"],
            frozen=False,
            failed_attempts=failed_attempts,
            email=user.get("email")
        )

        create_ids_alert(
            alert_type="failed_login",
            severity="high" if lock_now else "medium",
            message=f"Failed login for {username} (attempt {failed_attempts})",
            action=(
                f"Account locked for {SECURITY_ACCOUNT_LOCK_SECONDS}s"
                if lock_now else
                "Attempt recorded"
            ),
            context={"ip": ip_addr, "username": username, "failed_attempts": failed_attempts}
        )

        if lock_now:
            ids_state["blocked_users"][username] = _now() + SECURITY_ACCOUNT_LOCK_SECONDS
            return jsonify({
                "success": False, 
                "message": (
                    f"Account locked for {SECURITY_ACCOUNT_LOCK_SECONDS}s "
                    f"after more than {SECURITY_MAX_FAILED_ATTEMPTS} failed attempts."
                ),
                "locked": True,
                "retry_after_seconds": SECURITY_ACCOUNT_LOCK_SECONDS,
            }), 403
        else:
            remaining = max(0, (SECURITY_MAX_FAILED_ATTEMPTS + 1) - failed_attempts)
            return jsonify({
                "success": False, 
                "message": f"Verification failed. {remaining} attempts remaining before lock."
            }), 401


@user_app.route('/api/password_changed', methods=['POST'])
@require_auth
@require_csrf
def password_changed():
    """Notification endpoint - password change happens locally on client"""
    data = request.json or {}
    username = g.username
    timestamp = data.get('timestamp', time.time())

    # Emit to dashboard (for logging only)
    emit_protocol_event('password_change', {
        "phase": "Phase 5.4: Password Change (Local)",
        "username": username,
        "timestamp": timestamp,
        "note": "Password changed locally on device (SDu). No password transmitted."
    }, username=username)

    return jsonify({
        "success": True,
        "message": "Password change logged"
    })


@user_app.route('/api/change_password', methods=['POST'])
@require_auth
@require_csrf
def change_password():
    payload = request.json or {}
    username = g.username
    current_hash = (payload.get("current_password_hash") or "").strip()
    new_hash = (payload.get("new_password_hash") or "").strip()

    if (
        len(current_hash) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in current_hash)
        or len(new_hash) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in new_hash)
    ):
        return jsonify({"success": False, "message": "Invalid hash format."}), 422

    user = get_user(username)
    if not user:
        return jsonify({"success": False, "message": "User not found."}), 404

    if not _verify_user_secret(user.get("password_hash", ""), current_hash):
        create_ids_alert(
            alert_type="password_change_failed",
            severity="medium",
            message=f"Password change rejected for {username}: current hash mismatch",
            action="Rejected",
            context={"username": username, "ip": request.remote_addr or "unknown", "device_id": get_device_id(payload)}
        )
        return jsonify({"success": False, "message": "Current password is incorrect."}), 403

    store_user(
        username,
        generate_password_hash(new_hash),
        frozen=False,
        failed_attempts=0,
        email=user.get("email")
    )
    emit_protocol_event('password_change', {
        "phase": "Secure Password Change",
        "username": username,
        "timestamp": _now(),
        "note": "Credential hash updated on server"
    }, username=username)
    return jsonify({"success": True, "message": "Password updated successfully."})


@user_app.route('/api/reregister', methods=['POST'])
@require_csrf
def reregister():
    """Legacy compatibility endpoint that redirects to secure token recovery flow."""
    response = request_recovery_token()
    if isinstance(response, tuple):
        body, status = response
    else:
        body, status = response, 200
    payload = body.get_json() if hasattr(body, "get_json") else {}
    payload["legacy_endpoint"] = True
    payload["message"] = "Legacy endpoint mapped to secure token recovery flow."
    return jsonify(payload), status


def _hash_recovery_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@user_app.route('/api/recovery/request', methods=['POST'])
@require_csrf
def request_recovery_token():
    ip_addr = request.remote_addr or "unknown"
    track_request_rate(ip_addr, "/api/recovery/request")
    if ip_is_blocked(ip_addr):
        return jsonify({"success": False, "message": "Too many requests. Try again later."}), 429

    payload = request.json or {}
    username = (payload.get("username") or "").strip()
    user = get_user(username)

    generic_response = {
        "success": True,
        "message": "If the account exists, a secure recovery token was sent.",
        "delivery": "simulated-email"
    }
    if not user:
        create_ids_alert(
            alert_type="recovery_unknown_user",
            severity="low",
            message="Recovery requested for unknown account",
            action="Ignored",
            context={"ip": ip_addr, "username": username}
        )
        return jsonify(generic_response)

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_recovery_token(raw_token)
    expires_at = _now() + 900
    token_doc = {
        "token_hash": token_hash,
        "username": username,
        "created_at": _now(),
        "expires_at": expires_at,
        "used": False,
        "used_at": None,
        "requested_ip": ip_addr
    }
    store_recovery_token(token_doc)

    create_ids_alert(
        alert_type="recovery_requested",
        severity="medium",
        message=f"Recovery token issued for {username}",
        action="Token generated (simulated secure channel)",
        context={"username": username, "ip": ip_addr}
    )

    dev_expose = os.getenv("EXPOSE_RECOVERY_TOKEN", "false").lower() == "true"
    response = dict(generic_response)
    response["expires_in_seconds"] = 900
    response["delivery_hint"] = f"Simulated secure email sent to {user.get('email', 'registered address')}"
    if dev_expose:
        response["debug_recovery_token"] = raw_token
    else:
        print(f"[Recovery][SimulatedEmail] user={username} token={raw_token} expires={int(expires_at)}")
    return jsonify(response)


@user_app.route('/api/recovery/reset', methods=['POST'])
@require_csrf
def reset_password_with_token():
    ip_addr = request.remote_addr or "unknown"
    payload = request.json or {}
    username = (payload.get("username") or "").strip()
    raw_token = (payload.get("token") or "").strip()
    credential_hash = (payload.get("password_hash") or payload.get("hpwu") or "").strip()

    if not username or not raw_token or not credential_hash:
        return jsonify({"success": False, "message": "Username, token, and new password hash are required."}), 400

    if len(credential_hash) != 64 or any(c not in '0123456789abcdefABCDEF' for c in credential_hash):
        return jsonify({"success": False, "message": "Invalid password hash format."}), 422

    token_hash = _hash_recovery_token(raw_token)
    token_doc = get_recovery_token_by_hash(token_hash)
    if not token_doc or token_doc.get("username") != username:
        create_ids_alert(
            alert_type="recovery_token_invalid",
            severity="high",
            message="Invalid recovery token reset attempt",
            action="Rejected",
            context={"username": username, "ip": ip_addr}
        )
        return jsonify({"success": False, "message": "Invalid or expired recovery token."}), 403

    user = get_user(username)
    if not user:
        return jsonify({"success": False, "message": "User not found."}), 404

    store_user(username, generate_password_hash(credential_hash), frozen=False, failed_attempts=0, email=user.get("email"))
    mark_recovery_token_used(token_hash)
    ids_state["blocked_users"].pop(username, None)

    create_ids_alert(
        alert_type="recovery_completed",
        severity="medium",
        message=f"Password reset completed via token for {username}",
        action="Password hash updated",
        context={"username": username, "ip": ip_addr}
    )
    emit_protocol_event("recovery_completed", {
        "phase": "Secure Account Recovery",
        "username": username,
        "status": "SUCCESS",
        "timestamp": _now(),
        "B1_new": "server-side protected",
        "B2_new": "client-side updated"
    }, username=username)
    return jsonify({"success": True, "message": "Password reset successful. Please log in."})


@user_app.route('/api/sensors', methods=['GET'])
@require_auth
def get_sensors():
    sensors = [
        {"id": "heart_rate", "name": "Heart Rate Monitor", "icon": "❤️", "color": "#ff4757"},
        {"id": "blood_pressure", "name": "Blood Pressure Monitor", "icon": "🩸", "color": "#3742fa"},
        {"id": "spo2", "name": "SpO2 Monitor", "icon": "🫁", "color": "#2ed573"},
        {"id": "oxygen", "name": "Oxygen Level Monitor", "icon": "💨", "color": "#1e90ff"},
    ]
    return jsonify({"sensors": sensors})


@user_app.route('/api/logout', methods=['POST'])
@require_auth
@require_csrf
def logout():
    session.clear()
    return jsonify({"success": True, "message": "Logged out"})


@user_app.route('/api/execute_protocol', methods=['POST'])
@require_auth
@require_csrf
def execute_protocol():
    def _error_response(message, status_code=500, exc=None, hint=None):
        error_type = type(exc).__name__ if exc else "ExecutionError"
        detail = str(exc) if exc else ""
        if exc:
            print(f"[Protocol][{error_type}] {detail}")
            print(traceback.format_exc())
        payload = {
            "success": False,
            "message": message,
            "error_type": error_type,
            "error_detail": detail,
            "hint": hint or "",
            "decrypted_data": {},
            "session_key": "",
            "session_key_preview": "",
            "ciphertext": "",
            "encrypted_message_preview": "",
            "hash_before": "",
            "hash_after": "",
            "encrypted_data_hash": "",
            "decrypted_data_hash": "",
            "protocol_steps": [],
            "pipeline_summary": []
        }
        return jsonify(payload), status_code

    ip_addr = request.remote_addr or "unknown"
    track_request_rate(ip_addr, "/api/execute_protocol")
    if ip_is_blocked(ip_addr):
        print(f"[IDS] Blocked execute_protocol from ip={ip_addr}: rate-limit")
        return _error_response("Too many requests. Try again later.", status_code=429)

    try:
        data = request.json or {}
        sensor_type = data.get('sensor_type', 'Heart Rate Monitor')
        ecc_attack_mode = _as_bool(data.get("ecc_attack_mode", False))
        username = g.username
        device_id = get_device_id(data)
        client_nonce = (data.get("client_nonce") or "").strip()

        try:
            client_ts = int(data.get("client_ts") or 0)
        except (TypeError, ValueError):
            return _error_response("Invalid client timestamp", status_code=400)

        if not client_nonce or len(client_nonce) < 12:
            return _error_response("Missing client nonce", status_code=400)
        if not client_ts or abs(int(time.time()) - client_ts) > 120:
            create_ids_alert(
                alert_type="stale_message",
                severity="high",
                message="Stale or invalid client timestamp rejected",
                action="Message rejected",
                context={"username": username, "ip": ip_addr, "device_id": device_id}
            )
            print(f"[IDS] Stale message rejected for user={username} device={device_id}")
            return _error_response("Stale message rejected", status_code=409)

        ingress_nonce_key = f"{device_id}:{client_nonce}:{client_ts}"
        if not cache_replay_nonce(username, ingress_nonce_key):
            create_ids_alert(
                alert_type="replay_attack",
                severity="high",
                message="Duplicate client nonce detected at ingestion",
                action="Message rejected",
                context={"username": username, "ip": ip_addr, "device_id": device_id}
            )
            print(f"[IDS] Replay blocked at ingestion for user={username} device={device_id}")
            return _error_response("Replay detected", status_code=409)
        print(f"[IDS] Allowed execute_protocol for user={username} device={device_id} ip={ip_addr}")

        protocol_data = run_full_protocol(sensor_type, username=username, ecc_attack_mode=ecc_attack_mode)
        server_only = protocol_data.pop("_server_only", {})
        session_key = server_only.get("session_key")
        if not session_key:
            return _error_response("Session key generation failed", status_code=500)
        _cache_execution_secret(username, protocol_data.get("execution_id", ""), server_only)

        cleanup_replay_cache()
        cleanup_recovery_tokens()

        phase1_client = copy.deepcopy(protocol_data["phases"]["phase1"])
        keygen_client = _sanitize_key_generation_for_client(protocol_data["phases"]["key_generation"])
        phase4_client = _sanitize_phase4_for_client(protocol_data["phases"]["phase4"])
        phase5_client = _sanitize_phase5_for_client(protocol_data["phases"]["phase5"])

        # Emit each phase to dashboard with delay for visual effect
        emit_protocol_event('protocol_start', {
            "execution_id": protocol_data["execution_id"],
            "sensor_type": sensor_type,
            "ecc_attack_mode": bool(ecc_attack_mode),
            "timestamp": time.time()
        }, username=username)

        # Phase 1
        emit_protocol_event('phase1_init', phase1_client, username=username)

        # Key Generation
        emit_protocol_event('key_generation', keygen_client, username=username)

        # Phase 4
        emit_protocol_event('phase4_auth', phase4_client, username=username)

        # Phase 5
        emit_protocol_event('phase5_data', phase5_client, username=username)

        # Attacker simulation
        emit_protocol_event('attacker_sim', protocol_data["phases"]["attacker"], username=username)

        # Quantum threat analysis
        emit_protocol_event('quantum_analysis', protocol_data["phases"]["quantum_threat"], username=username)

        # Snapshot IDS state for current execution
        ids_snapshot = {
            "timestamp": time.time(),
            "active_alerts": len(get_ids_alerts(limit=200)),
            "recent_alerts": get_ids_alerts(limit=5),
            "blocked_ips": list(ids_state["blocked_ips"].keys())
        }
        protocol_data["phases"]["ids"] = ids_snapshot
        emit_protocol_event('ids_snapshot', ids_snapshot, username=username)

        # Extract decrypted data for smartphone display
        sensor_info = protocol_data["phases"]["phase5"]["sensor_data"]
        decryption_data = protocol_data["phases"]["phase5"]["decryption"]
        encryption_data = protocol_data["phases"]["phase5"]["encryption"]

        # Replay protection is enforced in the actual pipeline before accepting a reading.
        replay_nonce = f"{device_id}:{sensor_info['reading_id']}:{int(sensor_info['timestamp'])}"
        if not cache_replay_nonce(username, replay_nonce):
            create_ids_alert(
                alert_type="replay_attack",
                severity="high",
                message="Replay detected during protocol execution",
                action="Message rejected",
                context={"username": username, "ip": ip_addr, "device_id": device_id, "reading_id": sensor_info["reading_id"]}
            )
            print(f"[IDS] Replay blocked during execution for user={username} device={device_id}")
            return _error_response("Replay detected", status_code=409)

        # Secure data-at-rest using key derived from hybrid session key
        # Key hierarchy: session key -> KEK (per user) -> DEK (per record)
        key_version = _active_kek_version()
        kek = derive_user_kek(username, version=key_version)
        dek = secrets.token_bytes(32)
        wrapped = wrap_data_key(dek, kek, key_version)
        storage_plain = json.dumps({
            "sensor": sensor_info["sensor_type"],
            "value": sensor_info["value"],
            "unit": sensor_info["unit"],
            "reading_id": sensor_info["reading_id"]
        })
        storage_encryption = encrypt_data(storage_plain, dek.hex())
        record = {
            "record_id": secrets.token_hex(8),
            "username": username,
            "sensor_type": sensor_info["sensor_type"],
            "timestamp": sensor_info["timestamp"],
            "storage_algorithm": "AES-256-GCM",
            "storage_ciphertext": storage_encryption["ciphertext"],
            "storage_nonce": storage_encryption["nonce"],
            "storage_tag": storage_encryption["tag"],
            "storage_encrypted_message": storage_encryption["encrypted_message"],
            "wrapped_dek": wrapped,
            "metadata": {
                "reading_id": sensor_info["reading_id"],
                "execution_id": protocol_data["execution_id"]
            }
        }
        store_sensor_record(record)
        ids_alert_count = len(get_ids_alerts(limit=200))

        if decryption_data.get("decryption_status") != "SUCCESS":
            ids_state["failed_decryptions"][username] += 1
            record_decryption_failure(username, device_id, ip_addr, protocol_data["execution_id"])
            if ids_state["failed_decryptions"][username] >= 3:
                session.clear()
            return _error_response("Authenticated decryption failed", status_code=400)

        session_key_preview = f"{session_key[:8]}...{session_key[-8:]}"
        decrypted_payload = {
            "sensor": sensor_info["sensor_type"],
            "value": sensor_info["value"],
            "unit": sensor_info["unit"],
            "reading_id": sensor_info["reading_id"]
        }

        protocol_data["storage_record_id"] = record["record_id"]
        protocol_data["shor_attack"] = {}
        protocol_data["shor_hybrid_attack"] = {}
        workflow = _refresh_session_workflow(protocol_data)
        pipeline_summary = protocol_data.get("pipeline_summary", [])
        store_session_data(protocol_data)

        client_protocol_data = _sanitize_protocol_data_for_client(protocol_data)

        emit_protocol_event('protocol_steps', {
            "execution_id": protocol_data["execution_id"],
            "timestamp": time.time(),
            "steps": workflow.get("steps", [])
        }, username=username)

        emit_protocol_event('workflow_update', {
            "execution_id": protocol_data["execution_id"],
            "workflow": workflow
        }, username=username)

        emit_protocol_event('protocol_complete', {
            "execution_id": protocol_data["execution_id"],
            "duration_ms": protocol_data["total_duration_ms"],
            "status": "SUCCESS"
        }, username=username)

        return jsonify({
            "success": True,
            "sensor_info": {
                "type": sensor_info["sensor_type"],
                "value": sensor_info["value"],
                "unit": sensor_info["unit"]
            },
            "decrypted_data": decrypted_payload,
            "session_key": session_key_preview,
            "session_key_preview": session_key_preview,
            "ciphertext": encryption_data["ciphertext"],
            "encrypted_message_preview": encryption_data["ciphertext"][:32] + "...",
            "hash_before": decryption_data.get("encrypted_data_hash", ""),
            "hash_after": decryption_data.get("decrypted_data_hash", ""),
            "encrypted_data_hash": decryption_data.get("encrypted_data_hash", "")[:16] + "...",
            "decrypted_data_hash": decryption_data.get("decrypted_data_hash", "")[:16] + "...",
            "protocol_duration_ms": protocol_data["total_duration_ms"],
            "protocol_steps": pipeline_summary,
            "pipeline_summary": pipeline_summary,
            "workflow": workflow,
            "protocol_data": client_protocol_data,
            "hybrid_mode": True,
            "pqc_algorithm": protocol_data["phases"]["phase4"]["pqc_kem"]["algorithm"],
            "storage_record_id": record["record_id"],
            "ids_alert_count": ids_alert_count,
            "ids_decision": "allowed",
            "quantum_summary": protocol_data["phases"]["quantum_threat"]["summary"],
            "ecc_attack_mode": bool(ecc_attack_mode),
        })
    except Exception as exc:
        return _error_response("Protocol execution failed", status_code=500, exc=exc)


@user_app.route('/api/protocol/run', methods=['POST'])
@require_auth
@require_csrf
def execute_protocol_alias():
    # Alias for dashboard/frontend compatibility.
    return execute_protocol()


@user_app.route('/api/shor/attack', methods=['POST'])
@require_auth
@require_csrf
def shor_attack_ecc():
    username = g.username
    try:
        result = _build_shor_attack_result(username)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    updated = _attach_shor_result_to_latest_session(username, "shor_attack", result)
    emit_protocol_event('shor_attack', result, username=username)
    if updated and updated.get("workflow"):
        emit_protocol_event('workflow_update', {
            "execution_id": updated.get("execution_id"),
            "workflow": updated.get("workflow")
        }, username=username)
    return jsonify({"success": True, "result": result, "workflow": (updated or {}).get("workflow")})


@user_app.route('/api/shor/hybrid_attack', methods=['POST'])
@require_auth
@require_csrf
def shor_attack_hybrid():
    username = g.username
    try:
        result = _build_shor_hybrid_attack_result(username)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    updated = _attach_shor_result_to_latest_session(username, "shor_hybrid_attack", result)
    emit_protocol_event('shor_hybrid_attack', result, username=username)
    if updated and updated.get("workflow"):
        emit_protocol_event('workflow_update', {
            "execution_id": updated.get("execution_id"),
            "workflow": updated.get("workflow")
        }, username=username)
    return jsonify({"success": True, "result": result, "workflow": (updated or {}).get("workflow")})


@user_app.route('/api/history', methods=['GET'])
@require_auth
def get_history():
    ip_addr = request.remote_addr or "unknown"
    track_request_rate(ip_addr, "/api/history")
    if ip_is_blocked(ip_addr):
        return jsonify({"success": False, "message": "Too many requests. Try again later."}), 429

    username = g.username

    records = get_sensor_records(username, limit=20)
    latest_protocol = get_latest_session_data(username)
    if not latest_protocol:
        return jsonify({"success": True, "records": []})

    kek_default = derive_user_kek(username, version=_active_kek_version())

    decrypted_records = []
    for rec in records:
        wrapped = rec.get("wrapped_dek", {})
        try:
            kek_version = wrapped.get("kek_version", "v1")
            try:
                kek = derive_user_kek(username, version=kek_version)
            except Exception:
                kek = kek_default

            dek = unwrap_data_key(
                wrapped.get("wrapped_key", ""),
                wrapped.get("wrap_nonce", ""),
                wrapped.get("wrap_tag", ""),
                kek
            )
        except Exception:
            continue
        dec = decrypt_data(rec["storage_encrypted_message"], dek.hex(), return_plaintext=True)
        if dec.get("decryption_status") == "SUCCESS":
            decrypted_records.append({
                "record_id": rec["record_id"],
                "timestamp": rec["timestamp"],
                "sensor_type": rec["sensor_type"],
                "plaintext": json.loads(dec.get("decrypted_plaintext", "{}")),
                "metadata": rec.get("metadata", {}),
            })

    return jsonify({"success": True, "records": decrypted_records})


@user_app.route('/api/otp/send', methods=['POST'])
@require_auth
@require_csrf
def otp_send():
    payload = request.json or {}
    username = g.username
    purpose = _sanitize_purpose(payload.get("purpose"))
    key = (username, purpose)
    now = _now()
    user = get_user(username) or {}
    email = (user.get("email") or "").strip().lower()

    if not email and not _runtime_is_development_mode():
        return jsonify({
            "success": False,
            "message": "Registered email is required for OTP delivery in production mode."
        }), 422

    with state_lock:
        entry = otp_state.get(key) or {}
        blocked_until = entry.get("blocked_until", 0)
        if blocked_until > now:
            return jsonify({
                "success": False,
                "message": "OTP temporarily blocked due to repeated failures.",
                "blocked": True
            }), 429

        window_start = entry.get("window_start", now)
        resend_count = (entry.get("resend_count", 0) + 1) if now - window_start <= 600 else 1
        if resend_count > OTP_RESEND_LIMIT:
            return jsonify({
                "success": False,
                "message": "OTP resend limit reached. Try again later.",
                "resend_disabled": True,
                "resend_remaining": 0
            }), 429

        otp_code = _generate_6_digit_code()
        otp_state[key] = {
            "otp_hash": _hash_one_time_code(otp_code),
            "expires_at": now + OTP_EXPIRY_SECONDS,
            "verified_until": 0,
            "attempts": 0,
            "resend_count": resend_count,
            "window_start": window_start,
            "blocked_until": 0,
            "purpose": purpose,
            "last_sent_at": now,
        }

    debug_otp = otp_code if _codes_debug_enabled("DEBUG_OTP") else None
    if not debug_otp:
        print(f"[OTP][SimulatedEmail] user={username} purpose={purpose} otp={otp_code}")

    create_ids_alert(
        alert_type="otp_sent",
        severity="low",
        message=f"OTP sent for {username} ({purpose})",
        action="OTP generated",
        context={"username": username, "ip": request.remote_addr or "unknown", "device_id": get_device_id(payload)}
    )

    response = {
        "success": True,
        "message": f"OTP sent to {email or 'registered email'} (simulated secure channel).",
        "purpose": purpose,
        "expires_in_seconds": OTP_EXPIRY_SECONDS,
        "resend_remaining": max(0, OTP_RESEND_LIMIT - otp_state[key]["resend_count"]),
    }
    if debug_otp:
        response["debug_otp"] = debug_otp
    return jsonify(response)


@user_app.route('/api/otp/verify', methods=['POST'])
@require_auth
@require_csrf
def otp_verify():
    payload = request.json or {}
    username = g.username
    purpose = _sanitize_purpose(payload.get("purpose"))
    otp_input = (payload.get("otp") or "").strip()
    key = (username, purpose)
    now = _now()

    if len(otp_input) != 6 or not otp_input.isdigit():
        return jsonify({"success": False, "message": "OTP must be a 6-digit code."}), 422

    with state_lock:
        entry = otp_state.get(key)
        if not entry or entry.get("expires_at", 0) <= now:
            return jsonify({"success": False, "message": "OTP expired or not requested.", "otp_required": True}), 403

        blocked_until = entry.get("blocked_until", 0)
        if blocked_until > now:
            return jsonify({
                "success": False,
                "message": "OTP verification temporarily blocked.",
                "blocked": True
            }), 429

        expected_hash = entry.get("otp_hash", "")
        provided_hash = _hash_one_time_code(otp_input)
        if not secrets.compare_digest(expected_hash, provided_hash):
            entry["attempts"] = entry.get("attempts", 0) + 1
            remaining = max(0, OTP_VERIFY_MAX_ATTEMPTS - entry["attempts"])
            if entry["attempts"] >= OTP_VERIFY_MAX_ATTEMPTS:
                entry["blocked_until"] = now + OTP_BLOCK_SECONDS
                create_ids_alert(
                    alert_type="otp_verify_blocked",
                    severity="high",
                    message=f"OTP verification blocked for {username}",
                    action=f"Verification blocked for {OTP_BLOCK_SECONDS}s",
                    context={"username": username, "ip": request.remote_addr or "unknown", "device_id": get_device_id(payload)}
                )
                return jsonify({"success": False, "message": "Too many invalid OTP attempts.", "blocked": True}), 403
            return jsonify({"success": False, "message": f"Invalid OTP. {remaining} attempts remaining."}), 403

        entry["attempts"] = 0
        entry["verified_until"] = now + OTP_VERIFIED_SECONDS

    create_ids_alert(
        alert_type="otp_verified",
        severity="low",
        message=f"OTP verified for {username} ({purpose})",
        action="Privileged access granted",
        context={"username": username, "ip": request.remote_addr or "unknown", "device_id": get_device_id(payload)}
    )
    return jsonify({"success": True, "message": "OTP verified.", "purpose": purpose, "verified_for_seconds": OTP_VERIFIED_SECONDS})


@user_app.route('/api/history/secure', methods=['GET'])
@require_auth
def secure_history():
    username = g.username
    purpose = "history_access"
    if not _is_otp_verified(username, purpose):
        return jsonify({
            "success": False,
            "otp_required": True,
            "message": "OTP verification required for secure history access."
        }), 403
    return get_history()


@user_app.route('/api/ids_alerts', methods=['GET'])
@require_auth
def ids_alerts():
    username = g.username
    alerts = [a for a in get_ids_alerts(limit=200) if a.get("context", {}).get("username") in (None, username)]
    return jsonify({"success": True, "alerts": alerts[:30]})


@user_app.route('/api/simulate_attack', methods=['POST'])
@require_auth
@require_csrf
def simulate_attack():
    payload = request.json or {}
    attack_type = payload.get("attack_type", "mitm")
    username = g.username
    mapping = {
        "mitm": "tampering",
        "tamper": "tampering",
        "invalid_key": "tampering",
        "unauthorized": "bruteforce",
    }
    normalized_attack = mapping.get(attack_type, attack_type)
    result = run_ids_attack_simulation(
        attack_type=normalized_attack,
        username=username,
        ip_addr=request.remote_addr or "unknown",
        device_id=get_device_id(payload),
    )

    emit_protocol_event('attack_simulation_result', result, username=username)
    return jsonify({"success": True, "result": result})


@user_app.route('/api/protocol_data', methods=['GET'])
@require_auth
def get_protocol_data():
    latest = get_latest_session_data(g.username)
    if latest:
        return jsonify({"success": True, "data": _sanitize_protocol_data_for_client(latest)})
    return jsonify({"success": False, "message": "No protocol data available"})


@user_app.route('/api/security_events', methods=['GET'])
@require_auth
def user_security_events():
    return jsonify({"success": True, "events": get_security_events(g.username, limit=50)})


@user_app.route('/api/key_rotation/status', methods=['GET'])
@require_auth
def key_rotation_status():
    latest = get_latest_rotation_job()
    active = get_active_kek_doc()
    return jsonify({
        "success": True,
        "active_kek_version": active.get("version") if active else _active_kek_version(),
        "latest_rotation_job": latest,
        "policy": key_rotation_policy,
        "versions": [
            {
                "version": item.get("version"),
                "active": item.get("active"),
                "created_at": item.get("created_at"),
                "status": item.get("status")
            }
            for item in get_kek_versions()
        ]
    })


@user_app.route('/api/key_rotation/rotate', methods=['POST'])
@require_auth
@require_csrf
def rotate_keys():
    payload = request.json or {}
    reencrypt_payload = bool(payload.get("reencrypt_payload", False))
    job = run_kek_rotation(triggered_by=g.username, reencrypt_payload=reencrypt_payload)
    create_ids_alert(
        alert_type="key_rotation",
        severity="medium",
        message=f"KEK rotation executed by {g.username}",
        action="DEKs rewrapped",
        context={"username": g.username, "ip": request.remote_addr or "unknown", "job_id": job.get("job_id"), "new_version": job.get("new_version")}
    )
    return jsonify({"success": True, "job": job})


@user_app.route('/api/key_rotation/schedule', methods=['POST'])
@require_auth
@require_csrf
def update_key_rotation_schedule():
    payload = request.json or {}
    enabled = bool(payload.get("enabled", False))
    interval_seconds = int(payload.get("interval_seconds", 86400))
    if interval_seconds < 600:
        return jsonify({"success": False, "message": "interval_seconds must be >= 600"}), 422

    key_rotation_policy["enabled"] = enabled
    key_rotation_policy["interval_seconds"] = interval_seconds
    key_rotation_policy["next_run_at"] = _now() + interval_seconds if enabled else None

    create_ids_alert(
        alert_type="key_rotation_schedule",
        severity="low",
        message=f"Key rotation schedule {'enabled' if enabled else 'disabled'} by {g.username}",
        action="Policy updated",
        context={"username": g.username, "interval_seconds": interval_seconds, "ip": request.remote_addr or "unknown"}
    )
    return jsonify({"success": True, "policy": key_rotation_policy})


# ═══════════════════════════════════════════════════════════════════════════
#  PORT 6000: MONITORING DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════

@monitor_app.route('/')
@require_monitor_auth
def monitor_home():
    return render_template(
        'dashboard.html',
        csrf_token=get_csrf_token(),
        user_port=USER_PORT,
        monitor_port=ACTIVE_MONITOR_PORT,
        monitor_enabled=MONITOR_ENABLED,
        host_name=request.host.split(':')[0]
    )


@monitor_app.route('/templates/dashboard.html')
@require_monitor_auth
def monitor_home_template_alias():
    # Support users opening the template-like path while still serving via Flask.
    return monitor_home()


@monitor_app.route('/favicon.ico')
def monitor_favicon():
    # Quiet browser favicon requests for the monitor app.
    return ("", 204)


@monitor_app.route('/api/protocol_data', methods=['GET'])
@require_monitor_api_auth
def monitor_protocol_data():
    username = g.username
    latest = get_latest_session_data(username) if username else get_latest_any_session_data()
    if latest:
        return jsonify({"success": True, "data": _sanitize_protocol_data_for_client(latest)})
    return jsonify({"success": False, "message": "No protocol data available yet"})


@monitor_app.route('/api/ids_alerts', methods=['GET'])
@require_monitor_api_auth
def monitor_ids_alerts():
    username = g.username
    if username:
        alerts = [a for a in get_ids_alerts(limit=200) if a.get("context", {}).get("username") in (None, username)]
    else:
        alerts = get_ids_alerts(limit=50)
    return jsonify({"success": True, "alerts": alerts[:50]})


@monitor_app.route('/api/ids/simulate', methods=['POST'])
@require_monitor_api_auth
@require_csrf
def monitor_simulate_ids_attack():
    payload = request.json or {}
    attack_type = (payload.get("attack_type") or "replay").strip().lower()
    if attack_type not in {"bruteforce", "replay", "tampering", "flooding"}:
        return jsonify({"success": False, "message": "Unsupported simulation type"}), 422

    result = run_ids_attack_simulation(
        attack_type=attack_type,
        username=g.username,
        ip_addr=request.remote_addr or "unknown",
        device_id=get_device_id(payload),
    )
    emit_protocol_event('attack_simulation_result', result, username=g.username)
    return jsonify({"success": True, "result": result})


@monitor_app.route('/api/protocol/run', methods=['POST'])
@require_monitor_api_auth
@require_csrf
def monitor_run_protocol():
    # Reuse the same execution pipeline so monitor and smartphone stay synchronized.
    return execute_protocol()


@monitor_app.route('/api/shor/attack', methods=['POST'])
@require_monitor_api_auth
@require_csrf
def monitor_shor_attack_ecc():
    try:
        result = _build_shor_attack_result(g.username)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    updated = _attach_shor_result_to_latest_session(g.username, "shor_attack", result)
    emit_protocol_event('shor_attack', result, username=g.username)
    if updated and updated.get("workflow"):
        emit_protocol_event('workflow_update', {
            "execution_id": updated.get("execution_id"),
            "workflow": updated.get("workflow")
        }, username=g.username)
    return jsonify({"success": True, "result": result, "workflow": (updated or {}).get("workflow")})


@monitor_app.route('/api/shor/hybrid_attack', methods=['POST'])
@require_monitor_api_auth
@require_csrf
def monitor_shor_attack_hybrid():
    try:
        result = _build_shor_hybrid_attack_result(g.username)
    except ValueError as exc:
        return jsonify({"success": False, "message": str(exc)}), 400

    updated = _attach_shor_result_to_latest_session(g.username, "shor_hybrid_attack", result)
    emit_protocol_event('shor_hybrid_attack', result, username=g.username)
    if updated and updated.get("workflow"):
        emit_protocol_event('workflow_update', {
            "execution_id": updated.get("execution_id"),
            "workflow": updated.get("workflow")
        }, username=g.username)
    return jsonify({"success": True, "result": result, "workflow": (updated or {}).get("workflow")})


@monitor_app.route('/api/quantum_analysis', methods=['GET'])
@require_monitor_api_auth
def monitor_quantum_analysis():
    username = g.username
    latest = get_latest_session_data(username) if username else get_latest_any_session_data()
    if latest and latest.get("phases", {}).get("quantum_threat"):
        return jsonify({"success": True, "analysis": latest["phases"]["quantum_threat"]})
    return jsonify({"success": False, "message": "No quantum analysis available yet"})


@monitor_app.route('/api/security_events', methods=['GET'])
@require_monitor_api_auth
def monitor_security_events():
    username = g.username
    events = get_security_events(username, limit=100) if username else get_security_events(limit=100)
    return jsonify({"success": True, "events": events})


@socketio.on('connect')
def handle_connect():
    username = get_authenticated_username()
    if not username:
        return False
    join_room(f"user:{username}")
    if PUBLIC_MONITOR_ACCESS:
        join_room("public-monitor")
    print("[Dashboard] Client connected")
    emit('connected', {"message": "Connected to protocol monitor", "timestamp": time.time()})


@socketio.on('disconnect')
def handle_disconnect():
    print("[Dashboard] Client disconnected")


@socketio.on('request_protocol_data')
def handle_request_data():
    username = get_authenticated_username()
    if not username:
        return
    latest = get_latest_session_data(username)
    if latest:
        emit('full_protocol_data', _sanitize_protocol_data_for_client(latest))


# ─── Run Both Servers ────────────────────────────────────────────────────────

def run_user_app():
    """Run the smartphone interface on port 4000"""
    user_app.run(host='0.0.0.0', port=USER_PORT, debug=False, use_reloader=False)


def run_monitor_app():
    """Run the monitoring dashboard on port 6000"""
    socketio.run(monitor_app, host='0.0.0.0', port=ACTIVE_MONITOR_PORT, debug=False, use_reloader=False)


if __name__ == '__main__':
    if MONITOR_ENABLED:
        ACTIVE_MONITOR_PORT = _select_monitor_port()
    _active_kek_version()
    scheduler_thread = threading.Thread(target=scheduled_key_rotation_loop, daemon=True)
    scheduler_thread.start()
    janitor_thread = threading.Thread(target=housekeeping_loop, daemon=True)
    janitor_thread.start()
    print("=" * 60)
    print("  Hybrid ECC + PQC IoT Security Framework")
    print("=" * 60)
    print(f"  📱 Smartphone Interface: http://localhost:{USER_PORT}")
    if MONITOR_ENABLED:
        print(f"  📊 Monitoring Dashboard: http://localhost:{ACTIVE_MONITOR_PORT}")
        if ACTIVE_MONITOR_PORT != DEFAULT_MONITOR_PORT:
            print(f"  [!] Port {DEFAULT_MONITOR_PORT} is busy; monitor moved to {ACTIVE_MONITOR_PORT}")
    else:
        print("  📊 Monitoring Dashboard: disabled (set ENABLE_MONITOR_DASHBOARD=true to enable)")
    print(f"  ➜ Open Smartphone URL: http://localhost:{USER_PORT}")
    if MONITOR_ENABLED:
        print(f"  ➜ Open Dashboard URL:  http://localhost:{ACTIVE_MONITOR_PORT}")
        print("  [i] Login on smartphone first; dashboard redirects to smartphone if unauthenticated.")
    print("=" * 60)

    if MONITOR_ENABLED:
        # Start monitor (with SocketIO) in a separate thread when enabled.
        monitor_thread = threading.Thread(target=run_monitor_app, daemon=True)
        monitor_thread.start()
        # Give monitor time to start
        time.sleep(1)

    # Run user app on main thread
    run_user_app()
