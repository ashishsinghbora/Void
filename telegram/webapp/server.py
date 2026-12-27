"""
telegram/webapp/server.py - Ultra-Lightweight Telegram Mini App (TMA) Micro Server.

Zero-dependency HTTP daemon built on standard library http.server, maintaining
< 30MB memory footprint while serving TMA static assets and JSON API routes.
"""

import os
import json
import time
import secrets
import logging
import resource
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Optional, Dict, Any, Set, Tuple

from telegram.services.tma_auth_service import global_tma_auth_service
from telegram.services.device_service import global_device_service
from telegram.services.payment_service import global_payment_service, PLAN_CATALOG
from telegram.database.db_manager import global_bot_db
from telegram.database.models import UserTier
from core.model_manager import global_model_manager
from security.rate_limiter import TokenBucketRateLimiter

logger = logging.getLogger("VoidTelegram.MiniAppServer")

INDEX_HTML_PATH = os.path.join(os.path.dirname(__file__), "index.html")
MAX_REQUEST_BODY_BYTES = 65536
SESSION_TTL_SECONDS = 3600
DEFAULT_ALLOWED_ORIGINS: Set[str] = {
    "https://web.telegram.org",
    "https://webk.telegram.org",
    "https://webz.telegram.org",
}


class MiniAppRequestHandler(BaseHTTPRequestHandler):
    """Handles static web app files and authenticated JSON API routes for Telegram Mini App."""

    bot_token: str = ""
    allowed_origins: Set[str] = set(DEFAULT_ALLOWED_ORIGINS)
    _sessions: Dict[str, Tuple[int, Dict[str, Any], float]] = {}
    _sessions_lock = threading.Lock()
    _rate_limiter = TokenBucketRateLimiter(rate_per_second=2.0, capacity=20)

    def log_message(self, format, *args):
        # Suppress verbose standard HTTP server logging to terminal
        logger.debug("%s - - [%s] %s" % (self.address_string(), self.log_date_time_string(), format % args))

    def _get_allowed_origin(self) -> Optional[str]:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return None
        if origin in self.allowed_origins:
            return origin
        # Allow local loopback origins matching same host/scheme
        if origin.startswith("http://127.0.0.1:") or origin.startswith("http://localhost:"):
            return origin
        return None

    def _set_headers(self, status: int = 200, content_type: str = "application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Telegram-Init-Data")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.end_headers()

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        self._set_headers(status)
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def _check_rate_limit(self) -> bool:
        client_ip = self.client_address[0] if self.client_address else "unknown"
        allowed, wait_sec = self._rate_limiter.allow_request(client_ip)
        if not allowed:
            self._send_json(429, {"success": False, "error": f"Rate limit exceeded. Retry in {wait_sec}s."})
            return False
        return True

    @classmethod
    def _issue_session(cls, user_id: int, user_data: Dict[str, Any]) -> str:
        token = secrets.token_urlsafe(32)
        expires_at = time.time() + SESSION_TTL_SECONDS
        with cls._sessions_lock:
            now = time.time()
            expired = [k for k, v in cls._sessions.items() if v[2] < now]
            for k in expired:
                cls._sessions.pop(k, None)
            cls._sessions[token] = (user_id, user_data, expires_at)
        return token

    def _authenticate_request(self) -> Optional[Tuple[int, Dict[str, Any]]]:
        """Validates Bearer session token or X-Telegram-Init-Data header."""
        auth_header = (self.headers.get("Authorization") or "").strip()
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            with self._sessions_lock:
                entry = self._sessions.get(token)
                if entry:
                    uid, udata, exp = entry
                    if time.time() <= exp:
                        return uid, udata
                    self._sessions.pop(token, None)

        init_data = (self.headers.get("X-Telegram-Init-Data") or "").strip()
        if init_data and self.bot_token:
            is_valid, user_data, _ = global_tma_auth_service.validate_init_data(
                init_data_raw=init_data,
                bot_token=self.bot_token,
            )
            if is_valid and isinstance(user_data, dict) and isinstance(user_data.get("id"), int):
                return user_data["id"], user_data

        return None

    def _require_auth(self) -> Optional[Tuple[int, Dict[str, Any]]]:
        auth = self._authenticate_request()
        if not auth:
            self._send_json(401, {"success": False, "error": "Unauthorized: valid Telegram session required."})
            return None
        return auth

    def do_OPTIONS(self):
        self._set_headers(200)

    def do_GET(self):
        url_path = self.path.split("?")[0]

        if url_path in ("/", "/index.html", "/mini-app"):
            self._serve_index_html()
        elif url_path == "/health":
            self._send_json(200, {"status": "healthy", "service": "void-tma"})
        elif url_path == "/api/billing":
            if not self._check_rate_limit():
                return
            self._handle_billing()
        elif url_path == "/api/telemetry":
            if not self._check_rate_limit():
                return
            if not self._require_auth():
                return
            self._handle_telemetry()
        elif url_path == "/api/devices":
            if not self._check_rate_limit():
                return
            auth = self._require_auth()
            if not auth:
                return
            self._handle_devices(auth[0])
        else:
            self._send_json(404, {"error": "Not Found"})

    def do_POST(self):
        if not self._check_rate_limit():
            return

        url_path = self.path.split("?")[0]
        raw_cl = self.headers.get("Content-Length", "0")
        try:
            content_length = int(raw_cl)
        except ValueError:
            self._send_json(400, {"success": False, "error": "Invalid Content-Length header."})
            return

        if content_length < 0 or content_length > MAX_REQUEST_BODY_BYTES:
            self._send_json(413, {"success": False, "error": "Request body exceeds allowed limit."})
            return

        body_bytes = self.rfile.read(content_length) if content_length > 0 else b"{}"

        try:
            payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            self._send_json(400, {"success": False, "error": "Invalid JSON payload."})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"success": False, "error": "JSON payload must be an object."})
            return

        if url_path == "/api/auth/validate":
            self._handle_auth_validate(payload)
        elif url_path == "/api/actions":
            auth = self._require_auth()
            if not auth:
                return
            self._handle_action(payload, auth[0])
        elif url_path == "/api/billing/create-invoice":
            auth = self._require_auth()
            if not auth:
                return
            self._handle_create_invoice(payload, auth[0])
        else:
            self._send_json(404, {"error": "Not Found"})

    def _serve_index_html(self):
        if not os.path.exists(INDEX_HTML_PATH):
            self._set_headers(404, "text/plain")
            self.wfile.write(b"index.html not found")
            return

        with open(INDEX_HTML_PATH, "rb") as f:
            content = f.read()

        self._set_headers(200, "text/html; charset=utf-8")
        self.wfile.write(content)

    def _handle_auth_validate(self, payload: Dict[str, Any]):
        init_data = payload.get("init_data", "")
        if not isinstance(init_data, str) or not init_data.strip():
            self._send_json(401, {
                "success": False,
                "error": "Missing Telegram init_data. Open this app inside Telegram to authenticate.",
            })
            return

        is_valid, user_data, err = global_tma_auth_service.validate_init_data(
            init_data_raw=init_data,
            bot_token=self.bot_token,
        )

        if not is_valid or not isinstance(user_data, dict):
            self._send_json(401, {"success": False, "error": err or "Invalid init_data"})
            return

        user_id = user_data.get("id")
        if not isinstance(user_id, int):
            self._send_json(401, {"success": False, "error": "Authenticated payload missing valid user id."})
            return

        user = global_bot_db.get_user(user_id)
        tier = user.tier.value if user else "FREE"
        session_token = self._issue_session(user_id, user_data)

        self._send_json(200, {
            "success": True,
            "user": user_data,
            "tier": tier,
            "session_token": session_token,
            "expires_in": SESSION_TTL_SECONDS,
        })

    def _handle_telemetry(self):
        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss_mb = round(usage.ru_maxrss / 1024.0, 1)

        from tools.registry import global_tool_registry
        bat_res = global_tool_registry.execute("get_battery_status")
        battery_data = bat_res.output if bat_res.success and isinstance(bat_res.output, dict) else {"percentage": 100, "status": "Unknown"}

        response = {
            "battery": battery_data,
            "memory": {"rss_mb": rss_mb, "cap_mb": 30.0},
            "active_model": global_model_manager.get_active_model_name() or "Deterministic ReAct",
            "timestamp": time.time(),
        }
        self._send_json(200, response)

    def _handle_devices(self, user_id: int):
        devices = global_device_service.list_user_devices(user_id)
        data = [d.to_dict() for d in devices]
        self._send_json(200, {"devices": data})

    def _handle_billing(self):
        catalog = {}
        for t, p in PLAN_CATALOG.items():
            catalog[t.value] = {
                "name": p.name,
                "stars_price": p.stars_price,
                "fiat_cents": p.fiat_cents,
                "features": p.features,
                "description": p.description,
            }
        self._send_json(200, {"catalog": catalog})

    def _handle_action(self, payload: Dict[str, Any], authenticated_user_id: int):
        action = payload.get("action", "")
        device_id = payload.get("device_id", "local")
        allowed_actions = {"torch", "battery", "clean", "photo", "app"}
        if not isinstance(action, str) or action not in allowed_actions:
            self._send_json(400, {"success": False, "error": "Unsupported or invalid action."})
            return
        if not isinstance(device_id, str) or not device_id.strip():
            self._send_json(400, {"success": False, "error": "Invalid device_id."})
            return

        kwargs = {k: v for k, v in payload.items() if k not in ("action", "device_id", "user_id")}
        res = global_device_service.dispatch_device_action(authenticated_user_id, device_id, action, **kwargs)
        self._send_json(200 if res.get("success") else 400, res)

    def _handle_create_invoice(self, payload: Dict[str, Any], authenticated_user_id: int):
        tier_str = payload.get("tier", "PRO")
        try:
            tier = UserTier(tier_str)
            if tier == UserTier.FREE:
                self._send_json(400, {"success": False, "error": "FREE tier does not require an invoice."})
                return
            plan = PLAN_CATALOG.get(tier)
            self._send_json(200, {
                "success": True,
                "user_id": authenticated_user_id,
                "tier": tier.value,
                "stars_price": plan.stars_price if plan else 0,
                "message": f"Invoice prepared for {tier.value}. Dispatching to Telegram chat.",
            })
        except Exception as e:
            self._send_json(400, {"success": False, "error": str(e)})


class MiniAppServer:
    """Daemon supervisor for hosting Telegram Mini App server in background thread."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        bot_token: Optional[str] = None,
        allowed_origins: Optional[Set[str]] = None,
    ):
        self.host = host
        self.port = port
        self.bot_token = bot_token or ""
        env_origins = {
            o.strip() for o in os.environ.get("VOID_ALLOWED_ORIGINS", "").split(",") if o.strip()
        }
        self.allowed_origins = (allowed_origins or set(DEFAULT_ALLOWED_ORIGINS)) | env_origins
        self._server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        """Starts the lightweight HTTP server in a background daemon thread."""
        MiniAppRequestHandler.bot_token = self.bot_token
        MiniAppRequestHandler.allowed_origins = self.allowed_origins
        self._server = HTTPServer((self.host, self.port), MiniAppRequestHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="VoidMiniAppServer")
        self._thread.start()
        logger.info(f"Telegram Mini App HTTP server running at http://{self.host}:{self.port}")

    def stop(self) -> None:
        """Stops the HTTP server gracefully."""
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            logger.info("Telegram Mini App HTTP server stopped.")


global_miniapp_server = MiniAppServer()
