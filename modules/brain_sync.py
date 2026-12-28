"""
modules/brain_sync.py - Bidirectional Telegram Cloud Vault & Local Brain Synchronizer.

Maintains bidirectional memory and document synchronization:
- Local phone brain (~/.void/vault/ & ~/.void/brain/) mirrored directly into Telegram Group
- Automatic hashtag indexing (#DOC, #NOTE, #SCREEN, #RESEARCH, #OTP, #MEDIA, #CODE)
- Telegram group media and documents auto-downloaded into local brain dataset
- Onboarding pairing wizard with timestamp logging
"""

import os
import time
import json
import hashlib
import logging
import threading
from typing import Dict, Any, List, Optional, Set

from config.settings import global_config
from modules.sync_conflicts import (
    ConflictStrategy,
    SyncRecord,
    atomic_write_bytes,
    atomic_write_json,
    compute_bytes_sha256,
    compute_object_id,
    make_conflict_path,
    resolve_sync_conflict,
)

logger = logging.getLogger("VoidModules.BrainSync")

BRAIN_DIR = os.path.expanduser("~/.void/brain")
VAULT_DIR = os.path.expanduser("~/.void/vault")


class SyncResult(dict):
    """Result object supporting both dictionary keys and list-like iteration/len."""
    def __len__(self) -> int:
        return self.get("uploaded_count", 0)

    def __iter__(self):
        return iter(self.get("uploaded", []))


class BrainSyncService:
    """Bidirectional file and memory synchronization bridge."""

    def __init__(
        self,
        bot_instance: Any = None,
        bot: Any = None,
        local_brain_dir: Optional[str] = None,
        local_vault_dir: Optional[str] = None,
        chat_id: Optional[int] = None,
        conflict_strategy: ConflictStrategy = ConflictStrategy.PRESERVE_BOTH,
    ):
        self.bot = bot_instance or bot
        self.brain_dir = os.path.abspath(local_brain_dir or BRAIN_DIR)
        self.vault_dir = os.path.abspath(local_vault_dir or VAULT_DIR)
        os.makedirs(self.brain_dir, exist_ok=True)
        os.makedirs(self.vault_dir, exist_ok=True)
        self.conflict_strategy = conflict_strategy
        self._lock = threading.RLock()
        self._synced_file_hashes: Dict[str, str] = {}
        self._sync_records: Dict[str, SyncRecord] = {}
        self._pending_conflicts: List[Dict[str, Any]] = []
        self._sync_index_path = os.path.join(self.brain_dir, "sync_index.json")
        self._load_sync_index()
        self._running: bool = False
        if chat_id:
            global_config.vault_group_id = chat_id

    def bind_bot(self, bot: Any) -> None:
        self.bot = bot

    def _load_sync_index(self) -> None:
        if not os.path.exists(self._sync_index_path):
            return
        try:
            with open(self._sync_index_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if not isinstance(raw, dict):
                return
            # v2 structured format: {"version": 2, "records": {...}, "conflicts": [...]}
            if raw.get("version") == 2 and isinstance(raw.get("records"), dict):
                self._sync_records = {
                    k: SyncRecord.from_dict(v, fallback_path=k)
                    for k, v in raw["records"].items()
                    if isinstance(v, dict)
                }
                self._synced_file_hashes = {k: r.base_sha256 or r.local_sha256 for k, r in self._sync_records.items()}
                self._pending_conflicts = list(raw.get("conflicts", []))
            else:
                # Backward-compatible upgrade from legacy flat {path: sha256} map
                for k, v in raw.items():
                    if isinstance(v, str):
                        self._synced_file_hashes[k] = v
                        self._sync_records[k] = SyncRecord(
                            object_id=compute_object_id(k),
                            relative_path=k,
                            local_sha256=v,
                            remote_sha256=v,
                            base_sha256=v,
                            version=1,
                            updated_at=time.time(),
                        )
        except Exception as e:
            logger.debug(f"Error loading sync index: {e}")

    def _save_sync_index(self) -> None:
        with self._lock:
            payload = {
                "version": 2,
                "updated_at": time.time(),
                "records": {k: r.to_dict() for k, r in self._sync_records.items()},
                "conflicts": self._pending_conflicts[-100:],
            }
            try:
                atomic_write_json(self._sync_index_path, payload, mode=0o600)
            except Exception as e:
                logger.debug(f"Error saving sync index: {e}")

    def get_pending_conflicts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._pending_conflicts)

    @staticmethod
    def compute_file_hash(file_path: str) -> str:
        """Calculates SHA256 hash of a local file."""
        if not os.path.exists(file_path):
            return ""
        hasher = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""

    @staticmethod
    def infer_hashtag_for_file(filename: str) -> str:
        """Assigns categorized searchable hashtag based on file extension and name."""
        lower = filename.lower()
        if any(lower.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".webp")):
            return "#SCREEN" if any(k in lower for k in ("screenshot", "frame", "screen", "snap")) else "#MEDIA"
        elif any(lower.endswith(ext) for ext in (".mp4", ".mkv", ".webm")):
            return "#MEDIA"
        elif any(lower.endswith(ext) for ext in (".ogg", ".wav", ".mp3", ".m4a")):
            return "#VOICE"
        elif lower.endswith(".pdf"):
            return "#DOC"
        elif any(lower.endswith(ext) for ext in (".py", ".sh", ".json", ".js", ".html")):
            return "#CODE"
        elif "research" in lower or "summary" in lower:
            return "#RESEARCH"
        elif "otp" in lower or "2fa" in lower:
            return "#OTP"
        return "#NOTE"

    def pair_vault_group(
        self,
        group_id_or_link: Any = None,
        title: Optional[str] = None,
        chat_id: Optional[Any] = None,
        group_title: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Pairs and binds a Telegram Group Chat as the permanent Cloud Vault."""
        target = group_id_or_link if group_id_or_link is not None else chat_id
        actual_title = group_title or title or "Void Cloud Vault"
        clean_input = str(target).strip()
        gid: Optional[int] = None

        if clean_input.startswith("-") and clean_input.lstrip("-").isdigit():
            gid = int(clean_input)
        elif clean_input.isdigit():
            gid = -int(clean_input)
        elif "t.me/" in clean_input:
            return {
                "success": False,
                "pending_invite_link": clean_input,
                "error": "Invite link alone cannot resolve a numeric chat ID. Add the bot as Admin to the group and run /link_vault inside it.",
            }

        if gid is None:
            return {"success": False, "error": "Invalid Telegram Group ID or invite link format."}

        global_config.set_vault_group(gid, title=actual_title)

        return {
            "success": True,
            "paired": True,
            "chat_id": gid,
            "title": actual_title,
            "vault_group_id": gid,
            "vault_title": actual_title,
            "paired_at": global_config.vault_paired_at,
            "message": f"Successfully paired Cloud Vault '{actual_title}' (ID: {gid})",
        }

    def sync_local_to_cloud(self) -> SyncResult:
        """
        Scans local brain and vault directories (~/.void/brain/ and ~/.void/vault/)
        and uploads any new or modified files directly to the Telegram Group Vault.
        """
        if not self.bot or not global_config.vault_group_id:
            return SyncResult({"success": False, "error": "Bot or vault unconfigured", "uploaded": [], "uploaded_count": 0, "skipped_count": 0})

        uploaded: List[Dict[str, Any]] = []
        skipped_count = 0
        vault_gid = global_config.vault_group_id

        scan_dirs = [self.brain_dir, self.vault_dir]
        for s_dir in scan_dirs:
            if not os.path.exists(s_dir):
                continue

            for root, _, files in os.walk(s_dir):
                for f in files:
                    if f.startswith(".") or f == "sync_index.json":
                        continue

                    full_path = os.path.join(root, f)
                    curr_hash = self.compute_file_hash(full_path)
                    if not curr_hash:
                        continue

                    if self._synced_file_hashes.get(full_path) == curr_hash:
                        skipped_count += 1
                        continue

                    tag = self.infer_hashtag_for_file(f)
                    caption = f"🧠 *Void Cloud Brain Sync* {tag}\n• *File:* `{f}`\n• *Path:* `{full_path}`"

                    success = False
                    try:
                        with open(full_path, "rb") as file_stream:
                            if any(f.lower().endswith(ext) for ext in (".png", ".jpg", ".jpeg")):
                                self.bot.send_photo(vault_gid, file_stream, caption=caption, parse_mode="Markdown")
                            elif any(f.lower().endswith(ext) for ext in (".mp4", ".mov")):
                                self.bot.send_video(vault_gid, file_stream, caption=caption, parse_mode="Markdown")
                            elif any(f.lower().endswith(ext) for ext in (".ogg", ".wav", ".mp3")):
                                self.bot.send_audio(vault_gid, file_stream, caption=caption, parse_mode="Markdown")
                            else:
                                self.bot.send_document(vault_gid, file_stream, caption=caption, parse_mode="Markdown")
                        success = True
                    except Exception as ex:
                        logger.debug(f"Sync dispatch notice for {f}: {ex}")

                    if success:
                        now = time.time()
                        local_mtime = os.path.getmtime(full_path)
                        with self._lock:
                            prev = self._sync_records.get(full_path)
                            ver = (prev.version + 1) if prev else 1
                            rec = SyncRecord(
                                object_id=prev.object_id if prev else compute_object_id(full_path),
                                relative_path=full_path,
                                local_sha256=curr_hash,
                                remote_sha256=curr_hash,
                                base_sha256=curr_hash,
                                version=ver,
                                local_mtime=local_mtime,
                                remote_mtime=now,
                                updated_at=now,
                            )
                            self._sync_records[full_path] = rec
                            self._synced_file_hashes[full_path] = curr_hash
                        uploaded.append({
                            "file": f,
                            "path": full_path,
                            "tag": tag,
                            "hash": curr_hash,
                            "object_id": rec.object_id,
                            "version": rec.version,
                        })

        if uploaded:
            self._save_sync_index()
            logger.info(f"Synchronized {len(uploaded)} local brain files to Telegram Cloud Vault.")

        return SyncResult({
            "success": True,
            "uploaded": uploaded,
            "uploaded_count": len(uploaded),
            "skipped_count": skipped_count,
        })

    def save_cloud_document_to_local(
        self,
        filename: str,
        content_bytes: bytes,
        tag: str = "DOC",
        remote_revision: str = "",
        remote_mtime: float = 0.0,
        remote_version: int = 0,
        strategy: Optional[ConflictStrategy] = None,
    ) -> str:
        """
        Atomically saves a document received from Telegram into local brain with
        deterministic conflict detection and resolution (never silently overwrites).
        """
        safe_name = os.path.basename(str(filename or "").replace("\\", "/")).strip()
        if not safe_name or safe_name in (".", "..") or "\x00" in safe_name:
            raise ValueError(f"Unsafe cloud document filename: {filename!r}")
        target_dir = os.path.realpath(self.vault_dir if tag in ("MEDIA", "SCREEN") else self.brain_dir)
        os.makedirs(target_dir, exist_ok=True)
        local_path = os.path.realpath(os.path.join(target_dir, safe_name))
        if os.path.commonpath([local_path, target_dir]) != target_dir:
            raise ValueError(f"Path traversal blocked for filename: {filename!r}")

        effective_strategy = strategy or self.conflict_strategy
        remote_hash = compute_bytes_sha256(content_bytes)
        now = time.time()

        with self._lock:
            existing_rec = self._sync_records.get(local_path)
            local_exists = os.path.exists(local_path)
            local_hash = self.compute_file_hash(local_path) if local_exists else ""
            local_mtime = os.path.getmtime(local_path) if local_exists else 0.0
            base_hash = existing_rec.base_sha256 if existing_rec else ""
            local_ver = existing_rec.version if existing_rec else 0
            # When an existing file receives differing bytes WITHOUT remote revision/version
            # metadata, treat it conservatively as a conflict (cannot prove fast-forward update).
            has_remote_lineage = bool(remote_revision or remote_version)
            effective_base = base_hash if has_remote_lineage else ""

            decision = resolve_sync_conflict(
                local_sha256=local_hash,
                remote_sha256=remote_hash,
                base_sha256=effective_base,
                local_mtime=local_mtime,
                remote_mtime=remote_mtime,
                local_version=local_ver,
                remote_version=remote_version,
                strategy=effective_strategy,
            )

            saved_path = local_path
            if decision.action == "noop":
                self._synced_file_hashes[local_path] = local_hash
                self._sync_records[local_path] = SyncRecord(
                    object_id=existing_rec.object_id if existing_rec else compute_object_id(local_path),
                    relative_path=local_path,
                    local_sha256=local_hash,
                    remote_sha256=remote_hash,
                    base_sha256=remote_hash,
                    remote_revision=remote_revision,
                    version=max(local_ver, remote_version, 1),
                    local_mtime=local_mtime,
                    remote_mtime=remote_mtime or now,
                    updated_at=now,
                    conflict_state="clean",
                )
            elif decision.action == "apply_remote":
                atomic_write_bytes(local_path, content_bytes, mode=0o600)
                new_ver = max(local_ver, remote_version) + (1 if existing_rec else 1 if not remote_version else 0)
                self._synced_file_hashes[local_path] = remote_hash
                self._sync_records[local_path] = SyncRecord(
                    object_id=existing_rec.object_id if existing_rec else compute_object_id(local_path),
                    relative_path=local_path,
                    local_sha256=remote_hash,
                    remote_sha256=remote_hash,
                    base_sha256=remote_hash,
                    remote_revision=remote_revision,
                    version=max(new_ver, 1),
                    local_mtime=os.path.getmtime(local_path),
                    remote_mtime=remote_mtime or now,
                    updated_at=now,
                    conflict_state="clean",
                )
            elif decision.action == "keep_local":
                if decision.conflict_detected:
                    self._pending_conflicts.append({
                        "object_id": existing_rec.object_id if existing_rec else compute_object_id(local_path),
                        "path": local_path,
                        "local_sha256": local_hash,
                        "remote_sha256": remote_hash,
                        "remote_revision": remote_revision,
                        "resolution": "kept_local",
                        "reason": decision.reason,
                        "timestamp": now,
                    })
            elif decision.action == "preserve_both":
                conflict_path = make_conflict_path(local_path, remote_hash)
                atomic_write_bytes(conflict_path, content_bytes, mode=0o600)
                saved_path = conflict_path
                conflict_entry = {
                    "object_id": existing_rec.object_id if existing_rec else compute_object_id(local_path),
                    "path": local_path,
                    "conflict_copy": conflict_path,
                    "local_sha256": local_hash,
                    "remote_sha256": remote_hash,
                    "remote_revision": remote_revision,
                    "resolution": "preserved_both",
                    "reason": decision.reason,
                    "timestamp": now,
                }
                self._pending_conflicts.append(conflict_entry)
                self._sync_records[conflict_path] = SyncRecord(
                    object_id=compute_object_id(conflict_path),
                    relative_path=conflict_path,
                    local_sha256=remote_hash,
                    remote_sha256=remote_hash,
                    base_sha256=remote_hash,
                    remote_revision=remote_revision,
                    version=1,
                    local_mtime=os.path.getmtime(conflict_path),
                    remote_mtime=remote_mtime or now,
                    updated_at=now,
                    conflict_state="preserved_copy",
                )
            elif decision.action == "ask_user":
                self._pending_conflicts.append({
                    "object_id": existing_rec.object_id if existing_rec else compute_object_id(local_path),
                    "path": local_path,
                    "local_sha256": local_hash,
                    "remote_sha256": remote_hash,
                    "remote_revision": remote_revision,
                    "resolution": "pending_user",
                    "reason": decision.reason,
                    "timestamp": now,
                })
                if existing_rec:
                    existing_rec.conflict_state = "pending_user"

            self._save_sync_index()

        logger.info("Cloud document reconciled (%s / %s): %s", decision.action, decision.reason, saved_path)
        return saved_path

    async def run_async_sync(self, interval_seconds: float = 60.0) -> None:
        """Continuous non-blocking background sync loop."""
        import asyncio
        self._running = True
        logger.info(f"BrainSyncService background loop running (interval: {interval_seconds}s).")
        while self._running:
            try:
                self.sync_local_to_cloud()
            except Exception as e:
                logger.warning(f"Error in BrainSync loop: {e}")
            await asyncio.sleep(interval_seconds)

    def stop(self) -> None:
        self._running = False


global_brain_sync = BrainSyncService()
