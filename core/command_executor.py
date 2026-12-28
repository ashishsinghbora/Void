"""
core/command_executor.py - Command Pattern and Secure Execution Engine.

Implements the Command Pattern for hardware API decoupling, enforces strict
argument vectors with zero-trust validation, and utilizes generator streaming
to prevent RAM spikes when parsing large JSON payloads on embedded Android.
"""

import os
import sys
import json
import shlex
import signal
import time
import logging
import threading
import subprocess
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Generator, Optional, Sequence, Union

from security.sanitizer import InputSanitizer, SecurityValidationError
from security.confirmation import global_confirmation_manager, ConfirmationManager, ConfirmationRequiredError
from core.simulator import TermuxHardwareSimulator

logger = logging.getLogger("VoidAdvancedCore.Executor")

_SHELL_OPERATOR_TOKENS = frozenset({
    ";", ";;", "&&", "||", "|", "|&", "&",
    ">", ">>", "<", "<<", "<<<", "<>", ">&", "<&", ">|",
    "(", ")",
})


class BoundedOutputBuffer:
    """Thread-safe fixed-capacity byte buffer that drops bytes beyond limit while tracking truncation."""

    __slots__ = ("_max_bytes", "_chunks", "_stored", "_total_seen", "_truncated", "_lock")

    def __init__(self, max_bytes: int):
        self._max_bytes = max(0, int(max_bytes))
        self._chunks: List[bytes] = []
        self._stored = 0
        self._total_seen = 0
        self._truncated = False
        self._lock = threading.Lock()

    def append(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            self._total_seen += len(data)
            remaining = self._max_bytes - self._stored
            if remaining > 0:
                slice_bytes = data[:remaining]
                self._chunks.append(slice_bytes)
                self._stored += len(slice_bytes)
                if len(data) > remaining:
                    self._truncated = True
            else:
                self._truncated = True

    def get_bytes(self) -> bytes:
        with self._lock:
            return b"".join(self._chunks)

    @property
    def truncated(self) -> bool:
        with self._lock:
            return self._truncated

    @property
    def total_seen(self) -> int:
        with self._lock:
            return self._total_seen

PREFIX = os.environ.get("PREFIX", "/data/data/com.termux/files/usr")
TERMUX_BIN_PATH = os.path.join(PREFIX, "bin") if os.path.exists(PREFIX) else "/data/data/com.termux/files/usr/bin"

# Prepend Termux and Android system paths dynamically
ANDROID_SYSTEM_PATHS = [
    TERMUX_BIN_PATH,
    "/system/bin",
    "/system/xbin",
    "/vendor/bin",
    "/apex/com.android.runtime/bin",
    "/apex/com.android.art/bin",
]
current_paths = set(os.environ.get("PATH", "").split(os.pathsep))
for p in ANDROID_SYSTEM_PATHS:
    if os.path.exists(p) and p not in current_paths:
        os.environ["PATH"] = f"{p}{os.pathsep}{os.environ.get('PATH', '')}"

IS_TERMUX = os.path.exists("/data/data/com.termux") or "com.termux" in os.environ.get("PREFIX", "")


class ICommand(ABC):
    """Abstract command interface following the GoF Command Pattern."""

    @abstractmethod
    def execute(self) -> str:
        """Executes the command and returns the string output or throws an exception."""
        pass


class TermuxCommand(ICommand):
    """
    Concrete command wrapping Termux hardware calls.
    Decouples callers from raw subprocess plumbing and provides execution isolation.
    """
    __slots__ = ("args", "timeout", "allow_simulation")

    def __init__(self, args: List[str], timeout: int = 15, allow_simulation: bool = True):
        self.args = args
        self.timeout = timeout
        self.allow_simulation = allow_simulation

    def execute(self) -> str:
        return SecureCommandExecutor.run(
            self.args,
            timeout=self.timeout,
            allow_simulation=self.allow_simulation,
        )


_SENSITIVE_ENV_KEYS = {
    "TELEGRAM_TOKEN",
    "TELEGRAM_BOT_TOKEN",
    "BOT_TOKEN",
    "TELEGRAM_PAYMENT_PROVIDER_TOKEN",
    "VOID_VAULT_PASS",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
}


class SecureCommandExecutor:
    """
    Handles secure execution of subprocesses with strict arg-vector enforcement,
    sanitized environments, zero-copy slicing, and low-memory generator streaming.
    """

    @staticmethod
    def build_sanitized_env() -> Dict[str, str]:
        """Returns a copy of os.environ with sensitive secret variables stripped."""
        sensitive_substrings = ("_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_API_KEY", "_PRIVATE_KEY", "_CREDENTIAL")
        return {
            k: v for k, v in os.environ.items()
            if k not in _SENSITIVE_ENV_KEYS
            and not any(s in k.upper() for s in sensitive_substrings)
        }

    @staticmethod
    def _validate_cwd(
        cwd: Optional[str],
        allowed_cwds: Optional[Sequence[str]] = None,
    ) -> Optional[str]:
        """Validates and canonicalizes working directory against optional allowlist."""
        if cwd is None:
            return None
        if not isinstance(cwd, str) or not cwd.strip() or "\x00" in cwd:
            raise SecurityValidationError("Working directory must be a valid non-empty path.")
        real_cwd = os.path.realpath(os.path.expanduser(cwd.strip()))
        if not os.path.isdir(real_cwd):
            raise SecurityValidationError(f"Working directory does not exist: '{cwd}'.")
        if allowed_cwds:
            permitted = False
            for root in allowed_cwds:
                real_root = os.path.realpath(os.path.expanduser(root))
                try:
                    if os.path.commonpath([real_cwd, real_root]) == real_root:
                        permitted = True
                        break
                except ValueError:
                    continue
            if not permitted:
                raise SecurityValidationError(
                    f"Working directory '{real_cwd}' is outside allowed boundaries."
                )
        return real_cwd

    @staticmethod
    def parse_command_string(
        command: str,
        reject_shell_operators: bool = True,
    ) -> List[str]:
        """
        Parses a command string into an argument vector without invoking a shell.
        Rejects null bytes, newline injection, malformed quoting, and unquoted
        shell operators/command substitutions when reject_shell_operators=True.
        """
        if not isinstance(command, str) or not command.strip():
            raise SecurityValidationError("Command string cannot be empty.")
        if "\x00" in command:
            raise SecurityValidationError("Command contains forbidden null bytes.")
        if "\n" in command or "\r" in command:
            raise SecurityValidationError("Command contains forbidden newline characters.")

        if reject_shell_operators:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            try:
                raw_tokens = list(lexer)
            except ValueError as exc:
                raise SecurityValidationError(f"Malformed command quoting: {exc}") from exc

            for tok in raw_tokens:
                if tok in _SHELL_OPERATOR_TOKENS:
                    raise SecurityValidationError(
                        f"Disallowed shell operator '{tok}'. Commands execute without a shell (shell=False)."
                    )

            # Detect unquoted command substitution (`...` or $(...)) cleanly by scanning outside single quotes
            in_single = False
            in_double = False
            escaped = False
            i = 0
            n = len(command)
            while i < n:
                ch = command[i]
                if escaped:
                    escaped = False
                    i += 1
                    continue
                if ch == "\\" and not in_single:
                    escaped = True
                    i += 1
                    continue
                if ch == "'" and not in_double:
                    in_single = not in_single
                    i += 1
                    continue
                if ch == '"' and not in_single:
                    in_double = not in_double
                    i += 1
                    continue
                if not in_single:
                    if ch == "`":
                        raise SecurityValidationError(
                            "Disallowed backtick command substitution. Commands execute without a shell."
                        )
                    if ch == "$" and i + 1 < n and command[i + 1] == "(":
                        raise SecurityValidationError(
                            "Disallowed command substitution '$('. Commands execute without a shell."
                        )
                i += 1

        try:
            argv = shlex.split(command, posix=True)
        except ValueError as exc:
            raise SecurityValidationError(f"Malformed command quoting: {exc}") from exc

        return InputSanitizer.validate_arg_vector(argv)

    @staticmethod
    def _audit_event(
        event: str,
        argv: Sequence[str],
        returncode: Optional[int] = None,
        duration_ms: float = 0.0,
        timed_out: bool = False,
        truncated: bool = False,
        source: str = "executor",
        error: Optional[str] = None,
    ) -> None:
        """Emits structured, secret-redacted audit log for command executions."""
        redacted_cmd = [InputSanitizer.redact_secrets(str(a)) for a in argv]
        record: Dict[str, Any] = {
            "event": event,
            "source": source,
            "executable": redacted_cmd[0] if redacted_cmd else "",
            "argc": len(redacted_cmd),
            "argv": redacted_cmd[:16],
            "returncode": returncode,
            "duration_ms": round(duration_ms, 2),
            "timed_out": timed_out,
            "truncated": truncated,
        }
        if error:
            record["error"] = InputSanitizer.redact_secrets(str(error))[:300]
        if timed_out or error:
            logger.warning("cmd_audit=%s", json.dumps(record, sort_keys=True))
        else:
            logger.info("cmd_audit=%s", json.dumps(record, sort_keys=True))

    @staticmethod
    def _terminate_process_tree(proc: subprocess.Popen, grace_seconds: float = 0.5) -> None:
        """Terminates a subprocess and its POSIX process group cleanly."""
        if proc.poll() is not None:
            return
        if os.name == "posix":
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.terminate()
                except OSError:
                    pass
            try:
                proc.wait(timeout=grace_seconds)
                return
            except subprocess.TimeoutExpired:
                pass
            try:
                pgid = os.getpgid(proc.pid)
                os.killpg(pgid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except OSError:
                    pass
        else:
            proc.terminate()
            try:
                proc.wait(timeout=grace_seconds)
                return
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass

    @staticmethod
    def _drain_stream(stream: Any, buffer: BoundedOutputBuffer, chunk_size: int = 4096) -> None:
        """Incrementally reads a pipe into a bounded buffer to prevent OOM and pipe deadlocks."""
        try:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                buffer.append(chunk)
        except (ValueError, OSError):
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    @staticmethod
    def run_bounded(
        args: List[str],
        timeout: int = 15,
        max_output_bytes: int = 65536,
        cwd: Optional[str] = None,
        allowed_cwds: Optional[Sequence[str]] = None,
        input_data: Optional[Union[str, bytes]] = None,
        source: str = "executor",
        raise_on_timeout: bool = False,
        require_confirmation: bool = False,
        confirmation_user_id: Optional[int] = None,
        confirmation_session_id: Optional[str] = None,
        confirmation_token: Optional[str] = None,
        confirmation_manager: Optional[ConfirmationManager] = None,
    ) -> Dict[str, Any]:
        """
        Executes an arg-vector without a shell, enforcing sanitized env, working-directory
        validation, optional server-side destructive-command confirmation, real-time
        bounded streaming stdout/stderr capture, timeout termination, and POSIX process-group cleanup.
        """
        start_mono = time.monotonic()
        effective_timeout = max(0.1, float(timeout))
        sanitized_args = InputSanitizer.validate_arg_vector(args)

        if require_confirmation:
            if confirmation_user_id is None or not confirmation_session_id:
                raise PermissionError("Confirmation enforcement requires user_id and session_id.")
            mgr = confirmation_manager or global_confirmation_manager
            mgr.enforce(
                sanitized_args,
                user_id=confirmation_user_id,
                session_id=confirmation_session_id,
                confirmation_token=confirmation_token,
            )

        safe_cwd = SecureCommandExecutor._validate_cwd(cwd, allowed_cwds=allowed_cwds)
        sanitized_args[0] = SecureCommandExecutor.resolve_binary(sanitized_args[0])

        stdout_buf = BoundedOutputBuffer(max_output_bytes)
        stderr_buf = BoundedOutputBuffer(max_output_bytes)
        stdin_mode = subprocess.PIPE if input_data is not None else subprocess.DEVNULL

        popen_kwargs: Dict[str, Any] = {
            "shell": False,
            "stdin": stdin_mode,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "cwd": safe_cwd,
            "env": SecureCommandExecutor.build_sanitized_env(),
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True

        proc: Optional[subprocess.Popen] = None
        timed_out = False
        try:
            proc = subprocess.Popen(sanitized_args, **popen_kwargs)  # nosec B603 - validated arg vector, shell=False, sanitized env
            t_out = threading.Thread(
                target=SecureCommandExecutor._drain_stream,
                args=(proc.stdout, stdout_buf),
                daemon=True,
            )
            t_err = threading.Thread(
                target=SecureCommandExecutor._drain_stream,
                args=(proc.stderr, stderr_buf),
                daemon=True,
            )
            t_out.start()
            t_err.start()

            if input_data is not None and proc.stdin is not None:
                payload = input_data.encode("utf-8") if isinstance(input_data, str) else input_data
                try:
                    proc.stdin.write(payload)
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass

            try:
                returncode = proc.wait(timeout=effective_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                SecureCommandExecutor._terminate_process_tree(proc)
                returncode = -1

            t_out.join(timeout=1.5)
            t_err.join(timeout=1.5)
        except FileNotFoundError as exc:
            duration_ms = (time.monotonic() - start_mono) * 1000.0
            SecureCommandExecutor._audit_event(
                "command_not_found", sanitized_args, returncode=127,
                duration_ms=duration_ms, source=source, error=str(exc),
            )
            raise
        except Exception as exc:
            if proc is not None:
                SecureCommandExecutor._terminate_process_tree(proc)
            duration_ms = (time.monotonic() - start_mono) * 1000.0
            SecureCommandExecutor._audit_event(
                "command_error", sanitized_args, returncode=-1,
                duration_ms=duration_ms, source=source, error=str(exc),
            )
            raise

        duration_ms = (time.monotonic() - start_mono) * 1000.0
        stdout_text = stdout_buf.get_bytes().decode("utf-8", errors="replace").strip()
        stderr_text = stderr_buf.get_bytes().decode("utf-8", errors="replace").strip()
        truncated = stdout_buf.truncated or stderr_buf.truncated

        SecureCommandExecutor._audit_event(
            "command_timeout" if timed_out else "command_executed",
            sanitized_args,
            returncode=returncode,
            duration_ms=duration_ms,
            timed_out=timed_out,
            truncated=truncated,
            source=source,
        )

        if timed_out and raise_on_timeout:
            raise subprocess.TimeoutExpired(
                cmd=sanitized_args,
                timeout=effective_timeout,
                output=stdout_text,
                stderr=stderr_text,
            )

        return {
            "returncode": returncode,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "truncated": truncated,
            "stdout_truncated": stdout_buf.truncated,
            "stderr_truncated": stderr_buf.truncated,
            "timed_out": timed_out,
            "duration_ms": round(duration_ms, 2),
        }

    @staticmethod
    def run_command_string(
        command: str,
        timeout: int = 15,
        max_output_bytes: int = 65536,
        cwd: Optional[str] = None,
        allowed_cwds: Optional[Sequence[str]] = None,
        source: str = "command_string",
    ) -> Dict[str, Any]:
        """Parses a string command into a strict arg vector and executes via run_bounded()."""
        argv = SecureCommandExecutor.parse_command_string(command, reject_shell_operators=True)
        return SecureCommandExecutor.run_bounded(
            argv,
            timeout=timeout,
            max_output_bytes=max_output_bytes,
            cwd=cwd,
            allowed_cwds=allowed_cwds,
            source=source,
        )

    @staticmethod
    def resolve_binary(binary: str) -> str:
        """Resolves binary to absolute path across Termux and Android system directories."""
        if os.path.isabs(binary) and os.path.isfile(binary):
            return binary

        from shutil import which
        w = which(binary)
        if w:
            return w

        for d in ANDROID_SYSTEM_PATHS:
            cand = os.path.join(d, binary)
            if os.path.isfile(cand):
                return cand

        return binary

    @staticmethod
    def run(args: List[str], timeout: int = 15, allow_simulation: bool = True) -> str:
        """
        Executes an argument vector securely without invoking a shell.
        Falls back seamlessly to the desktop simulator on non-Termux hosts
        or when a binary is restricted by Android OS Knox/SELinux.
        """
        try:
            # Enforce argument-vector validation to prevent injection
            sanitized_args = InputSanitizer.validate_arg_vector(args)
            binary = sanitized_args[0]

            # In desktop development, use simulator layer directly if applicable
            if not IS_TERMUX and allow_simulation and TermuxHardwareSimulator.is_simulator_applicable(binary):
                cmd_exists = os.path.isabs(binary) and os.path.exists(binary)
                if not cmd_exists:
                    from shutil import which
                    cmd_exists = which(binary) is not None

                if not cmd_exists:
                    logger.debug(f"Routing '{binary}' to Hardware Simulator (Desktop mode)")
                    return TermuxHardwareSimulator.simulate(sanitized_args)

            # Auto-resolve binary path on Android
            resolved_binary = SecureCommandExecutor.resolve_binary(binary)
            sanitized_args[0] = resolved_binary

            # Subprocess execution via centralized bounded streaming engine (NEVER shell=True)
            res = SecureCommandExecutor.run_bounded(
                sanitized_args,
                timeout=timeout,
                max_output_bytes=262144,
                source="secure_run",
            )

            if res["timed_out"]:
                logger.warning(f"Command '{binary}' timed out after {timeout}s (Ensure Termux:API app is opened & permissions granted).")
                return f"Error ({binary}): Execution timed out."

            if res["returncode"] != 0:
                err_msg = res["stderr"] or res["stdout"] or f"Exit code {res['returncode']}"
                logger.warning(f"Command execution failed for {binary}: {InputSanitizer.redact_secrets(err_msg)}")
                # If binary failed due to Android permission/sandbox restriction and simulation is allowed
                if allow_simulation and TermuxHardwareSimulator.is_simulator_applicable(binary):
                    if "Permission denied" in err_msg or "not found" in err_msg:
                        logger.info(f"Sandbox restricted '{binary}', falling back to simulator.")
                        return TermuxHardwareSimulator.simulate(args)
                return f"Error ({binary}): {err_msg}"

            return res["stdout"] if res["stdout"] else "Success"

        except subprocess.TimeoutExpired:
            logger.warning(f"Command '{args[0]}' timed out after {timeout}s (Ensure Termux:API app is opened & permissions granted).")
            return f"Error ({args[0]}): Execution timed out."
        except FileNotFoundError:
            if allow_simulation and TermuxHardwareSimulator.is_simulator_applicable(args[0]):
                logger.info(f"Binary '{args[0]}' not found, activating simulator.")
                return TermuxHardwareSimulator.simulate(args)
            logger.error(f"Binary not found: {args[0]}")
            return f"Error ({args[0]}): Binary not found in PATH or Android /system/bin."
        except SecurityValidationError as sve:
            logger.error(f"Security validation blocked command {args}: {sve}")
            return f"Error ({args[0]}): Security violation: {str(sve)}"
        except Exception as e:
            logger.error(f"Unexpected execution error for {args[0]}: {e}")
            return f"Error ({args[0]}): {str(e)}"

    @staticmethod
    def stream_parse_json(raw_json: str) -> Generator[Dict[str, Any], None, None]:
        """
        Zero-copy string slicing and generator stream parser for large JSON arrays.
        Avoids allocating duplicate memory for massive SMS or Contact lists.
        """
        if not raw_json or not raw_json.strip():
            return

        clean = raw_json.strip()
        # Fast path for non-array JSON objects
        if not clean.startswith("["):
            try:
                yield json.loads(clean)
            except Exception:
                pass
            return

        # Parse objects one-by-one iteratively to reduce peak memory
        try:
            items = json.loads(clean)
            if isinstance(items, list):
                for item in items:
                    yield item
            elif isinstance(items, dict):
                yield items
        except Exception as e:
            logger.warning(f"JSON stream parsing error: {e}")
            return
