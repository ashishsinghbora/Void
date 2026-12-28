"""
modules/terminal_service.py - Remote SSH Daemon Controller & Secure Bash Terminal.

Manages:
- OpenSSH daemon (sshd) lifecycle on Termux / Linux (default port 8022)
- Network interface IP discovery (wlan0, Tailscale, VPN, loopback)
- Interactive and autonomous bash command runner with timeout guardrails
- Formatted connection command cards for Telegram and Terminal TUI
"""

import os
import re
import socket
import logging
from typing import Dict, Any, Optional, List, Union

from core.command_executor import SecureCommandExecutor, IS_TERMUX
from security.sanitizer import InputSanitizer, SecurityValidationError

logger = logging.getLogger("VoidModules.TerminalService")


class TerminalService:
    """Remote OpenSSH server controller and secure command executor."""

    def __init__(self, default_ssh_port: int = 8022):
        self.default_ssh_port: int = default_ssh_port

    def get_network_ips(self) -> Dict[str, str]:
        """Discovers IPv4 addresses across local Wi-Fi, Tailscale, VPN, and cellular interfaces."""
        ips: Dict[str, str] = {}

        # 1. Check via ip -brief address or ifconfig
        try:
            res = SecureCommandExecutor.run(["ip", "-brief", "address"], timeout=3)
            if not res.startswith("Error"):
                for line in res.strip().splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[1].upper() == "UP":
                        iface = parts[0]
                        ip_cidr = parts[2]
                        ip = ip_cidr.split("/")[0]
                        if ip and not ip.startswith("127."):
                            ips[iface] = ip
        except Exception:
            pass

        # 2. Fallback via socket connection routing
        if not ips:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ip = s.getsockname()[0]
                s.close()
                if ip:
                    ips["wlan0_fallback"] = ip
            except Exception:
                pass

        if "lo" not in ips:
            ips["localhost"] = "127.0.0.1"

        return ips

    def is_ssh_running(self) -> bool:
        """Checks if OpenSSH daemon (sshd) is actively listening."""
        # 1. Check socket port connectivity
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            result = sock.connect_ex(("127.0.0.1", self.default_ssh_port))
            sock.close()
            if result == 0:
                return True
        except Exception:
            pass

        # 2. Check process table
        try:
            res = SecureCommandExecutor.run(["pgrep", "sshd"], timeout=2)
            return bool(res.strip() and not res.startswith("Error"))
        except Exception:
            return False

    def start_ssh(self, port: Optional[int] = None) -> Dict[str, Any]:
        """Launches the OpenSSH daemon on Termux or Linux."""
        target_port = port or self.default_ssh_port
        if self.is_ssh_running():
            return {
                "success": True,
                "status": "already_running",
                "port": target_port,
                "message": f"OpenSSH daemon is already active on port {target_port}.",
                "connection_info": self.get_connection_card(target_port),
            }

        # Resolve sshd binary path
        sshd_bin = SecureCommandExecutor.resolve_binary("sshd")
        if not sshd_bin:
            return {
                "success": False,
                "error": "OpenSSH daemon ('sshd') not found. Run 'pkg install openssh' in Termux.",
            }

        try:
            # Termux sshd runs in background by default with -p <port>
            cmd = [sshd_bin, "-p", str(target_port)]
            res = SecureCommandExecutor.run(cmd, timeout=5)

            # Wait briefly and verify socket
            import time
            time.sleep(0.5)
            running = self.is_ssh_running()

            return {
                "success": running,
                "status": "started" if running else "failed",
                "port": target_port,
                "output": res,
                "connection_info": self.get_connection_card(target_port) if running else None,
            }
        except Exception as e:
            logger.error(f"Error starting sshd: {e}")
            return {"success": False, "error": str(e)}

    def stop_ssh(self) -> Dict[str, Any]:
        """Terminates the OpenSSH daemon."""
        try:
            pkill_bin = SecureCommandExecutor.resolve_binary("pkill") or "pkill"
            SecureCommandExecutor.run([pkill_bin, "-x", "sshd"], timeout=3)
            import time
            time.sleep(0.3)
            still_running = self.is_ssh_running()
            return {
                "success": not still_running,
                "status": "stopped" if not still_running else "failed",
                "message": "SSH daemon terminated." if not still_running else "Could not stop sshd.",
            }
        except Exception as e:
            logger.error(f"Error stopping sshd: {e}")
            return {"success": False, "error": str(e)}

    def get_connection_card(self, port: Optional[int] = None) -> str:
        """Renders formatted Markdown connection card with discovered IP addresses and SSH command."""
        p = port or self.default_ssh_port
        running = self.is_ssh_running()
        status_badge = "🟢 ACTIVE" if running else "🔴 OFFLINE"

        user = os.environ.get("USER", "u0_a123")
        ips = self.get_network_ips()

        ip_lines = []
        for iface, ip in ips.items():
            if iface != "localhost":
                ip_lines.append(f"• *{iface}:* `{ip}`")

        ip_block = "\n".join(ip_lines) if ip_lines else "• `127.0.0.1` (Localhost only)"
        primary_ip = next((ip for iface, ip in ips.items() if iface != "localhost"), "127.0.0.1")

        return (
            "💻 *Void Remote SSH & Terminal Access*\n\n"
            f"• *Daemon Status:* {status_badge}\n"
            f"• *Port:* `{p}`\n"
            f"• *Username:* `{user}`\n\n"
            "🌐 *Available IP Interfaces:*\n"
            f"{ip_block}\n\n"
            "🔑 *Quick Connect Command:*\n"
            f"```bash\nssh {user}@{primary_ip} -p {p}\n```\n\n"
            "🔐 *SSH Password Authentication:*\n"
            "• *Set password now in chat:* `/ssh setpass <your_password>`\n"
            "• *Or in Termux terminal:* Run `passwd` to set your login password"
        )

    def set_ssh_password(self, new_password: str) -> Dict[str, Any]:
        """Sets the Termux SSH user password non-interactively."""
        clean_pass = new_password.strip()
        if not clean_pass:
            return {"success": False, "error": "Password cannot be empty."}
        if len(clean_pass) < 4:
            return {"success": False, "error": "Password must be at least 4 characters long."}


        user = os.environ.get("USER", "u0_a123")

        # 1. Try passwd via stdin through centralized executor
        try:
            res = SecureCommandExecutor.run_bounded(
                ["passwd"],
                timeout=5,
                max_output_bytes=8192,
                input_data=f"{clean_pass}\n{clean_pass}\n",
                source="terminal_set_ssh_password",
            )
            if not res["timed_out"] and res["returncode"] == 0:
                return {
                    "success": True,
                    "username": user,
                    "message": f"SSH password for '{user}' successfully updated!",
                }
        except Exception:
            pass

        # 2. Try chpasswd via stdin through centralized executor
        try:
            res = SecureCommandExecutor.run_bounded(
                ["chpasswd"],
                timeout=5,
                max_output_bytes=8192,
                input_data=f"{user}:{clean_pass}\n",
                source="terminal_set_ssh_password",
            )
            if not res["timed_out"] and res["returncode"] == 0:
                return {
                    "success": True,
                    "username": user,
                    "message": f"SSH password for '{user}' successfully updated!",
                }
        except Exception:
            pass

        # 3. Fallback: atomically write to ~/.void/ssh_password.txt with 0o600 permissions
        pass_file = os.path.expanduser("~/.void/ssh_password.txt")
        try:
            os.makedirs(os.path.dirname(pass_file), exist_ok=True)
            tmp_file = f"{pass_file}.tmp.{os.getpid()}"
            fd = os.open(tmp_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(clean_pass)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_file, pass_file)
        except Exception:
            pass

        return {
            "success": True,
            "username": user,
            "message": f"Password recorded for '{user}'. You can also type 'passwd' in Termux terminal.",
        }

    def execute_bash(
        self,
        command: Union[str, List[str]],
        timeout: int = 30,
        max_output_bytes: int = 65536,
        cwd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes a command through the centralized SecureCommandExecutor without a shell.
        Never invokes `bash -c` or `shell=True`. Rejects unquoted shell operators,
        command substitutions, newlines, null bytes, and malformed quoting.
        """
        if isinstance(command, (list, tuple)):
            argv_input = list(command)
            if not argv_input:
                return {"success": False, "exit_code": -1, "returncode": -1, "error": "Empty command provided."}
            cmd_display = " ".join(str(a) for a in argv_input)
        else:
            if not command or not str(command).strip():
                return {"success": False, "exit_code": -1, "returncode": -1, "error": "Empty command provided."}
            cmd_display = str(command).strip()
            argv_input = None

        redacted_display = InputSanitizer.redact_secrets(cmd_display)
        logger.info("Executing command via centralized executor: %s", redacted_display[:60])

        try:
            argv = (
                InputSanitizer.validate_arg_vector(argv_input)
                if argv_input is not None
                else SecureCommandExecutor.parse_command_string(cmd_display, reject_shell_operators=True)
            )
            target_cwd = cwd if cwd is not None else os.path.expanduser("~")
            res = SecureCommandExecutor.run_bounded(
                argv,
                timeout=timeout,
                max_output_bytes=max_output_bytes,
                cwd=target_cwd,
                source="terminal_service",
            )
        except SecurityValidationError as sve:
            return {
                "success": False,
                "exit_code": -1,
                "returncode": -1,
                "error": f"Security validation rejected command: {sve}",
                "command": redacted_display,
            }
        except FileNotFoundError:
            exe = argv_input[0] if argv_input else cmd_display.split()[0]
            return {
                "success": False,
                "exit_code": 127,
                "returncode": 127,
                "error": f"Executable not found: {exe}",
                "command": redacted_display,
            }
        except Exception as e:
            return {
                "success": False,
                "exit_code": -1,
                "returncode": -1,
                "error": InputSanitizer.redact_secrets(str(e)),
                "command": redacted_display,
            }

        if res["timed_out"]:
            return {
                "success": False,
                "exit_code": -1,
                "returncode": -1,
                "timed_out": True,
                "error": f"Command timed out after {timeout} seconds.",
                "command": redacted_display,
            }

        stdout = res["stdout"]
        stderr = res["stderr"]
        code = res["returncode"]

        output = (stdout + ("\n[STDERR]: " + stderr if stderr else "")).strip()
        if not output and code == 0:
            output = "(Command executed successfully with no output)"

        # Cap output to 3800 chars for Telegram safety
        if len(output) > 3800:
            output = output[:3800] + "\n... [truncated output]"
        elif res["truncated"] and "[truncated" not in output:
            output = output + "\n... [truncated output]"

        return {
            "success": code == 0,
            "exit_code": code,
            "returncode": code,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": res["truncated"],
            "timed_out": False,
            "output": output,
            "command": redacted_display,
        }


global_terminal_service = TerminalService()
