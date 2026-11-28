#!/usr/bin/env python3.11
r"""
ECH-Workers 客户端 - Python 版 (PyQt5)

界面与交互对齐 Rust/Tauri 版(client-gui-rust/src/index.html + style.css):
  - 服务器管理(新增/保存/重命名/删除配置)
  - 代理参数配置(服务器地址/身份令牌/优选地址/开启ECH/ECH域名/DOH地址/监听地址/路由分流)
  - 控制栏(系统代理/开机启动开关 + 启动/停止代理按钮)
  - 运行日志

配置文件与 Rust/Go 版共用同一份: %APPDATA%\ECHWorkersClient\config.json
外部依赖: ech-workers.exe 与本程序同目录

https://github.com/byJoey/ech-wk
"""

import json
import os
import random
import socket
import subprocess
import sys
import threading
from pathlib import Path

# PyInstaller 打包后 __file__ 指向 _internal 临时目录，需改用 exe 所在目录
IS_FROZEN = getattr(sys, "frozen", False)
if IS_FROZEN:
    BASE_DIR = Path(sys.executable).resolve().parent
    # 帮助文本里的程序名跟随实际 exe 文件名（重命名 exe 后自动变化）
    PROG_NAME = Path(sys.executable).name
else:
    BASE_DIR = Path(__file__).resolve().parent
    PROG_NAME = f"python {Path(sys.argv[0]).name}"

# Windows 特殊处理
if sys.platform == "win32":
    # 隐藏控制台窗口
    try:
        from ctypes import windll

        hwnd = windll.kernel32.GetConsoleWindow()
        if hwnd:
            windll.user32.ShowWindow(hwnd, 0)  # SW_HIDE = 0
    except:  # noqa: E722, S110
        pass

    # 高 DPI 支持 - 必须在导入 PyQt5 之前设置
    # 使用 PROCESS_PER_MONITOR_DPI_AWARE_V2 (Windows 10 1703+)
    try:
        from ctypes import windll

        try:
            windll.shcore.SetProcessDpiAwareness(2)
        except (AttributeError, OSError):
            try:
                windll.user32.SetProcessDPIAware()
            except:  # noqa: E722, S110
                pass
    except:  # noqa: E722, S110
        pass

# 检查 PyQt5
try:
    from PyQt5.QtCore import QEvent, QPointF, Qt, QThread, QTimer, pyqtSignal
    from PyQt5.QtGui import (
        QColor,
        QFont,
        QIcon,
        QPainter,
        QPixmap,
        QPolygonF,
    )
    from PyQt5.QtNetwork import QLocalServer, QLocalSocket
    from PyQt5.QtWidgets import (
        QAbstractButton,
        QAction,
        QApplication,
        QComboBox,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QInputDialog,
        QLabel,
        QLineEdit,
        QMainWindow,
        QMenu,
        QMessageBox,
        QPushButton,
        QSystemTrayIcon,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )

    # 修复: 安装路径含中文/非 ASCII 字符时(如本项目目录 "ws协议-ECHWorker"),
    # Qt 5.15.2 wheel 的 QLibraryInfo 会把插件目录解析成乱码路径("ws??"),
    # 导致 QApplication 启动报错:
    #   Could not find the Qt platform plugin "windows" in ""
    # 显式设置插件搜索路径环境变量即可绕过(环境变量按宽字符读取,不受影响)。
    if getattr(sys, "frozen", False) is False:
        try:
            import PyQt5 as _pyqt5_pkg

            _qt_plugins = os.path.join(
                os.path.dirname(os.path.abspath(_pyqt5_pkg.__file__)), "Qt5", "plugins"
            )
            if os.path.isdir(_qt_plugins):
                os.environ.setdefault("QT_PLUGIN_PATH", _qt_plugins)
                os.environ.setdefault("QT_QPA_PLATFORM_PLUGIN_PATH", _qt_plugins)
        except ImportError:
            pass

    # 高 DPI 支持 - 必须在创建 QApplication 之前设置
    if hasattr(Qt, "AA_EnableHighDpiScaling"):
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    if hasattr(Qt, "AA_UseHighDpiPixmaps"):
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    if sys.platform == "win32":
        os.environ.setdefault("QT_ENABLE_HIGHDPI_SCALING", "1")
        os.environ.setdefault("QT_SCALE_FACTOR_ROUNDING_POLICY", "Round")

except ImportError:
    print("错误: 未安装 PyQt5")
    print("安装命令: pip3 install PyQt5")
    sys.exit(1)

APP_VERSION = "1.5.0"
APP_TITLE = "ECH-Workers Client"

# 分流规则文件名(新版 ech-wk 核心 -rule-config 使用, 位于 ech-workers.exe 同目录)
RULE_CONFIG_FILE = "rules.yaml"


def get_app_dir():
    """获取程序所在目录（支持打包后的可执行文件）"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent.absolute()
    return Path(__file__).parent.absolute()


def normalize_doh_url(url):
    """DoH 地址规范化: 没有 http:// 或 https:// 前缀时自动补 https://(与 Rust 版一致)"""
    trimmed = url.strip()
    if not trimmed:
        return trimmed
    lower = trimmed.lower()
    if lower.startswith(("http://", "https://")):
        return trimmed
    return "https://" + trimmed


def get_free_listen_addr(used_ports=None):
    """随机分配未占用的 4 位监听端口(1000-9999)

    每次新增配置随机取一个当前系统可绑定的端口, 并避开 used_ports 中
    已被其他配置使用的端口, 保证各新增配置端口互不相同。
    """
    if used_ports is None:
        used_ports = set()
    for _ in range(200):
        port = random.randint(1000, 9999)
        if port in used_ports:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", port))
                return "127.0.0.1:%d" % port  # noqa: UP031
        except OSError:
            continue
    return ""


class ConfigManager:
    """配置管理器

    配置文件格式与 Rust/Go 版 GUI 完全兼容:
    { servers: [...], current_server_id, last_state: { was_running, system_proxy_enabled, auto_start_checked, preferred_mode } }
    Server 字段: id/name/server/listen/token/ip/dns/ech/routing_mode/use_ech
    use_ech 为 None 时表示旧配置无此字段, 默认启用 ECH(与 Go 版 omitempty 行为一致)
    """

    def __init__(self):
        if sys.platform == "win32":
            self.config_dir = (
                Path(os.getenv("APPDATA", Path.home())) / "ECHWorkersClient"
            )
        elif sys.platform == "darwin":
            self.config_dir = (
                Path.home() / "Library" / "Application Support" / "ECHWorkersClient"
            )
        else:
            self.config_dir = Path.home() / ".config" / "ECHWorkersClient"

        self.config_file = self.config_dir / "config.json"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.servers = []
        self.current_server_id = ""
        self.last_state = {
            "was_running": False,
            "system_proxy_enabled": False,
            "auto_start_checked": False,
            "preferred_mode": 0,
        }

    def load_config(self):
        """加载配置"""
        if self.config_file.exists():
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.servers = data.get("servers", [])
                    self.current_server_id = data.get("current_server_id") or ""
                    self.last_state = data.get(
                        "last_state",
                        {
                            "was_running": False,
                            "system_proxy_enabled": False,
                            "auto_start_checked": False,
                            "preferred_mode": 0,
                        },
                    )
                    if "preferred_mode" not in self.last_state:
                        self.last_state["preferred_mode"] = 0
            except Exception as e:  # noqa: BLE001
                print(f"加载配置失败: {e}")
                self.servers = []
                self.current_server_id = ""

        if not self.servers:
            self.ensure_default_server()

    def save_config(self):
        """保存配置"""
        try:
            data = {
                "servers": self.servers,
                "current_server_id": self.current_server_id,
                "last_state": self.last_state,
            }
            with open(self.config_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception as e:  # noqa: BLE001
            print(f"保存配置失败: {e}")

    @staticmethod
    def generate_server_id():
        """生成服务器 ID(与 Rust 版 server_{随机hex} 格式一致)"""
        return f"server_{random.getrandbits(32):x}"

    def ensure_default_server(self):
        """确保至少有一个服务器配置(与 Rust 版 ensure_default_server 一致)"""
        if self.servers:
            return
        default_server = {
            "id": self.generate_server_id(),
            "name": "默认服务器",
            "server": "example.workers.dev:443",
            "listen": "127.0.0.1:30000",
            "token": "",
            "ip": "",
            "dns": "dns.alidns.com/dns-query",
            "ech": "cloudflare-ech.com",
            "routing_mode": "global",
            # use_ech 不写入(None → 默认启用, 与旧配置/Go 版行为一致)
        }
        self.servers.append(default_server)
        self.current_server_id = default_server["id"]

    def get_current_server(self):
        """获取当前服务器配置"""
        if self.current_server_id:
            for server in self.servers:
                if server.get("id") == self.current_server_id:
                    return server
        return self.servers[0] if self.servers else None

    def set_current_server(self, server_id):
        """设置当前服务器"""
        self.current_server_id = server_id

    def upsert_server(self, server_data):
        """更新或添加服务器"""
        for i, server in enumerate(self.servers):
            if server.get("id") == server_data.get("id"):
                self.servers[i] = server_data
                return
        self.servers.append(server_data)

    def delete_server(self, server_id):
        """删除服务器"""
        self.servers = [s for s in self.servers if s.get("id") != server_id]
        if self.current_server_id == server_id:
            self.current_server_id = self.servers[0]["id"] if self.servers else ""


class ToggleSwitch(QAbstractButton):
    """滑块开关控件(模拟 Rust 版 CSS .switch/.slider 样式)"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedSize(30, 16)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)

        # 轨道: 未选中 #ccc / 选中 #667eea
        track = QColor("#667eea") if self.isChecked() else QColor("#cccccc")
        painter.setBrush(track)
        radius = self.height() / 2
        painter.drawRoundedRect(0, 0, self.width(), self.height(), radius, radius)

        # 圆形滑块
        knob = self.height() - 4  # 直径 12(30x16 尺寸下)
        x = 2 if not self.isChecked() else self.width() - knob - 2
        painter.setBrush(QColor("#ffffff"))
        painter.drawEllipse(int(x), 2, knob, knob)
        painter.end()


class ProcessThread(QThread):
    """ech-workers.exe 外部进程管理线程

    启动前清理残留进程(与 Rust 版 cleanup_existing_processes 一致);
    命令行参数与 Rust 版 external_proxy.rs 一致:
      -f 服务端地址(必需) / -l 监听 / -token / -ip / -dns(自动补 https://) /
      -ech / -routing / -use-ech=true|false(等号形式, 拆开会失效)
    """

    log_output = pyqtSignal(str)
    process_finished = pyqtSignal()

    EXE_NAME = "ech-workers.exe" if sys.platform == "win32" else "ech-workers"

    def __init__(self, config):
        super().__init__()
        self.config = config
        self.process = None
        self.is_running = False
        self._manual_stop = False

    # ---------- 进程检查/清理(Windows 用 tasklist/taskkill, 与 Rust 版一致) ----------

    @staticmethod
    def external_running():
        """检查系统中是否有 ech-workers.exe 进程在运行(含本程序未托管的外部进程)"""
        if sys.platform == "win32":
            try:
                result = subprocess.run(
                    ["tasklist", "/FI", "IMAGENAME eq ech-workers.exe", "/FO", "CSV"],
                    check=False,
                    capture_output=True,
                    creationflags=0x08000000,  # CREATE_NO_WINDOW
                )
                return "ech-workers.exe" in result.stdout.decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                return False
        else:
            try:
                result = subprocess.run(["ps", "aux"], check=False, capture_output=True)
                return "ech-workers" in result.stdout.decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                return False

    @staticmethod
    def cleanup_existing_processes():
        """清理系统中残留的 ech-workers.exe 进程(多次尝试, 与 Rust 版一致)"""
        if sys.platform != "win32":
            return
        import time

        for attempt in range(1, 4):
            try:
                result = subprocess.run(
                    ["tasklist", "/FI", "IMAGENAME eq ech-workers.exe", "/FO", "CSV"],
                    check=False,
                    capture_output=True,
                    creationflags=0x08000000,
                )
                if "ech-workers.exe" not in result.stdout.decode("utf-8", "replace"):
                    break

                subprocess.run(
                    ["taskkill", "/F", "/IM", "ech-workers.exe", "/T"],
                    check=False,
                    capture_output=True,
                    creationflags=0x08000000,
                )
                time.sleep(1.0)
            except Exception:  # noqa: BLE001
                break

    def _find_executable(self):
        """查找 ech-workers 可执行文件(优先程序同目录)"""
        exe_ext = ".exe" if sys.platform == "win32" else ""
        candidates = [
            get_app_dir() / f"ech-workers{exe_ext}",
            Path.cwd() / f"ech-workers{exe_ext}",
        ]
        for path in candidates:
            if path.exists():
                return str(path)

        import shutil

        found = shutil.which("ech-workers")
        return found

    def _build_command(self, exe_path):
        """构建 ech-workers.exe 命令行(与 Rust 版 external_proxy.rs 参数一致)"""
        cmd = [exe_path]

        # 必需参数: 服务端地址
        if self.config.get("server"):
            cmd.extend(["-f", self.config["server"]])
        if self.config.get("listen"):
            cmd.extend(["-l", self.config["listen"]])
        if self.config.get("token"):
            cmd.extend(["-token", self.config["token"]])
        if self.config.get("ip"):
            cmd.extend(["-ip", self.config["ip"]])
        if self.config.get("dns"):
            cmd.extend(["-dns", normalize_doh_url(self.config["dns"])])
        if self.config.get("ech"):
            cmd.extend(["-ech", self.config["ech"]])
        if self.config.get("routing_mode"):
            cmd.extend(["-routing", self.config["routing_mode"]])
        # ECH 开关: Go flag 包的 bool 标志必须写成等号形式,
        # 拆成 "-use-ech" "false" 两个参数时 false 会被当成位置参数丢弃, ECH 恒为开启
        cmd.append(
            "-use-ech=%s" % ("true" if self.config.get("use_ech", True) else "false")
        )
        return cmd

    def run(self):
        """启动并监控子进程"""
        exe_path = self._find_executable()
        if not exe_path:
            self.log_output.emit("[系统] 错误: 找不到 ech-workers 可执行文件!")
            self.log_output.emit("[系统] 请确保 ech-workers 与本程序位于同一目录:")
            self.log_output.emit(f"  - {get_app_dir() / self.EXE_NAME}")
            self.process_finished.emit()
            return

        # 启动前清理残留进程, 再确认无外部进程在运行
        self.cleanup_existing_processes()
        if self.external_running():
            self.log_output.emit(
                "[系统] 检测到外部 ech-workers.exe 进程正在运行, 请先停止后再启动"
            )
            self.process_finished.emit()
            return

        cmd = self._build_command(exe_path)

        # 启动参数摘要(token 脱敏, 与 Rust 版日志风格一致)
        self.log_output.emit(
            "[系统] 启动 ech-workers: server={} listen={} ip={} dns={} ech={} routing={} use_ech={} token={}".format(
                self.config.get("server", ""),
                self.config.get("listen", ""),
                self.config.get("ip", ""),
                self.config.get("dns", ""),
                self.config.get("ech", ""),
                self.config.get("routing_mode", ""),
                "true" if self.config.get("use_ech", True) else "false",
                "[REDACTED]" if self.config.get("token") else "(空)",
            )
        )

        popen_kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 1,
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW

        try:
            self.process = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as e:  # noqa: BLE001
            self.log_output.emit(f"[系统] 错误: 启动失败 - {e}")
            self.process_finished.emit()
            return

        self.is_running = True

        # stderr 独立线程读取(Go 的 log 默认输出到 stderr), 不加前缀, 与 Rust 版一致
        stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        stderr_thread.start()

        # stdout: 加 [STDOUT] 前缀, 与 Rust 版一致
        while self.is_running:
            line = self.process.stdout.readline()
            if not line:
                break
            decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if decoded:
                self.log_output.emit("[STDOUT] " + decoded)

        self.process.wait()
        self.is_running = False
        stderr_thread.join(timeout=2)
        self.process_finished.emit()

    def _read_stderr(self):
        try:
            for line in iter(self.process.stderr.readline, b""):
                decoded = line.decode("utf-8", errors="replace").rstrip("\r\n")
                if decoded:
                    self.log_output.emit(decoded)
        except Exception:  # noqa: BLE001, S110
            pass

    def stop(self):
        """停止进程(terminate → kill)"""
        self._manual_stop = True
        self.is_running = False
        if self.process:
            try:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except Exception:  # noqa: BLE001
                    self.process.kill()
            except Exception:  # noqa: BLE001, S110
                pass


class MainWindow(QMainWindow):
    """主窗口(布局对齐 Rust 版 index.html + style.css)"""

    # 路由分流下拉选项(与 Rust 版一致; 新核心中 bypass_cn 等价 rule)
    ROUTING_OPTIONS = [  # noqa: RUF012
        ("global", "全局模式"),
        ("bypass_cn", "规则模式"),
        ("none", "直连模式"),
    ]

    def __init__(self):
        super().__init__()
        self.config_manager = ConfigManager()
        self.config_manager.load_config()
        self.process_thread = None
        self.is_running = False  # UI 展示的运行状态
        self.tray_icon = None
        self._sys_toggling = False  # 系统代理切换进行中标志(防止轮询抢改开关状态)
        self._quitting = False

        self._init_ui()
        self._refresh_server_combo()
        self._load_server_to_form(self.config_manager.get_current_server() or {})
        self._init_tray_icon()
        self._init_password_events()

        # 启动时在日志中声明当前使用的配置(掩码字段看不出是哪套配置, 明确告知)
        _cur = self.config_manager.get_current_server()
        if _cur:
            self.append_log(
                "[系统] 当前配置: {} (服务器 {}, 监听 {}, 路由 {})".format(
                    _cur.get("name", ""),
                    _cur.get("server", ""),
                    _cur.get("listen", ""),
                    _cur.get("routing_mode", "global"),
                )
            )

        # 系统代理/开机启动开关显示实际系统状态(与 Rust 版 loadSystemSettings 一致)
        self._sync_toggles_from_system()

        # 启动时检测外部 ech-workers.exe 进程, 在运行则同步 UI(与 Rust 版 pollStartupStatus 一致)
        QTimer.singleShot(800, self._detect_external_at_startup)

        # 1 秒轮询: 同步运行状态指示灯 + 系统代理开关(与 Rust 版 1s 轮询一致)
        self._poll_timer = QTimer(self)
        self._poll_timer.timeout.connect(self._poll_status)
        self._poll_timer.start(1000)

    # =====================================================================
    # 界面构建
    # =====================================================================

    STYLESHEET = """
    QMainWindow {
        background-color: #f4f7f9;
    }
    #card {
        background: #ffffff;
        border-radius: 10px;
    }
    #title {
        font-size: 15px;
        font-weight: bold;
        color: #333333;
    }
    #statusText {
        font-size: 12px;
        color: #666666;
    }
    #statusDot {
        border-radius: 4px;
        background: #dc3545;
    }
    #statusDotActive {
        border-radius: 4px;
        background: #28a745;
    }
    QLabel[class="sectionTitle"] {
        font-size: 13px;
        font-weight: bold;
        color: #667eea;
    }
    #serverCombo {
        border: 1px solid #dddddd;
        border-radius: 4px;
        padding: 2px 10px;
        font-size: 12px;
        background: white;
    }
    /* 按钮样式作用域限定在主窗口卡片内:
       否则 QInputDialog/QMessageBox 等弹窗是主窗口子对象, 会继承
       "白字+无背景"规则导致弹窗内按钮不可见; 限定后弹窗按钮用系统原生样式, 各状态完好 */
    #card QPushButton {
        color: white;
        border: none;
        border-radius: 4px;
        font-size: 12px;
        font-weight: 500;
        font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
        padding: 3px 12px;
    }
    /* Qt QSS 中 ID 选择器优先级高于类型选择器, hover/pressed/disabled 必须按 ID 逐一覆盖才生效 */
    #btnAdd, #btnStart  { background: #667eea; }
    #btnAdd:hover, #btnStart:hover  { background: #5b6fe4; }
    #btnAdd:pressed, #btnStart:pressed { background: #4e62d6; }
    #btnSave   { background: #28a745; }
    #btnSave:hover { background: #23923d; }
    #btnSave:pressed { background: #1e7e34; }
    #btnRename { background: #f0a020; }
    #btnRename:hover { background: #d68f1c; }
    #btnRename:pressed { background: #c18118; }
    #btnDelete, #btnStop { background: #dc3545; }
    #btnDelete:hover, #btnStop:hover { background: #c62f3e; }
    #btnDelete:pressed, #btnStop:pressed { background: #ad2a38; }
    #btnStart  { font-weight: 600; }
    #btnStop   { font-weight: 600; }
    #card QPushButton:disabled,
    QPushButton#btnAdd:disabled, QPushButton#btnSave:disabled,
    QPushButton#btnRename:disabled, QPushButton#btnDelete:disabled,
    QPushButton#btnStart:disabled, QPushButton#btnStop:disabled {
        background: #cccccc; color: #f5f5f5;
    }
    #card #btnClear {
        background: transparent;
        color: #667eea;
        font-size: 11px;
        font-weight: normal;
        padding: 0px;
    }
    #card #btnClear:hover { color: #4e62d6; text-decoration: underline; }
    QLineEdit, QComboBox {
        border: 1px solid #dddddd;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 12px;
        background: white;
        color: #333333;
    }
    QLineEdit:focus, QComboBox:focus { border: 1px solid #667eea; }
    QLineEdit:disabled, QComboBox:disabled {
        background: #f0f0f0;
        color: #999999;
    }
    QComboBox::drop-down { border: none; width: 18px; }
    QComboBox QAbstractItemView {
        background: white;
        border: 1px solid #dddddd;
        selection-background-color: #667eea;
        selection-color: white;
        outline: none;
    }
    QLabel[class="formLabel"] {
        font-size: 12px;
        color: #555555;
    }
    #controlBar {
        background: #f8f9fa;
        border-radius: 6px;
    }
    QLabel[class="switchLabel"] {
        font-size: 12px;
        color: #444444;
    }
    #switchDivider { color: #dddddd; }
    #outputHeader {
        font-size: 13px;
        font-weight: 600;
        color: #666666;
    }
    #logText {
        background: #1e1e1e;
        color: #dcdcdc;
        border: 1px solid #333333;
        border-radius: 5px;
        padding: 6px;
        font-family: "Consolas", "Courier New", monospace;
        font-size: 11px;
    }
    #toast {
        border-radius: 4px;
        padding: 6px 16px;
        font-size: 11px;
        font-weight: 500;
    }
    """

    def _init_ui(self):
        """初始化界面(布局对齐 Rust 版 index.html, 紧凑尺寸)"""
        self.setWindowTitle(APP_TITLE)
        # 紧凑窗口: 逻辑像素 560x520(高 DPI 下不再占满整屏), 固定大小并居中
        self.setFixedSize(560, 520)
        screen = QApplication.primaryScreen().availableGeometry()
        self.move(
            screen.x() + (screen.width() - self.width()) // 2,
            screen.y() + (screen.height() - self.height()) // 2,
        )

        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(0)

        card = QFrame()
        card.setObjectName("card")
        outer.addWidget(card)

        root = QVBoxLayout(card)
        root.setContentsMargins(14, 10, 14, 12)
        root.setSpacing(8)

        # ---- 头部: 标题 + 状态指示 ----
        header = QHBoxLayout()
        title = QLabel(APP_TITLE)
        title.setObjectName("title")
        header.addWidget(title)
        header.addStretch()

        status_box = QHBoxLayout()
        status_box.setSpacing(6)
        self.status_dot = QLabel()
        self.status_dot.setFixedSize(8, 8)
        self.status_dot.setObjectName("statusDot")
        self.status_text = QLabel("未连接")
        self.status_text.setObjectName("statusText")
        status_box.addWidget(self.status_dot)
        status_box.addWidget(self.status_text)
        header.addLayout(status_box)
        root.addLayout(header)

        header_line = QFrame()
        header_line.setFrameShape(QFrame.HLine)
        header_line.setStyleSheet(
            "color:#eeeeee; background-color:#eeeeee; border:none; max-height:1px;"
        )
        root.addWidget(header_line)

        # ---- 服务器管理 ----
        self._add_section_title(root, "🌐 服务器管理")

        server_row = QHBoxLayout()
        server_row.setSpacing(8)
        self.server_combo = QComboBox()
        self.server_combo.setObjectName("serverCombo")
        self.server_combo.addItem("选择服务器配置...", "")
        self.server_combo.currentIndexChanged.connect(self.on_server_changed)
        server_row.addWidget(self.server_combo, 1)

        self.add_btn = QPushButton("新增")
        self.add_btn.setObjectName("btnAdd")
        self.add_btn.setCursor(Qt.PointingHandCursor)
        self.add_btn.clicked.connect(self.add_server)
        self.save_btn = QPushButton("保存")
        self.save_btn.setObjectName("btnSave")
        self.save_btn.setCursor(Qt.PointingHandCursor)
        self.save_btn.clicked.connect(self.save_server)
        self.rename_btn = QPushButton("重命名")
        self.rename_btn.setObjectName("btnRename")
        self.rename_btn.setCursor(Qt.PointingHandCursor)
        self.rename_btn.clicked.connect(self.rename_server)
        self.delete_btn = QPushButton("删除")
        self.delete_btn.setObjectName("btnDelete")
        self.delete_btn.setCursor(Qt.PointingHandCursor)
        self.delete_btn.clicked.connect(self.delete_server)
        for btn in (self.add_btn, self.save_btn, self.rename_btn, self.delete_btn):
            btn.setFixedHeight(26)
            server_row.addWidget(btn)
        root.addLayout(server_row)

        # ---- 代理参数配置(两列网格, 与 Rust 版 config-grid 一致) ----
        self._add_section_title(root, "🔧 代理参数配置")

        grid = QGridLayout()
        grid.setHorizontalSpacing(20)
        grid.setVerticalSpacing(6)

        self.server_edit = QLineEdit()
        self.server_edit.setPlaceholderText("example.workers.dev:443")
        self.token_edit = QLineEdit()
        self.token_edit.setPlaceholderText("Token")
        self.ip_edit = QLineEdit()
        self.ip_edit.setPlaceholderText("1.2.3.4")
        self.ech_toggle = QComboBox()
        self.ech_toggle.addItems(["启用", "禁用"])
        self.ech_edit = QLineEdit()
        self.ech_edit.setText("cloudflare-ech.com")
        self.dns_edit = QLineEdit()
        self.dns_edit.setText("https://223.5.5.5/dns-query")
        self.listen_edit = QLineEdit()
        self.listen_edit.setText("127.0.0.1:30000")
        self.routing_combo = QComboBox()
        for value, text in self.ROUTING_OPTIONS:
            self.routing_combo.addItem(text, value)

        # 密码样式输入框(焦点时显示明文, 与 Rust 版 password-input 一致)
        for field in (self.server_edit, self.token_edit, self.ip_edit):
            field.setEchoMode(QLineEdit.Password)

        rows = [
            ("服务器地址", self.server_edit, "身份令牌", self.token_edit),
            ("优选地址", self.ip_edit, "开启 ECH", self.ech_toggle),
            ("ECH 域名", self.ech_edit, "DOH 地址", self.dns_edit),
            ("监听地址", self.listen_edit, "路由分流", self.routing_combo),
        ]
        for row, (l1, w1, l2, w2) in enumerate(rows):
            grid.addWidget(self._make_form_label(l1), row, 0)
            grid.addWidget(w1, row, 1)
            grid.addWidget(self._make_form_label(l2), row, 2)
            grid.addWidget(w2, row, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        root.addLayout(grid)

        # ---- 控制栏: 左侧开关 + 右侧启动/停止按钮 ----
        control_bar = QFrame()
        control_bar.setObjectName("controlBar")
        control_layout = QHBoxLayout(control_bar)
        control_layout.setContentsMargins(14, 8, 14, 8)
        control_layout.setSpacing(16)

        switches_col = QVBoxLayout()
        switches_col.setSpacing(6)

        sys_row = QHBoxLayout()
        sys_label = QLabel("系统代理")
        sys_label.setProperty("class", "switchLabel")
        sys_label.setAlignment(Qt.AlignLeft)
        sys_row.addWidget(sys_label)
        sys_row.addStretch()
        self.sysproxy_toggle = ToggleSwitch()
        self.sysproxy_toggle.toggled.connect(self.on_system_proxy_changed)
        sys_row.addWidget(self.sysproxy_toggle)
        switches_col.addLayout(sys_row)

        auto_row = QHBoxLayout()
        auto_label = QLabel("开机启动")
        auto_label.setProperty("class", "switchLabel")
        auto_label.setAlignment(Qt.AlignLeft)
        auto_row.addWidget(auto_label)
        auto_row.addStretch()
        self.autostart_toggle = ToggleSwitch()
        self.autostart_toggle.toggled.connect(self.on_auto_start_changed)
        auto_row.addWidget(self.autostart_toggle)
        switches_col.addLayout(auto_row)

        # 固定最小宽度 120px(与 Rust 版 .switches-col min-width 一致, 标签与开关两端对齐)
        switches_widget = QWidget()
        switches_widget.setLayout(switches_col)
        switches_widget.setMinimumWidth(120)
        control_layout.addWidget(switches_widget)

        divider = QFrame()
        divider.setFrameShape(QFrame.VLine)
        divider.setObjectName("switchDivider")
        divider.setStyleSheet(
            "color:#dddddd; background-color:#dddddd; border:none; max-width:1px;"
        )
        control_layout.addWidget(divider)

        self.start_btn = QPushButton("启动")
        self.start_btn.setObjectName("btnStart")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.start_btn.setFixedHeight(26)
        self.start_btn.clicked.connect(self.start_process)
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setObjectName("btnStop")
        self.stop_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn.setFixedHeight(26)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_process)
        control_layout.addWidget(self.start_btn)
        control_layout.addWidget(self.stop_btn)
        control_layout.addStretch(1)

        root.addWidget(control_bar)

        # ---- 运行日志 ----
        output_header = QHBoxLayout()
        output_title = QLabel("📋 运行日志")
        output_title.setObjectName("outputHeader")
        output_header.addWidget(output_title)
        output_header.addStretch()
        self.clear_log_btn = QPushButton("清空日志")
        self.clear_log_btn.setObjectName("btnClear")
        self.clear_log_btn.setCursor(Qt.PointingHandCursor)
        self.clear_log_btn.clicked.connect(self.clear_log)
        output_header.addWidget(self.clear_log_btn)
        root.addLayout(output_header)

        self.log_text = QTextEdit()
        self.log_text.setObjectName("logText")
        self.log_text.setReadOnly(True)
        self.log_text.document().setMaximumBlockCount(
            1000
        )  # 与 Rust 版 1000 行缓冲一致
        self.log_text.append("等待指令...")
        root.addWidget(self.log_text, 1)

        self.setStyleSheet(self.STYLESHEET)

        # 按钮宽度紧裹字体: 以字体度量 + 内边距计算最小宽度, 统一高度, 避免被布局挤压截字
        for btn in (
            self.add_btn,
            self.save_btn,
            self.rename_btn,
            self.delete_btn,
            self.start_btn,
            self.stop_btn,
        ):
            text_width = btn.fontMetrics().horizontalAdvance(btn.text())
            btn.setMinimumWidth(max(btn.sizeHint().width(), text_width + 30))

        # 浮动提示(toast)
        self.toast_label = QLabel(self)
        self.toast_label.setObjectName("toast")
        self.toast_label.setAlignment(Qt.AlignCenter)
        self.toast_label.hide()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast_label.hide)

    def _add_section_title(self, layout, text):
        title = QLabel(text)
        title.setProperty("class", "sectionTitle")
        layout.addWidget(title)

    def _make_form_label(self, text):
        label = QLabel(text)
        label.setProperty("class", "formLabel")
        label.setFixedWidth(60)  # 紧凑: 标签固定宽度
        return label

    def _init_password_events(self):
        """密码输入框: 获得焦点显示明文, 失去焦点重新掩码(与 Rust 版 initPasswordInputs 一致)"""
        for field in (self.server_edit, self.token_edit, self.ip_edit):
            field.installEventFilter(self)

    def eventFilter(self, source, event):
        """焦点事件: password 输入框有内容时聚焦显示明文"""
        if source in (self.server_edit, self.token_edit, self.ip_edit):
            if event.type() == QEvent.FocusIn and source.text():
                source.setEchoMode(QLineEdit.Normal)
            elif event.type() == QEvent.FocusOut and source.text():
                source.setEchoMode(QLineEdit.Password)
        return super().eventFilter(source, event)

    # =====================================================================
    # Toast 浮动提示(与 Rust 版 showToast 一致)
    # =====================================================================

    def show_toast(self, msg, is_error=False):
        self.toast_label.setText(msg)
        if is_error:
            self.toast_label.setStyleSheet(
                "background:#f8d7da; color:#721c24; border-radius:4px; padding:8px 20px; font-size:12px; font-weight:500;"
            )
        else:
            self.toast_label.setStyleSheet(
                "background:#d4edda; color:#155724; border-radius:4px; padding:8px 20px; font-size:12px; font-weight:500;"
            )
        self.toast_label.adjustSize()
        self.toast_label.move(
            (self.width() - self.toast_label.width()) // 2,
            10,
        )
        self.toast_label.raise_()
        self.toast_label.show()
        self._toast_timer.start(2000)

    # =====================================================================
    # 服务器管理(与 Rust 版 loadServers/updateServerSelect/onchange 等一致)
    # =====================================================================

    def _refresh_server_combo(self):
        """刷新服务器下拉框并选中当前配置"""
        self.server_combo.blockSignals(True)
        self.server_combo.clear()
        self.server_combo.addItem("选择服务器配置...", "")
        for server in self.config_manager.servers:
            self.server_combo.addItem(
                server.get("name", "未命名"), server.get("id", "")
            )
        current_id = self.config_manager.current_server_id
        if current_id:
            index = self._find_combo_index(current_id)
            if index > 0:
                self.server_combo.setCurrentIndex(index)
        self.server_combo.blockSignals(False)

    def _find_combo_index(self, server_id):
        for i in range(self.server_combo.count()):
            if self.server_combo.itemData(i) == server_id:
                return i
        return -1

    def _load_server_to_form(self, server):
        """把服务器配置填入表单(缺省字段使用默认值, 与 Rust 版 loadServerToForm 一致)"""
        self.server_edit.setText(server.get("server", ""))
        self.listen_edit.setText(server.get("listen") or "127.0.0.1:30000")
        self.ip_edit.setText(server.get("ip", ""))
        self.token_edit.setText(server.get("token", ""))
        self.dns_edit.setText(server.get("dns") or "dns.alidns.com/dns-query")
        self.ech_edit.setText(server.get("ech") or "cloudflare-ech.com")
        # 旧配置无 use_ech 字段(undefined)时默认启用, 与 Rust/Go 版行为一致
        self.ech_toggle.setCurrentIndex(0 if server.get("use_ech", True) else 1)
        routing = server.get("routing_mode") or "global"
        index = self.routing_combo.findData(routing)
        self.routing_combo.setCurrentIndex(max(index, 0))
        # 程序化填入后保持掩码状态
        for field in (self.server_edit, self.token_edit, self.ip_edit):
            field.setEchoMode(QLineEdit.Password)

    def _form_to_server(self, base=None):
        """读取表单值为服务器配置字典"""
        server = dict(base or {})
        server.update(
            {
                "server": self.server_edit.text().strip(),
                "listen": self.listen_edit.text().strip() or "127.0.0.1:30000",
                "token": self.token_edit.text().strip(),
                "ip": self.ip_edit.text().strip(),
                "dns": self.dns_edit.text().strip() or "dns.alidns.com/dns-query",
                "ech": self.ech_edit.text().strip() or "cloudflare-ech.com",
                "routing_mode": self.routing_combo.currentData() or "global",
                "use_ech": self.ech_toggle.currentIndex() == 0,
            }
        )
        return server

    def _save_form_to_current(self):
        """把当前表单写回当前服务器配置(与 Rust 版 startBtn 先保存表单一致)"""
        if not self.config_manager.current_server_id:
            return None
        current = self.config_manager.get_current_server()
        if not current:
            return None
        server = self._form_to_server(current)
        self.config_manager.upsert_server(server)
        self.config_manager.save_config()
        return server

    def on_server_changed(self, index):
        """服务器选择改变: 设为当前配置并加载到表单"""
        server_id = self.server_combo.itemData(index)
        if not server_id:  # 占位项 "选择服务器配置..."
            return
        self.config_manager.set_current_server(server_id)
        self.config_manager.save_config()
        for server in self.config_manager.servers:
            if server.get("id") == server_id:
                self._load_server_to_form(server)
                # 明显的切换反馈: 掩码字段(圆点)看不出变化, 用 toast + 日志说明当前用的是哪套配置
                self.show_toast("已切换配置: {}".format(server.get("name", "")))
                self.append_log(
                    "[系统] 当前配置: {} (服务器 {}, 监听 {}, 优选 {}, 路由 {})".format(
                        server.get("name", ""),
                        server.get("server", ""),
                        server.get("listen", ""),
                        server.get("ip", "") or "默认",
                        server.get("routing_mode", "global"),
                    )
                )
                break

    def add_server(self):
        """新增配置(询问名称 → 随机分配新的可用监听端口 → 用表单值创建)"""
        name, ok = QInputDialog.getText(self, "新增配置", "配置名称:")
        if not ok or not name.strip():
            return
        name = name.strip()

        # 每次新增随机分配未占用的 4 位监听端口(1000-9999),
        # 并避开已有配置占用的端口, 保证每个新增配置端口互不相同
        used_ports = set()
        for server in self.config_manager.servers:
            listen = str(server.get("listen") or "")
            if ":" in listen:
                try:
                    used_ports.add(int(listen.rsplit(":", 1)[1]))
                except ValueError:
                    pass
        free_addr = get_free_listen_addr(used_ports)
        if free_addr:
            self.listen_edit.setText(free_addr)

        new_server = self._form_to_server()
        new_server["id"] = ConfigManager.generate_server_id()
        new_server["name"] = name

        self.config_manager.upsert_server(new_server)
        self.config_manager.set_current_server(new_server["id"])
        self.config_manager.save_config()
        self._refresh_server_combo()
        index = self._find_combo_index(new_server["id"])
        if index > 0:
            self.server_combo.blockSignals(True)
            self.server_combo.setCurrentIndex(index)
            self.server_combo.blockSignals(False)
            self._load_server_to_form(new_server)
        self.show_toast("已新增, 监听端口 %s" % (new_server.get("listen") or ""))
        self.append_log(f"[系统] 已新增配置: {name} (监听 {new_server.get('listen')})")

    def save_server(self):
        """保存配置(与 Rust 版 saveServerBtn 一致)"""
        if not self.config_manager.current_server_id:
            self.show_toast("请先选择配置", is_error=True)
            return
        current = self.config_manager.get_current_server()
        if not current:
            self.show_toast("未找到当前配置", is_error=True)
            return
        server = self._form_to_server(current)
        self.config_manager.upsert_server(server)
        self.config_manager.save_config()
        self._refresh_server_combo()
        self.show_toast("已保存")
        self.append_log(f'[系统] 配置 "{server.get("name")}" 已保存')

    def rename_server(self):
        """重命名(与 Rust 版 renameServerBtn 一致: 仅修改 name 字段)"""
        if not self.config_manager.current_server_id:
            self.show_toast("请先选择配置", is_error=True)
            return
        current = self.config_manager.get_current_server()
        if not current:
            self.show_toast("未找到当前配置", is_error=True)
            return
        new_name, ok = QInputDialog.getText(
            self, "重命名", "新的配置名称:", text=current.get("name", "")
        )
        if not ok or not new_name.strip():
            return
        renamed = dict(current)
        renamed["name"] = new_name.strip()
        self.config_manager.upsert_server(renamed)
        self.config_manager.save_config()
        self._refresh_server_combo()
        self.show_toast("已重命名")

    def delete_server(self):
        """删除配置(与 Rust 版 deleteServerBtn 一致: 确认后删除, 允许删空)"""
        if not self.config_manager.current_server_id:
            self.show_toast("请先选择配置", is_error=True)
            return
        current = self.config_manager.get_current_server()
        if not current:
            return
        reply = QMessageBox.question(
            self,
            "删除配置",
            "确认删除？",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        self.config_manager.delete_server(current["id"])
        self.config_manager.save_config()
        self._refresh_server_combo()
        self._load_server_to_form({})
        self.show_toast("已删除")
        self.append_log(f"[系统] 已删除配置: {current.get('name')}")

    def clear_log(self):
        """清空日志"""
        self.log_text.clear()
        self.show_toast("日志已清空")

    # =====================================================================
    # 启动/停止代理(与 Rust 版 startBtn/stopBtn + lib.rs start_proxy/stop_proxy 一致)
    # =====================================================================

    def start_process(self):
        """启动代理"""
        # 已有托管进程在运行 → 直接同步状态, 不重复启动(托盘/窗口重复触发时保护)
        if self.process_thread and self.process_thread.is_running:
            self.update_ui_state(True)
            return

        server_addr = self.server_edit.text().strip()
        if not server_addr:
            self.show_toast("请输入服务器地址", is_error=True)
            return

        # 先把当前表单写入 config.json: 保证"运行的就是当前显示的配置"
        self._save_form_to_current()

        # 外部已有 ech-workers.exe 在运行 → 直接同步状态(与 Rust 版 start_proxy 一致)
        if ProcessThread.external_running():
            self.config_manager.last_state["was_running"] = True
            self.config_manager.save_config()
            self.update_ui_state(True)
            self.append_log(
                "[系统] 检测到外部 ech-workers.exe 进程正在运行, 已同步状态"
            )
            self.show_toast("检测到外部代理进程正在运行")
            return

        current = self.config_manager.get_current_server() or {}
        config = self._form_to_server(current)
        config["name"] = current.get("name", "")

        self.process_thread = ProcessThread(config)
        self.process_thread.log_output.connect(self.append_log)
        self.process_thread.process_finished.connect(self.on_process_finished)
        self.process_thread.start()

        self.config_manager.last_state["was_running"] = True
        self.config_manager.save_config()

        self.update_ui_state(True)
        self.show_toast(
            "配置已保存, 启动成功"
            if self.config_manager.current_server_id
            else "启动成功"
        )
        self.append_log(
            f"[系统] 已启动代理: {config.get('name', '')} (监听 {config.get('listen')})"
        )

    def stop_process(self):
        """停止代理(同时关闭系统代理, 与 Rust 版 stop_proxy 一致)"""
        was_running = bool(
            (self.process_thread and self.process_thread.is_running)
            or ProcessThread.external_running()
        )
        if self.process_thread and self.process_thread.is_running:
            self.process_thread.stop()
            self.process_thread.wait()
        self._cleanup_after_stop()
        if was_running:
            self.show_toast("代理已停止")

    def on_process_finished(self):
        """托管进程结束(被手动停止或自行退出)"""
        if self.process_thread is None:
            return  # stop_process 已做过清理
        manual = bool(self.process_thread._manual_stop)
        self._cleanup_after_stop()
        if manual:
            self.show_toast("代理已停止")

    def _cleanup_after_stop(self):
        """停止后的统一清理: 关闭系统代理 + 恢复 UI + 保存状态"""
        if self._is_system_proxy_enabled():
            self._set_windows_proxy(False)
            self.append_log("[系统] 已自动关闭系统代理")

        self.config_manager.last_state["was_running"] = False
        self.config_manager.last_state["system_proxy_enabled"] = False
        self.config_manager.save_config()

        self.process_thread = None
        self.update_ui_state(False)
        self.append_log("[系统] 代理已停止")

    def _detect_external_at_startup(self):
        """启动时检测外部 ech-workers.exe 进程(与 Rust 版 pollStartupStatus 一致)"""
        if not self.is_running and ProcessThread.external_running():
            self.config_manager.last_state["was_running"] = True
            self.config_manager.save_config()
            self.update_ui_state(True)
            self.append_log("[系统] 检测到外部 ech-workers.exe 进程正在运行")
            self.show_toast("检测到外部代理进程正在运行")

    def update_ui_state(self, running):
        """同步运行状态到 UI 与托盘(窗口按钮/状态灯/托盘菜单统一从这里刷新)"""
        self.is_running = running
        self.start_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)

        # 托盘菜单项与窗口按钮同步: 改任何一方, 另一方都跟随
        if self.tray_icon is not None:
            self.tray_start_action.setEnabled(not running)
            self.tray_stop_action.setEnabled(running)

        self.status_text.setText("代理运行中" if running else "未连接")
        self.status_dot.setObjectName("statusDotActive" if running else "statusDot")
        self.status_dot.style().unpolish(self.status_dot)
        self.status_dot.style().polish(self.status_dot)

        # 运行中禁用全部配置输入与服务器管理按钮
        lockable = [
            self.server_edit,
            self.token_edit,
            self.ip_edit,
            self.ech_toggle,
            self.ech_edit,
            self.dns_edit,
            self.listen_edit,
            self.routing_combo,
            self.server_combo,
            self.add_btn,
            self.save_btn,
            self.rename_btn,
            self.delete_btn,
        ]
        for widget in lockable:
            widget.setEnabled(not running)

    def _poll_status(self):
        """1 秒轮询: 同步状态灯/系统代理开关(与 Rust 版 setInterval 轮询一致)"""
        running = bool(self.process_thread and self.process_thread.is_running)
        if running != self.is_running:
            self.update_ui_state(running)

        if not self._sys_toggling and sys.platform == "win32":
            actual = self._is_system_proxy_enabled()
            if self.sysproxy_toggle.isChecked() != actual:
                self.sysproxy_toggle.blockSignals(True)
                self.sysproxy_toggle.setChecked(actual)
                self.sysproxy_toggle.blockSignals(False)
            # 同步托盘菜单勾选状态
            if self.tray_icon and self.tray_sys_action.isChecked() != actual:
                self.tray_sys_action.blockSignals(True)
                self.tray_sys_action.setChecked(actual)
                self.tray_sys_action.blockSignals(False)

    # =====================================================================
    # 系统代理(注册表方式, 与 Rust 版 sysproxy.rs 一致)
    # =====================================================================

    def on_system_proxy_changed(self, checked):
        """系统代理开关切换"""
        self._sys_toggling = True
        try:
            if checked:
                listen = self.listen_edit.text().strip() or "127.0.0.1:30000"
                if ":" not in listen:
                    self.show_toast("监听地址格式无效", is_error=True)
                    self.sysproxy_toggle.blockSignals(True)
                    self.sysproxy_toggle.setChecked(False)
                    self.sysproxy_toggle.blockSignals(False)
                    return
                host, port = listen.rsplit(":", 1)
                self._set_windows_proxy(True, host, port)
                self.config_manager.last_state["system_proxy_enabled"] = True
                self.config_manager.save_config()
                self.show_toast("系统代理已启用")
                self.append_log(f"[系统] 系统代理已设置: {host}:{port}")
            else:
                self._set_windows_proxy(False)
                self.config_manager.last_state["system_proxy_enabled"] = False
                self.config_manager.save_config()
                self.show_toast("系统代理已禁用")
                self.append_log("[系统] 系统代理已关闭")
        except Exception as e:  # noqa: BLE001
            # 失败时恢复开关状态
            self.sysproxy_toggle.blockSignals(True)
            self.sysproxy_toggle.setChecked(not checked)
            self.sysproxy_toggle.blockSignals(False)
            self.show_toast(f"设置系统代理失败: {e}", is_error=True)
            self.append_log(f"[系统] 设置系统代理失败: {e}")
        finally:
            # 设置完成后稍作延迟再放行轮询回写(与 Rust 版 sysToggling 一致)
            QTimer.singleShot(1500, lambda: setattr(self, "_sys_toggling", False))

    def _set_windows_proxy(self, enabled, host=None, port=None):
        """设置/禁用 Windows 系统代理(HKCU Internet Settings + 广播刷新)"""
        import winreg

        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
        )
        try:
            if enabled:
                winreg.SetValueEx(
                    key, "ProxyServer", 0, winreg.REG_SZ, f"{host}:{port}"
                )
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            else:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                # 忽略删除失败的错误(可能不存在), 与 Rust 版 disable_system_proxy 一致
                try:
                    winreg.DeleteValue(key, "ProxyServer")
                except FileNotFoundError:
                    pass
                try:
                    winreg.DeleteValue(key, "AutoConfigURL")
                except FileNotFoundError:
                    pass
        finally:
            winreg.CloseKey(key)

        self._notify_proxy_change()

    def _is_system_proxy_enabled(self):
        """读取系统代理实际状态(注册表 ProxyEnable)"""
        if sys.platform != "win32":
            return False
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
            try:
                value, _ = winreg.QueryValueEx(key, "ProxyEnable")
                return value != 0
            finally:
                winreg.CloseKey(key)
        except FileNotFoundError:
            return False
        except Exception:  # noqa: BLE001
            return False

    def _notify_proxy_change(self):
        """通知系统代理设置已更改(InternetSetOption + WM_SETTINGCHANGE 广播)"""
        if sys.platform != "win32":
            return
        try:
            from ctypes import windll, wintypes

            INTERNET_OPTION_SETTINGS_CHANGED = 39
            INTERNET_OPTION_REFRESH = 37
            windll.wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            windll.wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)

            # 广播 WM_SETTINGCHANGE "Internet Settings"(与 Rust 版 sysproxy.rs 一致)
            HWND_BROADCAST = 0xFFFF
            WM_SETTINGCHANGE = 0x001A
            SMTO_NORMAL = 0x0
            SMTO_ABORTIFHUNG = 0x2
            windll.user32.SendMessageTimeoutW(
                wintypes.HWND(HWND_BROADCAST),
                wintypes.UINT(WM_SETTINGCHANGE),
                wintypes.WPARAM(0),
                wintypes.LPARAM(0),
                wintypes.UINT(SMTO_NORMAL | SMTO_ABORTIFHUNG),
                wintypes.UINT(1000),
                None,
            )
        except Exception:  # noqa: BLE001, S110
            pass

    def _sync_toggles_from_system(self):
        """启动时按系统实际状态初始化 开关(与 Rust 版 loadSystemSettings 一致)"""
        sys_enabled = self._is_system_proxy_enabled()
        self.sysproxy_toggle.blockSignals(True)
        self.sysproxy_toggle.setChecked(sys_enabled)
        self.sysproxy_toggle.blockSignals(False)

        autostart_enabled = self._is_auto_start_enabled()
        self.autostart_toggle.blockSignals(True)
        self.autostart_toggle.setChecked(autostart_enabled)
        self.autostart_toggle.blockSignals(False)

    # =====================================================================
    # 开机启动(注册表 Run 键, 与 Rust 版 autostart.rs 一致)
    # =====================================================================

    AUTOSTART_VALUE_NAME = "ECHWorkersClient"

    def _autostart_command(self):
        """生成本程序的开机启动命令(打包后用 exe 自身, 脚本模式优先 pythonw 免控制台)"""
        if getattr(sys, "frozen", False):
            return f'"{Path(sys.executable)}"'
        script = Path(__file__).absolute()
        python_dir = Path(sys.executable).parent
        pythonw = python_dir / "pythonw.exe"
        python = pythonw if pythonw.exists() else Path(sys.executable)
        return f'"{python}" "{script}"'

    def _set_auto_start(self, enabled):
        """设置/取消开机启动(HKCU Software\\Microsoft\\Windows\\CurrentVersion\\Run)"""
        if sys.platform != "win32":
            return False
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            if enabled:
                key = winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
                )
                try:
                    winreg.SetValueEx(
                        key,
                        self.AUTOSTART_VALUE_NAME,
                        0,
                        winreg.REG_SZ,
                        self._autostart_command(),
                    )
                finally:
                    winreg.CloseKey(key)
            else:
                try:
                    key = winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
                    )
                    try:
                        winreg.DeleteValue(key, self.AUTOSTART_VALUE_NAME)
                    finally:
                        winreg.CloseKey(key)
                except FileNotFoundError:
                    pass
            return True
        except Exception as e:  # noqa: BLE001
            print(f"设置开机启动失败: {e}")
            return False

    def _is_auto_start_enabled(self):
        """检查开机启动是否已启用"""
        if sys.platform != "win32":
            return False
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ)
            try:
                winreg.QueryValueEx(key, self.AUTOSTART_VALUE_NAME)
                return True
            finally:
                winreg.CloseKey(key)
        except FileNotFoundError:
            return False
        except Exception:  # noqa: BLE001
            return False

    def on_auto_start_changed(self, checked):
        """开机启动开关切换"""
        if self._set_auto_start(checked):
            self.config_manager.last_state["auto_start_checked"] = bool(checked)
            self.config_manager.save_config()
            self.show_toast("开机启动已启用" if checked else "开机启动已禁用")
            self.append_log("[系统] %s开机启动" % ("已设置" if checked else "已取消"))
        else:
            self.autostart_toggle.blockSignals(True)
            self.autostart_toggle.setChecked(not checked)
            self.autostart_toggle.blockSignals(False)
            self.show_toast("设置开机启动失败", is_error=True)

    # =====================================================================
    # 日志(暗色终端风格, ERR 行标红, 与 Rust 版日志渲染一致)
    # =====================================================================

    def append_log(self, text):
        """追加日志行(包含 ERR 的行标红)"""
        import html

        line = text.rstrip("\r\n")
        if not line:
            return
        escaped = html.escape(line)
        if "ERR" in line:
            self.log_text.append(f'<span style="color:#ff5555;">{escaped}</span>')
        else:
            self.log_text.append(escaped)

    # =====================================================================
    # 系统托盘(菜单对齐 Rust 版 tray.rs: 启动/停止/系统代理/退出)
    # =====================================================================

    def _create_app_icon(self):
        """应用图标(复用模块级绘制函数)"""
        return _create_global_icon()

    def _init_tray_icon(self):
        """初始化系统托盘图标"""
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return

        self.tray_icon = QSystemTrayIcon(self)
        try:
            self.tray_icon.setIcon(self._create_app_icon())
        except Exception:  # noqa: BLE001, S110
            pass
        self.tray_icon.setToolTip(APP_TITLE)

        tray_menu = QMenu(self)

        self.tray_start_action = QAction("启动代理", self)
        self.tray_start_action.triggered.connect(self.start_process)
        tray_menu.addAction(self.tray_start_action)

        self.tray_stop_action = QAction("停止代理", self)
        self.tray_stop_action.setEnabled(False)
        self.tray_stop_action.triggered.connect(self.stop_process)
        tray_menu.addAction(self.tray_stop_action)

        self.tray_sys_action = QAction("系统代理", self)
        self.tray_sys_action.setCheckable(True)
        self.tray_sys_action.setChecked(self._is_system_proxy_enabled())
        self.tray_sys_action.toggled.connect(self._on_tray_sysproxy_toggled)
        tray_menu.addAction(self.tray_sys_action)

        tray_menu.addSeparator()

        quit_action = QAction("退出", self)
        quit_action.triggered.connect(self.quit_application)
        tray_menu.addAction(quit_action)

        self.tray_icon.setContextMenu(tray_menu)
        # 左键单击显示/隐藏窗口(与 Rust 版托盘行为一致)
        self.tray_icon.activated.connect(self._tray_activated)
        self.tray_icon.show()

    def _tray_activated(self, reason):
        if reason == QSystemTrayIcon.Trigger:  # 左键单击
            if self.isVisible():
                self.hide()
            else:
                self.show_window()

    def _on_tray_sysproxy_toggled(self, checked):
        """托盘菜单切换系统代理: 走主界面开关同一条处理路径"""
        if self.sysproxy_toggle.isChecked() != checked:
            self.sysproxy_toggle.setChecked(checked)

    def show_window(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def quit_application(self):
        """退出程序: 停止代理 + 关闭系统代理 + 清理残留进程(与 Rust 版 quit 一致)"""
        self._quitting = True

        # 保存退出前状态
        try:
            self.config_manager.last_state["was_running"] = False
            self.config_manager.last_state["system_proxy_enabled"] = False
            self.config_manager.last_state["auto_start_checked"] = bool(
                self.autostart_toggle.isChecked()
            )
            self.config_manager.save_config()
        except Exception:  # noqa: BLE001, S110
            pass

        # 停止托管进程
        if self.process_thread and self.process_thread.is_running:
            self.process_thread.stop()
            self.process_thread.wait()

        # 关闭系统代理
        try:
            if self._is_system_proxy_enabled():
                self._set_windows_proxy(False)
        except Exception:  # noqa: BLE001, S110
            pass

        # 清理残留的 ech-workers.exe 进程(与 Rust 版 cleanup_all_processes 一致)
        if sys.platform == "win32":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/IM", "ech-workers.exe", "/T"],
                    check=False,
                    capture_output=True,
                    creationflags=0x08000000,
                )
            except Exception:  # noqa: BLE001, S110
                pass

        if self.tray_icon:
            self.tray_icon.hide()

        QApplication.quit()

    def closeEvent(self, event):
        """窗口关闭: 有托盘时隐藏到托盘(与 Rust 版 hide_window_to_tray 一致)"""
        if self.tray_icon and self.tray_icon.isVisible() and not self._quitting:
            event.ignore()
            self.hide()
        else:
            self.quit_application()
            event.accept()


# 单实例命名管道 key(与 Rust 版 single-instance 插件行为一致)
SINGLE_INSTANCE_KEY = "ECHWorkersClientGui"


def main():
    app = QApplication(sys.argv)

    # 全局字体对齐 Rust 版 font-family: Segoe UI + 中文回退微软雅黑
    # (Qt 默认字体在中文 Windows 上会落到宋体, 视觉上与 Web 版差异大)
    font = QFont()
    if hasattr(font, "setFamilies"):
        font.setFamilies(["Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei"])
    else:
        font.setFamily("Microsoft YaHei")
    font.setPointSize(9)
    app.setFont(font)

    # 单实例保护: 已有实例运行时, 通知其唤起主窗口后本次进程直接退出
    probe = QLocalSocket()
    probe.connectToServer(SINGLE_INSTANCE_KEY)
    if probe.waitForConnected(300):
        probe.write(b"activate")
        probe.flush()
        probe.waitForBytesWritten(300)
        probe.disconnectFromServer()
        return 0

    # 成为唯一实例: 清理可能的残留监听后开始接客
    QLocalServer.removeServer(SINGLE_INSTANCE_KEY)
    instance_server = QLocalServer()
    if not instance_server.listen(SINGLE_INSTANCE_KEY):
        print("单实例监听失败:", instance_server.errorString())

    app.setWindowIcon(_create_global_icon())
    window = MainWindow()

    # 收到后续实例的 activate 消息 → 显示并聚焦主窗口
    def _on_new_instance():
        client = instance_server.nextPendingConnection()
        if client is None:
            return
        client.waitForReadyRead(300)
        client.readAll()
        window.show_window()

    instance_server.newConnection.connect(_on_new_instance)

    window.show()
    sys.exit(app.exec_())


def _create_global_icon():
    """模块级图标绘制(圆角底 + 白色闪电, 供窗口/托盘使用)"""
    icon = QIcon()
    for size in (16, 32, 48, 64, 128, 256):
        pixmap = QPixmap(size, size)
        pixmap.fill(QColor(0, 0, 0, 0))
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor("#667eea"))
        painter.drawRoundedRect(0, 0, size, size, size / 5, size / 5)
        painter.setBrush(QColor("#ffffff"))
        s = size
        bolt = QPolygonF(
            [
                QPointF(s * 0.55, s * 0.12),
                QPointF(s * 0.25, s * 0.55),
                QPointF(s * 0.45, s * 0.55),
                QPointF(s * 0.38, s * 0.88),
                QPointF(s * 0.72, s * 0.42),
                QPointF(s * 0.50, s * 0.42),
            ]
        )
        painter.drawPolygon(bolt)
        painter.end()
        icon.addPixmap(pixmap)
    return icon


if __name__ == "__main__":
    main()
