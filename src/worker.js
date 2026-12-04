import { connect } from 'cloudflare:sockets';

const CONFIG = {
	TOKEN: "",
	CF_FALLBACK_IPS: [atob("UHJveHlJUC5DTUxpdXNzc3MubmV0"), atob("YnBiLnlvdXNlZi5pc2VnYXJvLmNvbQ=="), "84.235.245.18:34501"],
};

// 新兼容日期（>=2026-03-17）下 WebSocket 二进制帧默认以 Blob 投递，
// 这里统一转成 Uint8Array，同时兼容旧运行时的 ArrayBuffer/TypedArray。
const WS_OPEN = 1; // WebSocket.OPEN

async function toUint8Array(data) {
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	if (typeof Blob !== "undefined" && data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
	return null;
}

const SessionState = {
	INIT: "init",             // 构造后，未 CONNECT
	CONNECTING: "connecting", // connect() 中
	CONNECTED: "connected",   // TCP 已连接，正在 relay
	CLOSED: "closed"          // 已关闭
};

function parseAddress(addr) {
	if (addr[0] === '[') {
		const end = addr.indexOf(']');
		if (end === -1) throw new Error('Invalid IPv6 address');
		return { host: addr.substring(1, end), port: parseInt(addr.substring(end + 2), 10) || 443 };
	}
	const sep = addr.lastIndexOf(':');
	if (sep === -1) throw new Error('Invalid address format');
	return { host: addr.substring(0, sep), port: parseInt(addr.substring(sep + 1), 10) || 443 };
}

// 从 URL Path 提取并转换为 host:port 格式
function fallbackURLPathParse(pathname) {
	const parts = pathname.split("/").filter(Boolean);

	for (const part of parts) {
		if (!part.includes("-")) continue;

		const idx = part.lastIndexOf("-");
		const host = part.slice(0, idx);
		const port = part.slice(idx + 1);

		if (!host || !/^\d+$/.test(port)) continue;
		const portNum = Number(port);
		if (!Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) continue;

		return `${host}:${portNum}`;
	}

	return null;
}

function isCFError(err) {
	const msg = err?.message?.toLowerCase() || "";
	return (
		msg.includes("cloudflare") ||
		msg.includes("proxy request") ||
		msg.includes("cannot connect")
	);
}

function safeCloseWebSocket(ws) {
	try {
		// 新兼容日期下收到 Close 帧后运行时会自动回包并把 readyState 置为 CLOSED，
		// 这里只在真正 OPEN 时主动关闭，避免在 CLOSED/CLOSING 状态下调用 close() 抛错。
		if (ws && ws.readyState === WS_OPEN) {
			ws.close(1000, "closed");
		}
	} catch { }
}

class WebSocketSession {
	constructor(ws, pathFallback, env) {
		this.ws = ws;
		this.env = env;
		this.state = SessionState.INIT; // 会话状态
		this.encoder = new TextEncoder();

		let fallbacks_ips = [];
		if (!pathFallback) {
			if (this.env && this.env.CF_FALLBACK_IPS) {
				const s = String(this.env.CF_FALLBACK_IPS).trim();
				fallbacks_ips = s.length
					? s.split(',').map(x => x.trim()).filter(Boolean)
					: CONFIG.CF_FALLBACK_IPS.slice();
			} else {
				fallbacks_ips = CONFIG.CF_FALLBACK_IPS.slice();
			}
		}

		// 会话级 fallback
		this.fallbacks = pathFallback ? [pathFallback] : fallbacks_ips.slice();

		this.remoteSocket = null;
		this.remoteReader = null;
		this.remoteWriter = null;
		this.closed = false;

		ws.addEventListener("message", e => this.onMessage(e));
		ws.addEventListener("close", () => this.close());
		ws.addEventListener("error", () => this.close());
	}

	async onMessage(event) {
		if (this.state === SessionState.CLOSED) return;

		try {
			const data = event.data;

			if (typeof data === "string") {
				await this.handleControl(data);
				return;
			}

			const bytes = await toUint8Array(data);
			if (bytes) await this.forwardBinary(bytes);
		} catch (err) {
			this.sendError(err);
			this.close();
		}
	}

	async handleControl(text) {
		if (text.startsWith("CONNECT:")) {
			await this.handleConnect(text);
		} else if (text.startsWith("DATA:")) {
			if (this.state === SessionState.CONNECTED) {
				await this.sendRemote(text.slice(5));
			} else {
				this.sendError(new Error("Not connected yet"));
			}
		} else if (text === "CLOSE") {
			this.close();
		}
	}

	async handleConnect(text) {
		if (this.state !== SessionState.INIT) {
			throw new Error("Already connected or connecting");
		}

		this.state = SessionState.CONNECTING;

		const sep = text.indexOf("|", 8);
		if (sep < 0) throw new Error("Invalid CONNECT format");

		const target = text.slice(8, sep);
		const firstData = text.slice(sep + 1);

		const { host, port } = parseAddress(target);

		this.remoteSocket = await TcpConnector.connectWithFallback(
			host,
			port,
			this.fallbacks
		);

		this.remoteReader = this.remoteSocket.readable.getReader();
		this.remoteWriter = this.remoteSocket.writable.getWriter();

		if (firstData) {
			await this.remoteWriter.write(this.encoder.encode(firstData));
		}

		this.state = SessionState.CONNECTED;
		this.ws.send("CONNECTED");

		this.pumpRemote();
	}

	async pumpRemote() {
		try {
			while (!this.closed) {
				const { done, value } = await this.remoteReader.read();
				if (done) break;
				if (this.ws.readyState !== WS_OPEN) break;
				if (value) this.ws.send(value);
			}
		} catch (err) {
			this.sendError(err);
		}
		this.close();
	}

	async sendRemote(text) {
		if (this.remoteWriter) {
			try {
				await this.remoteWriter.write(this.encoder.encode(text));
			} catch (err) {
				this.sendError(err);
				this.close();
			}
		}
	}

	async forwardBinary(buf) {
		if (this.remoteWriter) {
			try {
				await this.remoteWriter.write(buf);
			} catch (err) {
				this.sendError(err);
				this.close();
			}
		}
	}

	sendError(err) {
		try { this.ws.send("ERROR:" + err.message); } catch { }
	}

	close() {
		if (this.state === SessionState.CLOSED) return;
		this.state = SessionState.CLOSED;

		try { this.remoteReader?.releaseLock(); } catch { }
		try { this.remoteWriter?.releaseLock(); } catch { }
		try { this.remoteSocket?.close(); } catch { }

		safeCloseWebSocket(this.ws);

		this.remoteReader = null;
		this.remoteWriter = null;
		this.remoteSocket = null;
		this.closed = true;
	}
}

class TcpConnector {
	static async connectWithFallback(host, port, fallbacks) {
		const targets = [
			{ host, port }, // 原始目标
			...fallbacks.map(fb => {
				const [h, p] = fb.split(":");
				return { host: h, port: Number(p) };
			})
		];

		for (const tgt of targets) {
			const tryHost = tgt?.host || host;
			const tryPort = Number.isInteger(tgt?.port) ? tgt.port : Number(port);
			if (!tryHost || !Number.isInteger(tryPort)) continue;

			try {
				const socket = connect({ hostname: tryHost, port: tryPort });
				await socket.opened;
				return socket;
			} catch (err) {
				if (!isCFError(err)) throw err;
			}
		}

		throw new Error("TCP connect failed");
	}
}

export default {
	async fetch(request, env) {
		const pathname = new URL(request.url).pathname;
		const upgrade = request.headers.get("Upgrade");

		if (!upgrade || upgrade.toLowerCase() !== "websocket") {
			if (pathname === '/ping') {
				return new Response(JSON.stringify({ status: 'ok' }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				});
			}
			return pathname === '/'
				? new Response('Hello World!', { status: 200 })
				: new Response('Not Found', { status: 404 });
		}

		let token = env.TOKEN || CONFIG.TOKEN;

		if (token && request.headers.get('Sec-WebSocket-Protocol') !== token) {
			return new Response('Unauthorized', { status: 401 });
		}

		const [client, server] = Object.values(new WebSocketPair());
		// 显式指定二进制帧以 ArrayBuffer 投递（新兼容日期默认是 Blob）
		server.binaryType = "arraybuffer";
		server.accept();

		// 从 URL path 提取 fallback (host-port)替换为 host:port 格式
		const pathFallback = pathname.length > 3 ? fallbackURLPathParse(pathname) : null;

		new WebSocketSession(server, pathFallback, env);

		// 回显客户端请求的子协议(=token):兼容日期 2026-12-01 的 workerd 强制校验
		// 101 响应必须选定子协议,缺失会导致握手失败 "Server sent no subprotocol"
		const responseInit = { status: 101, webSocket: client };
		const clientProto = (request.headers.get('Sec-WebSocket-Protocol') || '').split(',')[0].trim();
		if (clientProto) responseInit.headers = { 'Sec-WebSocket-Protocol': clientProto };
		return new Response(null, responseInit);
	}
};
