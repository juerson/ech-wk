import { connect } from "cloudflare:sockets";

const DEFAULTS = {
	TOKEN: "",
	FALLBACK_IPS: atob("UHJveHlJUC5DTUxpdXNzc3MubmV0LGJwYi55b3VzZWYuaXNlZ2Fyby5jb20"),
	CONNECT_TIMEOUT_MS: 5000,
	READ_TIMEOUT_MS: 180000,
	MAX_SESSIONS: 50,
};
const CMD = { CONNECT: "CONNECT:", DATA: "DATA:", CLOSE: "CLOSE" };
const WS_OPEN = 1;
const textEncoder = new TextEncoder();

class Config {
	constructor(request, env) {
		const pathIps = Config._parsePath(new URL(request.url));
		const fallbackIps = (env.FALLBACK_IPS ?? DEFAULTS.FALLBACK_IPS)
			.split(",").map(s => s.trim()).filter(Boolean);
		this.FALLBACK_IPS = pathIps.length ? pathIps : fallbackIps;
		this.CONNECT_TIMEOUT_MS = Number(env.CONNECT_TIMEOUT_MS) || DEFAULTS.CONNECT_TIMEOUT_MS;
		this.READ_TIMEOUT_MS = Number(env.READ_TIMEOUT_MS) || DEFAULTS.READ_TIMEOUT_MS;
		this.MAX_SESSIONS = Number(env.MAX_SESSIONS) || DEFAULTS.MAX_SESSIONS;
		this.TOKEN = env.TOKEN ?? DEFAULTS.TOKEN;
	}
	// /domain,ip-port -> ["ip:port"]
	static _parsePath(url) {
		const segments = url.pathname.split("/").filter(Boolean);
		if (!segments.length) return [];
		return segments[segments.length - 1].split(",")
			.map(s => s.trim()).filter(Boolean)
			.map(s => s.replace(/-/g, ":"));
	}
}

class SessionPool {
	constructor(max) { this.max = max; this.current = 0; }
	acquire() {
		if (this.current >= this.max) return false;
		this.current++;
		return true;
	}
	release() { this.current = Math.max(this.current - 1, 0); }
}

class Message {
	static async _blobToArrayBuffer(blob) {
		if (blob.arrayBuffer) return await blob.arrayBuffer();
		return new Response(blob).arrayBuffer();
	}

	// string / ArrayBuffer / TypedArray / Blob -> { type, payload }
	static async parse(ev) {
		const data = ev.data;
		if (typeof data === "string") {
			if (data.startsWith(CMD.CONNECT)) return { type: "CONNECT", payload: data.slice(CMD.CONNECT.length) };
			if (data.startsWith(CMD.DATA)) return { type: "DATA", payload: data.slice(CMD.DATA.length) };
			if (data === CMD.CLOSE) return { type: "CLOSE", payload: null };
			return null;
		}
		if (data instanceof ArrayBuffer) return { type: "DATA", payload: data };
		if (ArrayBuffer.isView(data)) {
			const view = data;
			const full = view.byteOffset === 0 && view.byteLength === view.buffer.byteLength;
			return { type: "DATA", payload: full ? view.buffer : new Uint8Array(view.buffer, view.byteOffset, view.byteLength) };
		}
		try {
			return { type: "DATA", payload: await Message._blobToArrayBuffer(data) };
		} catch (e) {
			return { type: "DATA", payload: data };
		}
	}
}

function safeCloseWebSocket(ws) {
	if (!ws || ws.readyState !== WS_OPEN) return;
	try { ws.close(1000, "normal"); } catch (_) { /* ignore */ }
}

async function waitForBackpressure(ws, limit = 1 << 20) {
	if (!ws || typeof ws.bufferedAmount !== "number") return;
	let delay = 8;
	while (ws.bufferedAmount > limit) {
		await new Promise(r => setTimeout(r, delay));
		delay = Math.min(200, Math.round(delay * 1.5));
	}
}

async function writeToWritable(writer, data) {
	if (!writer) throw new Error("No writer available");
	const arrayData = data instanceof ArrayBuffer ? new Uint8Array(data)
		: ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
			: textEncoder.encode(String(data));
	await writer.write(arrayData);
}

function sendError(ws, err) {
	try {
		ws.send(`ERROR:${JSON.stringify({ msg: err?.message ?? String(err), name: err?.name ?? "Error" })}`);
	} catch (_) { /* ignore */ }
}

class TcpWsSession {
	constructor(ws, cfg, releaseFn) {
		this.ws = ws;
		this.cfg = cfg;
		this.release = releaseFn;
		this.remote = null; // { socket, reader, writer }
		this.readTimeout = null;
		this.closed = false;
		this._onWsMessage = this._onWsMessage.bind(this);
		this._onWsClose = this._onWsClose.bind(this);
	}

	start() {
		this.ws.addEventListener("message", this._onWsMessage);
		this.ws.addEventListener("close", this._onWsClose);
		this.ws.addEventListener("error", this._onWsClose);
	}

	async _dispose() {
		if (this.closed) return;
		this.closed = true;
		if (this.readTimeout) clearTimeout(this.readTimeout);
		try {
			this.ws.removeEventListener("message", this._onWsMessage);
			this.ws.removeEventListener("close", this._onWsClose);
			this.ws.removeEventListener("error", this._onWsClose);
		} catch (_) { /* ignore */ }
		await this._closeRemote();
		safeCloseWebSocket(this.ws);
		try { this.release(); } catch (_) { /* ignore */ }
	}

	async _closeRemote() {
		try { await this.remote?.writer?.close(); } catch (_) { /* ignore */ }
		try { await this.remote?.reader?.cancel(); } catch (_) { /* ignore */ }
		try { this.remote?.socket?.close?.(); } catch (_) { /* ignore */ }
		this.remote = null;
	}

	_resetReadTimeout() {
		if (this.readTimeout) clearTimeout(this.readTimeout);
		this.readTimeout = setTimeout(() => this._dispose(), this.cfg.READ_TIMEOUT_MS);
	}

	async _pumpRemote() {
		const reader = this.remote?.reader;
		if (!reader) return;
		try {
			while (!this.closed) {
				const { done, value } = await reader.read();
				if (done || this.ws.readyState !== WS_OPEN) break;
				await waitForBackpressure(this.ws);
				const chunk = value instanceof ArrayBuffer || value instanceof Uint8Array ? value
					: ArrayBuffer.isView(value) ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
						: new Uint8Array(value);
				this.ws.send(chunk);
				this._resetReadTimeout();
			}
		} catch (e) {
			if (e?.name !== "AbortError") sendError(this.ws, e);
		} finally {
			await this._dispose();
		}
	}

	async _connectRemote(target, firstPayload) {
		const { host: rawHost, port: rawPort } = parseAddress(target);
		const port = Number(rawPort);
		if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error(`Invalid port: ${rawPort}`);

		const attempts = isIpAddress(rawHost)
			? [{ host: rawHost, port }]
			: [{ host: rawHost, port }, ...this._fallbackAttempts(port)];

		for (let i = 0; i < attempts.length; i++) {
			const { host, port: p } = attempts[i];
			try {
				const socket = connect({ hostname: host, port: p });
				await Promise.race([
					socket.opened,
					new Promise((_, rej) => setTimeout(() => rej(new Error("connect timeout")), this.cfg.CONNECT_TIMEOUT_MS))
				]);
				this.remote = {
					socket,
					writer: socket.writable.getWriter(),
					reader: socket.readable.getReader(),
				};
				if (firstPayload) await writeToWritable(this.remote.writer, firstPayload);
				try { this.ws.send("CONNECTED"); } catch (_) { /* ignore */ }
				this._resetReadTimeout();
				void this._pumpRemote();
				return;
			} catch (e) {
				try { e?.socket?.close?.(); } catch (_) { /* ignore */ }
				await this._closeRemote();
				if (!isCFError(e) || i === attempts.length - 1) throw e;
			}
		}
	}

	_fallbackAttempts(defaultPort) {
		return this.cfg.FALLBACK_IPS.map(item =>
			item.includes(":") ? parseAddress(item) : { host: item, port: defaultPort }
		);
	}

	async _onWsMessage(ev) {
		if (this.closed) return;
		let parsed;
		try {
			parsed = await Message.parse(ev);
		} catch (e) {
			sendError(this.ws, e);
			return;
		}
		if (!parsed) return;
		const { type, payload } = parsed;

		try {
			switch (type) {
				case "CLOSE":
					await this._dispose();
					break;
				case "CONNECT": {
					const sepIndex = payload.indexOf("|");
					const target = sepIndex >= 0 ? payload.slice(0, sepIndex) : payload;
					const firstPayload = sepIndex >= 0 ? payload.slice(sepIndex + 1) : null;
					await this._connectRemote(target, firstPayload);
					break;
				}
				case "DATA":
					if (this.remote?.writer) {
						await writeToWritable(this.remote.writer, payload);
						this._resetReadTimeout();
					}
					break;
			}
		} catch (e) {
			sendError(this.ws, e);
			await this._dispose();
		}
	}

	_onWsClose() { this._dispose(); }
}

function parseAddress(addr) {
	if (!addr || typeof addr !== "string") throw new Error("Invalid address");
	addr = addr.trim();
	if (addr.startsWith("[") && addr.includes("]")) {
		const closeIdx = addr.indexOf("]");
		const rest = addr.slice(closeIdx + 1);
		const colonIdx = rest.indexOf(":");
		return { host: addr.slice(1, closeIdx), port: colonIdx >= 0 ? rest.slice(colonIdx + 1) : "" };
	}
	const colonIndex = addr.lastIndexOf(":");
	if (colonIndex <= 0) throw new Error("Address must include port");
	return { host: addr.slice(0, colonIndex), port: addr.slice(colonIndex + 1) };
}

function isIpAddress(host) {
	if (!host) return false;
	if (/^[0-9.]+$/.test(host)) return true;
	if (/^\[?[0-9a-fA-F:.]+\]?$/.test(host)) return true;
	return false;
}

function isCFError(err) {
	return [/proxy request/i, /cannot connect/i, /cloudflare/i].some(pattern => pattern.test(err?.message ?? ""));
}

function handleHttp(request) {
	const path = new URL(request.url).pathname;
	if (path === "/ping") {
		return new Response(JSON.stringify({ status: "ok", ts: Date.now() }), {
			status: 200,
			headers: { "Content-Type": "application/json" },
		});
	}
	if (path === "/" || path === "/index.html") {
		return new Response("Hello World!", {
			status: 200,
			headers: { "Content-Type": "text/plain;charset=utf-8" },
		});
	}
	return new Response("Not Found", { status: 404 });
}

let globalPool = new SessionPool(DEFAULTS.MAX_SESSIONS);

export default {
	async fetch(request, env) {
		const cfg = new Config(request, env);
		globalPool.max = cfg.MAX_SESSIONS;
		if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
			return handleHttp(request);
		}
		const clientProtocols = (request.headers.get("Sec-WebSocket-Protocol") ?? "")
			.split(",").map(s => s.trim()).filter(Boolean);
		if (cfg.TOKEN && !clientProtocols.includes(cfg.TOKEN)) {
			return new Response("Unauthorized", { status: 401 });
		}
		if (!globalPool.acquire()) {
			return new Response("Too many concurrent sessions", { status: 503 });
		}
		const [clientWs, serverWs] = Object.values(new WebSocketPair());
		try {
			// 显式指定二进制帧以 ArrayBuffer 投递（新兼容日期默认是 Blob）
			serverWs.binaryType = "arraybuffer";
			serverWs.accept();
		} catch (e) {
			globalPool.release();
			return new Response("WebSocket accept failed", { status: 500 });
		}
		const session = new TcpWsSession(serverWs, cfg, () => globalPool.release());
		session.start();
		const headers = {};
		if (cfg.TOKEN && clientProtocols.includes(cfg.TOKEN)) headers["Sec-WebSocket-Protocol"] = cfg.TOKEN;
		return new Response(null, { status: 101, webSocket: clientWs, headers });
	},
};
