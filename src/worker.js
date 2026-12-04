import { connect } from 'cloudflare:sockets';

const CONFIG = {
	TOKEN: '',
	CF_FALLBACK_IPS: [atob("UHJveHlJUC5DTUxpdXNzc3MubmV0"), atob("YnBiLnlvdXNlZi5pc2VnYXJvLmNvbQ==")],
	WRITE_TIMEOUT_MS: 5000,
	WRITE_RETRY_COUNT: 2,
	WRITE_RETRY_DELAY_MS: 100,
};

const PROTOCOL = {
	CMD_CONNECT: 'CONNECT:',
	CMD_DATA: 'DATA:',
	CMD_CLOSE: 'CLOSE',
	STATUS_CONNECTED: 'CONNECTED',
	STATUS_ERROR: 'ERROR:',
};

const TEXT_ENCODER = new TextEncoder();
const WS_OPEN = 1;

function loadConfig(env) {
	const config = Object.assign({}, CONFIG);
	if (env && typeof env === 'object') {
		try {
			if (env.TOKEN) config.TOKEN = env.TOKEN;
			if (env.WRITE_TIMEOUT_MS) config.WRITE_TIMEOUT_MS = Number(env.WRITE_TIMEOUT_MS) || config.WRITE_TIMEOUT_MS;
			if (env.WRITE_RETRY_COUNT) config.WRITE_RETRY_COUNT = Number(env.WRITE_RETRY_COUNT) || config.WRITE_RETRY_COUNT;
			if (env.WRITE_RETRY_DELAY_MS) config.WRITE_RETRY_DELAY_MS = Number(env.WRITE_RETRY_DELAY_MS) || config.WRITE_RETRY_DELAY_MS;
			if (env.CF_FALLBACK_IPS) {
				const s = String(env.CF_FALLBACK_IPS).trim();
				if (s.length) config.CF_FALLBACK_IPS = s.split(',').map(x => x.trim()).filter(Boolean);
			}
		} catch (e) { /* ignore malformed env values, keep defaults */ }
	}
	return config;
}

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

function parseFallback(entry) {
	if (typeof entry !== 'string' || entry.length === 0) return null;
	if (entry.startsWith('/')) {
		const last = entry.split('/').filter(Boolean).pop();
		if (!last) return null;
		const m = last.match(/^(.+)-(\d{1,5})$/);
		if (!m) return null;
		const port = Number(m[2]);
		if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
		return { host: m[1], port };
	}
	if (entry.startsWith('[')) {
		const m = entry.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
		if (!m) return null;
		const host = m[1];
		const port = m[2] ? Number(m[2]) : undefined;
		if (port !== undefined && (!Number.isInteger(port) || port <= 0 || port > 65535)) return null;
		return { host, port };
	}
	const hyphen = entry.match(/^(.+)-(\d{1,5})$/);
	if (hyphen) {
		const port = Number(hyphen[2]);
		if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
		return { host: hyphen[1], port };
	}
	const sep = entry.lastIndexOf(':');
	if (sep === -1) return { host: entry, port: undefined };
	const host = entry.slice(0, sep);
	const port = Number(entry.slice(sep + 1));
	if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
	return { host, port };
}

function normalizeFallbacks(list) {
	return Array.isArray(list) ? list.map((e) => parseFallback(e)).filter(p => p && p.host) : [];
}

function isCfError(err) {
	const msg = err?.message?.toLowerCase() || '';
	return msg.includes('proxy request') || msg.includes('cannot connect') || msg.includes('cloudflare');
}

function safeCloseWebSocket(ws) {
	try {
		if (ws.readyState === WS_OPEN) ws.close(1000, 'Server closed');
	} catch (e) { /* already closed */ }
}

class Session {
	constructor(clientSocket, config, pathFallback) {
		this.config = config;
		this.clientSocket = clientSocket;
		this.pathFallback = pathFallback;
		this.remoteSocket = null;
		this.remoteWriter = null;
		this.remoteReader = null;
		this.isClosed = false;
		this._writeQueue = Promise.resolve();
	}

	start() {
		this.clientSocket.binaryType = 'arraybuffer';
		this.clientSocket.accept();
		this.clientSocket.addEventListener('message', (event) => this.handleMessage(event));
		this.clientSocket.addEventListener('close', () => this.close());
		this.clientSocket.addEventListener('error', () => this.close());
	}

	async handleMessage(event) {
		if (this.isClosed) return;
		const data = event.data;
		try {
			if (typeof data === 'string') {
				if (data.startsWith(PROTOCOL.CMD_CONNECT)) {
					const cmdEnd = PROTOCOL.CMD_CONNECT.length;
					const sepIndex = data.indexOf('|', cmdEnd);
					await this.connectToRemote(data.substring(cmdEnd, sepIndex), data.substring(sepIndex + 1));
				} else if (data.startsWith(PROTOCOL.CMD_DATA)) {
					if (!this.remoteWriter) return;
					await this._writeRemote(TEXT_ENCODER.encode(data.substring(5)));
				} else if (data === PROTOCOL.CMD_CLOSE) {
					this.close();
				}
			} else if (this.remoteWriter) {
				const bin = data instanceof ArrayBuffer
					? new Uint8Array(data)
					: ArrayBuffer.isView(data)
						? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
						: null;
				if (bin) await this._writeRemote(bin);
			}
		} catch (err) {
			this._handleError(err);
		}
	}

	async connectToRemote(targetAddr, firstData) {
		const { host, port } = parseAddress(targetAddr);
		const fallbacks = this.pathFallback
			? [this.pathFallback]
			: normalizeFallbacks(this.config.CF_FALLBACK_IPS);

		const attempts = [null, ...fallbacks];
		for (let i = 0; i < attempts.length; i++) {
			const entry = attempts[i];
			const tryHost = entry ? entry.host : host;
			const tryPort = entry && entry.port ? entry.port : port;
			try {
				this.remoteSocket = connect({ hostname: tryHost, port: tryPort });
				if (this.remoteSocket.opened) await this.remoteSocket.opened;

				try {
					this.remoteWriter = this.remoteSocket.writable.getWriter();
					if (firstData) {
						await this._writeRemote(TEXT_ENCODER.encode(firstData));
					}
				} catch (werr) {
					this.cleanupRemote();
					throw werr;
				}

				try {
					this.clientSocket.send(PROTOCOL.STATUS_CONNECTED);
				} catch (e) { /* client already gone */ }

				this.startRelay();
				return;
			} catch (err) {
				this.cleanupRemote();
				if (!isCfError(err) || i === attempts.length - 1) throw err;
			}
		}
	}

	startRelay() {
		try {
			this.remoteReader = this.remoteSocket.readable.getReader();
		} catch (e) {
			this.close();
			return;
		}
		this._relay(this.remoteReader).catch(() => this.close());
	}

	async _relay(reader) {
		try {
			while (!this.isClosed) {
				const { done, value } = await reader.read();
				if (done) break;
				if (this.clientSocket.readyState !== WS_OPEN) break;
				try {
					this.clientSocket.send(value);
				} catch (e) {
					break;
				}
			}
		} catch (e) {
		} finally {
			if (!this.isClosed) this.close();
		}
	}

	async _writeRemote(data) {
		if (!this.remoteWriter) throw new Error('No remote writer');
		this._writeQueue = this._writeQueue.then(async () => {
			const timeoutMs = this.config.WRITE_TIMEOUT_MS || 5000;
			const maxRetries = Number.isInteger(this.config.WRITE_RETRY_COUNT) ? this.config.WRITE_RETRY_COUNT : 0;
			const retryDelay = this.config.WRITE_RETRY_DELAY_MS || 100;
			let attempt = 0;
			while (true) {
				attempt += 1;
				let timeoutHandle;
				try {
					const writePromise = this.remoteWriter.write(data);
					const timeoutPromise = new Promise((_, reject) => {
						timeoutHandle = setTimeout(() => reject(new Error('write timeout')), timeoutMs);
					});
					await Promise.race([writePromise, timeoutPromise]);
					clearTimeout(timeoutHandle);
					break;
				} catch (e) {
					if (timeoutHandle) clearTimeout(timeoutHandle);
					if (attempt - 1 >= maxRetries) {
						this._handleError(e);
						throw e;
					}
					await new Promise((res) => setTimeout(res, retryDelay));
				}
			}
		});
		return this._writeQueue;
	}

	_handleError(err) {
		try {
			this.clientSocket.send(PROTOCOL.STATUS_ERROR + (err?.message || String(err)));
		} catch (e) { /* client already gone */ }
		this.close();
	}

	cleanupRemote() {
		if (this.remoteReader) {
			try { this.remoteReader.cancel(); } catch (e) { /* ignore */ }
			try { this.remoteReader.releaseLock(); } catch (e) { /* ignore */ }
		}
		if (this.remoteWriter) {
			try { this.remoteWriter.releaseLock(); } catch (e) { /* ignore */ }
		}
		if (this.remoteSocket) {
			try { this.remoteSocket.close(); } catch (e) { /* ignore */ }
		}
		this.remoteReader = null;
		this.remoteWriter = null;
		this.remoteSocket = null;
	}

	close() {
		if (this.isClosed) return;
		this.isClosed = true;
		this.cleanupRemote();
		safeCloseWebSocket(this.clientSocket);
	}
}

export default {
	async fetch(request, env) {
		try {
			const url = new URL(request.url);
			const upgradeHeader = request.headers.get('Upgrade');
			if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
				if (url.pathname === '/ping') {
					return new Response(JSON.stringify({ status: 'ok' }), {
						status: 200,
						headers: { 'Content-Type': 'application/json' },
					});
				}
				return url.pathname === '/'
					? new Response('Hello World!', { status: 200 })
					: new Response('Not Found', { status: 404 });
			}

			const config = loadConfig(env);
			if (config.TOKEN && request.headers.get('Sec-WebSocket-Protocol') !== config.TOKEN) {
				return new Response('Unauthorized', { status: 401 });
			}

			let pathFallback = null;
			try {
				const parts = url.pathname.split('/').filter(Boolean);
				if (parts.length > 0) {
					const fallback = parseFallback(parts[parts.length - 1]);
					if (fallback && fallback.host) pathFallback = fallback;
				}
			} catch (e) { /* no usable fallback in path */ }

			const [client, server] = Object.values(new WebSocketPair());
			new Session(server, config, pathFallback).start();

			const responseInit = { status: 101, webSocket: client };
			if (config.TOKEN) responseInit.headers = { 'Sec-WebSocket-Protocol': config.TOKEN };
			return new Response(null, responseInit);
		} catch (err) {
			return new Response(err.toString(), { status: 500 });
		}
	},
};
