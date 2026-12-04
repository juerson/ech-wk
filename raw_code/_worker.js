import { connect } from 'cloudflare:sockets';

let defaultToken = '';
let CF_FALLBACK_IPS = [atob("UHJveHlJUC5DTUxpdXNzc3MubmV0"), atob("YnBiLnlvdXNlZi5pc2VnYXJvLmNvbQ==")];
const ENCODER = new TextEncoder();
const NETWORKERRORS = ["cloudflare", atob("cHJveHkgcmVxdWVzdA=="), "cannot connect"];

// 新兼容日期（>=2026-03-17）下 WebSocket 二进制帧默认以 Blob 投递，
// 这里统一转成 Uint8Array，同时兼容旧运行时的 ArrayBuffer/TypedArray。
const WS_OPEN = 1; // WebSocket.OPEN

async function toUint8Array(data) {
	if (data instanceof ArrayBuffer) return new Uint8Array(data);
	if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
	if (typeof Blob !== 'undefined' && data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
	return null;
}

export default {
	async fetch(request, env, ctx) {
		try {
			const token = env.TOKEN || defaultToken;
			CF_FALLBACK_IPS = Array.isArray(env.CF_FALLBACK_IPS)
				? env.CF_FALLBACK_IPS
				: typeof env.CF_FALLBACK_IPS === 'string'
					? env.CF_FALLBACK_IPS.split(',')
					: CF_FALLBACK_IPS;

			const upgradeHeader = request.headers.get('Upgrade');
			if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
				const pathname = new URL(request.url).pathname;
				if (pathname === '/ping') {
					return new Response(JSON.stringify({ status: 'ok' }), {
						status: 200,
						headers: { 'Content-Type': 'application/json' },
					});
				}
				return pathname === '/'
					? new Response('Hello World!', { status: 200 })
					: new Response('404 Not Found', { status: 404 });
			}

			if (token && request.headers.get('Sec-WebSocket-Protocol') !== token) {
				return new Response('Unauthorized', { status: 401 });
			}

			const [client, server] = Object.values(new WebSocketPair());
			// 显式指定二进制帧以 ArrayBuffer 投递（新兼容日期默认是 Blob）
			server.binaryType = 'arraybuffer';
			server.accept();

			handleSession(server).catch(() => safeCloseWebSocket(server));

			return new Response(null, {
				status: 101,
				webSocket: client,
				headers: token ? { "Sec-WebSocket-Protocol": token } : undefined
			});
		} catch (err) {
			return new Response(err.toString(), { status: 500 });
		}
	},
};

async function handleSession(webSocket) {
	let remoteSocket, remoteWriter, remoteReader;
	let isClosed = false;

	const cleanup = () => {
		if (isClosed) return;
		isClosed = true;
		// 取消待处理的读取操作
		if (remoteReader) {
			try { remoteReader.cancel() } catch { }
		}
		try { remoteWriter?.releaseLock(); } catch { }
		try { remoteReader?.releaseLock(); } catch { }
		try { remoteSocket?.close(); } catch { }

		remoteWriter = remoteReader = remoteSocket = null;
		safeCloseWebSocket(webSocket);
	};

	const pumpRemoteToWebSocket = async () => {
		try {
			while (!isClosed && remoteReader) {
				const { done, value } = await remoteReader.read();

				if (done) break;
				if (webSocket.readyState !== WS_OPEN) break;
				if (value?.byteLength > 0) webSocket.send(value);
			}
		} catch { }

		if (!isClosed) {
			try { webSocket.send('CLOSE'); } catch { }
			cleanup();
		}
	};

	const parseAddress = (addr) => {
		if (addr[0] === '[') {
			const end = addr.indexOf(']');
			return {
				host: addr.substring(1, end),
				port: parseInt(addr.substring(end + 2), 10)
			};
		}
		const sep = addr.lastIndexOf(':');
		return {
			host: addr.substring(0, sep),
			port: parseInt(addr.substring(sep + 1), 10)
		};
	};

	const isCFError = (err) => {
		const msg = err?.message || '';
		return NETWORKERRORS.some(error => msg.toLowerCase().includes(error.toLowerCase()));
	};

	const connectToRemote = async (targetAddr, firstFrameData) => {
		const { host, port } = parseAddress(targetAddr);
		const attempts = [null, ...CF_FALLBACK_IPS];

		for (let i = 0; i < attempts.length; i++) {
			try {
				remoteSocket = connect({
					hostname: attempts[i] || host,
					port
				});

				if (remoteSocket.opened) await remoteSocket.opened;

				remoteWriter = remoteSocket.writable.getWriter();
				remoteReader = remoteSocket.readable.getReader();

				// 发送首帧数据
				if (firstFrameData) {
					await remoteWriter.write(ENCODER.encode(firstFrameData));
				}

				webSocket.send('CONNECTED');
				pumpRemoteToWebSocket();
				return;
			} catch (err) {
				// 清理失败的连接
				if (remoteReader) {
					try { remoteReader.cancel() } catch { }
				}
				try { remoteWriter?.releaseLock(); } catch { }
				try { remoteReader?.releaseLock(); } catch { }
				try { remoteSocket?.close(); } catch { }
				remoteWriter = remoteReader = remoteSocket = null;

				// 如果不是 CF 错误或已是最后尝试，抛出错误
				if (!isCFError(err) || i === attempts.length - 1) throw err;
			}
		}
	};

	webSocket.addEventListener('message', async (event) => {
		if (isClosed) return;

		try {
			const data = event.data;

			if (typeof data === 'string') {
				if (data.startsWith('CONNECT:')) {
					const sep = data.indexOf('|', 8);
					await connectToRemote(
						data.substring(8, sep),
						data.substring(sep + 1)
					);
				}
				else if (data.startsWith('DATA:')) {
					if (remoteWriter) {
						await remoteWriter.write(ENCODER.encode(data.substring(5)));
					}
				}
				else if (data === 'CLOSE') {
					cleanup();
				}
			}
			else {
				const bytes = await toUint8Array(data);
				if (bytes && remoteWriter) {
					await remoteWriter.write(bytes);
				}
			}
		} catch (err) {
			try { webSocket.send('ERROR:' + err.message); } catch { }
			cleanup();
		}
	});

	webSocket.addEventListener('close', cleanup);
	webSocket.addEventListener('error', cleanup);
}

function safeCloseWebSocket(ws) {
	try {
		// 新兼容日期下收到 Close 帧后运行时会自动回包并把 readyState 置为 CLOSED，
		// 这里只在真正 OPEN 时主动关闭，避免在 CLOSED/CLOSING 状态下调用 close() 抛错。
		if (ws && ws.readyState === WS_OPEN) {
			ws.close(1000, 'Server closed');
		}
	} catch { }
}
