// main.js — 前端逻辑:经 Wails 注入的 window.go.main.App 与 window.runtime 与后端通信。

const $ = (id) => document.getElementById(id);

// ===================== 绑定 =====================

const App = () => {
    if (!window.go?.main?.App) {
        toast("后端绑定不可用(请通过应用本体运行)", "err");
        throw new Error("wails bindings unavailable");
    }
    return window.go.main.App;
};

const runtime = () => window.runtime;

// ===================== 元素 =====================

const el = {
    statusPill: $("statusPill"),
    statusDot: $("statusDot"),
    statusText: $("statusText"),
    startBtn: $("startBtn"),
    stopBtn: $("stopBtn"),
    themeBtn: $("themeBtn"),
    themeIcon: $("themeIcon"),
    serverSelect: $("serverSelect"),
    addBtn: $("addBtn"),
    saveBtn: $("saveBtn"),
    renameBtn: $("renameBtn"),
    delBtn: $("delBtn"),
    fServer: $("fServer"),
    fListen: $("fListen"),
    fToken: $("fToken"),
    fIP: $("fIP"),
    fECH: $("fECH"),
    fECHToggle: $("fECHToggle"),
    fDNS: $("fDNS"),
    fRouting: $("fRouting"),
    swProxy: $("swProxy"),
    swAuto: $("swAuto"),
    switchHint: $("switchHint"),
    levelChips: $("levelChips"),
    clearLogBtn: $("clearLogBtn"),
    logArea: $("logArea"),
    logWrap: $("logWrap"),
    jumpBottom: $("jumpBottom"),
    modalMask: $("modalMask"),
    modalTitle: $("modalTitle"),
    modalMsg: $("modalMsg"),
    modalInput: $("modalInput"),
    modalCancel: $("modalCancel"),
    modalOk: $("modalOk"),
    toasts: $("toasts"),
};

// ===================== 状态 =====================

const state = {
    servers: [],
    currentId: "",
    running: false,
    logFilter: "ALL",
    logs: [],        // { level, ts, text }
    logDirty: false,
    autoScroll: true,
    formLocked: false,
};

const MAX_LOGS = 1000;

// ===================== 工具 =====================

function toast(msg, type = "") {
    const t = document.createElement("div");
    t.className = `toast ${type}`;
    t.textContent = msg;
    el.toasts.appendChild(t);
    setTimeout(() => {
        t.classList.add("out");
        setTimeout(() => t.remove(), 260);
    }, 3600);
}

function esc(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
}

// 日志分级(与后端 parseLogLevel 语义一致)
function parseLevel(line) {
    if (/\[错误\]|ERROR|error/i.test(line)) return "ERROR";
    if (/\[警告\]|WARN|warn/i.test(line)) return "WARN";
    if (/\[系统\]|SYSTEM/i.test(line)) return "SYSTEM";
    return "INFO";
}

// ===================== 日志渲染(批量) =====================

setInterval(() => {
    if (!state.logDirty) return;
    state.logDirty = false;
    renderLog();
}, 120);

function renderLog() {
    const show = state.logs.filter((l) => state.logFilter === "ALL" || l.level === state.logFilter);
    if (show.length === 0) {
        el.logArea.innerHTML = `<div class="log-empty">暂无日志</div>`;
        return;
    }
    const html = show
        .map((l) => `<div class="log-line lvl-${esc(l.level)}"><span class="ts">${esc(l.ts)}</span> ${esc(l.body)}</div>`)
        .join("");
    el.logArea.innerHTML = html;
    if (state.autoScroll) {
        el.logArea.scrollTop = el.logArea.scrollHeight;
    }
}

function appendLog(line) {
    const text = String(line).replace(/\n+$/, "");
    if (!text) return;
    // 后端日志已带 [时间戳] 前缀,拆出来单独着色
    const m = text.match(/^\[([0-9: /\-]+)\]\s*(.*)$/);
    state.logs.push({
        level: parseLevel(text),
        ts: m ? m[1] : "",
        body: m ? m[2] : text,
    });
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
    state.logDirty = true;
}

el.logArea.addEventListener("scroll", () => {
    const nearBottom = el.logArea.scrollHeight - el.logArea.scrollTop - el.logArea.clientHeight < 48;
    state.autoScroll = nearBottom;
    el.jumpBottom.hidden = nearBottom;
});

el.jumpBottom.addEventListener("click", () => {
    state.autoScroll = true;
    el.jumpBottom.hidden = true;
    el.logArea.scrollTop = el.logArea.scrollHeight;
});

// ===================== 状态展示 =====================

function setRunning(running) {
    state.running = running;
    el.statusPill.classList.toggle("running", running);
    el.statusText.textContent = running ? "运行中" : "已停止";
    el.startBtn.disabled = running;
    el.stopBtn.disabled = !running;
    lockForm(running);
}

function lockForm(locked) {
    state.formLocked = locked;
    [
        el.fServer, el.fListen, el.fToken, el.fIP, el.fECH, el.fECHToggle, el.fDNS, el.fRouting,
        el.serverSelect, el.addBtn, el.saveBtn, el.renameBtn, el.delBtn,
    ].forEach((n) => (n.disabled = locked));
    // 系统代理/开机启动开关运行中保持可用:运行时切换系统代理即时生效
    el.switchHint.textContent = locked ? "配置已锁定,系统代理可随时切换" : "";
}

function fillForm(s) {
    el.fServer.value = s.server || "";
    el.fListen.value = s.listen || "";
    el.fToken.value = s.token || "";
    el.fIP.value = s.ip || "";
    el.fECH.value = s.ech || "";
    el.fDNS.value = s.dns || "";
    el.fRouting.value = s.routing_mode || "bypass_cn";
    // 旧配置无 use_ech 字段(nil) → 默认启用
    el.fECHToggle.value = s.use_ech === null || s.use_ech === undefined ? "1" : (s.use_ech ? "1" : "0");
}

function currentServer() {
    return state.servers.find((s) => s.id === state.currentId);
}

function renderServerSelect() {
    el.serverSelect.innerHTML = state.servers
        .map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`)
        .join("");
    el.serverSelect.value = state.currentId;
}

async function refreshState(fill = true) {
    const st = await App().GetState();
    state.servers = st.servers || [];
    state.currentId = st.currentId || (state.servers[0] && state.servers[0].id) || "";
    renderServerSelect();
    if (fill) {
        const cur = currentServer();
        if (cur) fillForm(cur);
    }
    setRunning(!!st.running);
    setSwitch(el.swProxy, !!st.systemProxyEnabled);
    setSwitch(el.swAuto, !!st.autoStartEnabled);
}

// ===================== 开关 =====================

function setSwitch(sw, on) {
    sw.classList.toggle("on", on);
    sw.dataset.on = on ? "1" : "0";
}

async function toggleSwitch(sw, applyFn, name) {
    const next = sw.dataset.on !== "1";
    const prev = sw.dataset.on === "1";
    setSwitch(sw, next); // 先乐观更新
    try {
        await applyFn(next);
        toast(next ? `${name}已开启` : `${name}已关闭`, "ok");
    } catch (e) {
        setSwitch(sw, prev); // 失败回滚
        toast(errText(e), "err");
    }
}

el.swProxy.addEventListener("click", () => toggleSwitch(el.swProxy, (v) => App().SetSystemProxy(v), "系统代理"));
el.swAuto.addEventListener("click", () => toggleSwitch(el.swAuto, (v) => App().SetAutoStart(v), "开机启动"));

// ===================== 表单 =====================

function collectForm() {
    const cur = currentServer() || {};
    return {
        ...cur,
        id: cur.id || state.currentId,
        name: cur.name || "",
        server: el.fServer.value.trim(),
        listen: el.fListen.value.trim(),
        token: el.fToken.value,
        ip: el.fIP.value,
        ech: el.fECH.value.trim(),
        dns: el.fDNS.value.trim(),
        routing_mode: el.fRouting.value,
        use_ech: el.fECHToggle.value === "1",
    };
}

// 严格保存(保存/启动前调用,校验必填)
async function saveCurrent(notify = false) {
    const s = collectForm();
    await App().SaveServer(s);
    state.servers = state.servers.map((x) => (x.id === s.id ? s : x));
    if (notify) toast(`配置已保存`, "ok");
    return s;
}

el.saveBtn.addEventListener("click", async () => {
    try {
        await saveCurrent(true);
        await refreshState(); // 回显规范化后的值(如 DoH 自动补全的 https://)
    } catch (e) {
        toast(errText(e), "err");
    }
});

// 切换服务器:先捕获新 id,再宽松保存当前草稿并切换(修复:保存过程不得重置下拉框)
el.serverSelect.addEventListener("change", async () => {
    const newId = el.serverSelect.value;
    if (!newId || newId === state.currentId) return;
    const draft = collectForm();
    try {
        await App().SwitchServer(newId, draft);
        state.currentId = newId;
        await refreshState();
    } catch (e) {
        toast(errText(e), "err");
        await refreshState();
    }
});

// 秘密字段眼睛切换
document.querySelectorAll(".eye").forEach((btn) => {
    btn.addEventListener("click", () => {
        const input = $(btn.dataset.target);
        input.type = input.type === "password" ? "text" : "password";
    });
});

// ===================== 服务器增删改名 =====================

function modal({ title, msg, input, placeholder = "", okText = "确定" }) {
    return new Promise((resolve) => {
        el.modalTitle.textContent = title;
        el.modalMsg.hidden = !msg;
        el.modalMsg.textContent = msg || "";
        el.modalInput.hidden = !input;
        el.modalInput.value = "";
        el.modalInput.placeholder = placeholder;
        el.modalOk.textContent = okText;
        el.modalMask.hidden = false;
        if (input) setTimeout(() => el.modalInput.focus(), 30);

        const close = (val) => {
            el.modalMask.hidden = true;
            el.modalOk.onclick = el.modalCancel.onclick = el.modalInput.onkeydown = null;
            resolve(val);
        };
        el.modalOk.onclick = () => close(input ? el.modalInput.value.trim() : true);
        el.modalCancel.onclick = () => close(null);
        el.modalInput.onkeydown = (e) => {
            if (e.key === "Enter") close(el.modalInput.value.trim());
            if (e.key === "Escape") close(null);
        };
    });
}

el.addBtn.addEventListener("click", async () => {
    const name = await modal({ title: "新增服务器", input: true, placeholder: "服务器名称" });
    if (name === null) return;
    if (!name) return toast("服务器名称不能为空", "err");
    try {
        await App().AddServer(name);
        await refreshState();
        const cur = currentServer();
        toast(`已新增 "${name}",监听端口已自动分配${cur ? ": " + cur.listen : ""}`, "ok");
    } catch (e) {
        toast(errText(e), "err");
    }
});

el.renameBtn.addEventListener("click", async () => {
    const cur = currentServer();
    if (!cur) return;
    const name = await modal({ title: "重命名服务器", input: true, placeholder: "新名称", okText: "重命名" });
    if (name === null || !name) return;
    try {
        await App().SaveServer({ ...collectForm(), name });
        await refreshState();
        toast(`已重命名为 "${name}"`, "ok");
    } catch (e) {
        toast(errText(e), "err");
    }
});

el.delBtn.addEventListener("click", async () => {
    const cur = currentServer();
    if (!cur) return;
    if (state.servers.length <= 1) return toast("至少需要保留一个服务器配置", "err");
    const ok = await modal({
        title: "确认删除",
        msg: `确定要删除服务器 "${cur.name}" 吗?`,
        okText: "删除",
    });
    if (!ok) return;
    try {
        await App().DeleteServer(cur.id);
        await refreshState();
        toast("已删除", "ok");
    } catch (e) {
        toast(errText(e), "err");
    }
});

// ===================== 启停 =====================

el.startBtn.addEventListener("click", async () => {
    try {
        await saveCurrent(false);
        el.startBtn.disabled = true;
        await App().StartProxy();
        setRunning(true);
    } catch (e) {
        el.startBtn.disabled = state.running;
        toast(errText(e), "err");
    }
});

el.stopBtn.addEventListener("click", async () => {
    try {
        await App().StopProxy();
        setRunning(false);
    } catch (e) {
        toast(errText(e), "err");
    }
});

// ===================== 日志工具 =====================

el.clearLogBtn.addEventListener("click", () => {
    state.logs = [];
    state.logDirty = true;
    renderLog();
});

el.levelChips.addEventListener("click", (e) => {
    const chip = e.target.closest(".chip");
    if (!chip) return;
    el.levelChips.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    state.logFilter = chip.dataset.level;
    renderLog();
});

// ===================== 主题 =====================
// 三态: auto(默认,跟随 Windows 系统深浅色) / dark / light。
// 单击按钮 = 固定为当前相反主题;双击 = 清除固定,恢复跟随系统。

const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function applyTheme(mode) {
    document.documentElement.classList.toggle("light", mode === "light");
    el.themeIcon.textContent = mode === "light" ? "🌙" : "☀";
}

function currentMode() {
    const t = localStorage.getItem("ech-theme") || "auto";
    return t === "auto" ? (systemDark.matches ? "dark" : "light") : t;
}

// 系统主题变化时,auto 模式实时跟随
systemDark.addEventListener("change", () => {
    if ((localStorage.getItem("ech-theme") || "auto") === "auto") {
        applyTheme(systemDark.matches ? "dark" : "light");
    }
});

applyTheme(currentMode());

el.themeBtn.addEventListener("click", () => {
    const next = currentMode() === "dark" ? "light" : "dark";
    localStorage.setItem("ech-theme", next);
    applyTheme(next);
});

el.themeBtn.addEventListener("dblclick", () => {
    localStorage.removeItem("ech-theme");
    applyTheme(systemDark.matches ? "dark" : "light");
    toast("已恢复跟随系统主题", "ok");
});

// ===================== 事件流 =====================

function errText(e) {
    if (!e) return "未知错误";
    if (typeof e === "string") return e;
    return e.message || e.Error || JSON.stringify(e);
}

function init() {
    runtime().EventsOn("log", (line) => appendLog(line));
    runtime().EventsOn("proxy:status", (data) => setRunning(!!data?.running));

    refreshState()
        .then(() => renderLog())
        .catch((e) => toast(errText(e), "err"));
    renderLog();
}

init();
