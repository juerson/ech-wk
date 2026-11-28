use tauri::{
    AppHandle, Manager, WebviewWindow,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, CheckMenuItem},
    tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState},
};

// 注意(Windows): muda 不支持在菜单展开期间修改菜单项。
// 旧版实现每 1 秒轮询并调用 set_enabled/set_checked，托盘菜单只要展开超过 1 秒
// 就会被后台改写，导致菜单显示但所有点击无反应。
// 现在仅在状态发生变化时才更新菜单项，菜单事件也改用官方推荐的
// TrayIconBuilder::on_menu_event 注册方式。
pub fn create_tray(app: &AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    // 创建托盘菜单
    // 注意: 必须用 with_id 显式指定事件 id(MenuItem::new 的第 4 参是 accelerator 而非 id)
    let start_proxy_item = MenuItem::with_id(app, "start_proxy", "启动代理", true, None::<&str>)?;
    let stop_proxy_item = MenuItem::with_id(app, "stop_proxy", "停止代理", false, None::<&str>)?;
    let sys_enabled = crate::sysproxy::is_system_proxy_enabled().unwrap_or(false);
    // CheckMenuItem::with_id 参数顺序: (manager, id, text, enabled, checked, accelerator)
    // enabled 恒为 true —— 系统代理必须随时可点击切换,不能随状态置灰
    let toggle_system_proxy_item = CheckMenuItem::with_id(app, "toggle_system_proxy", "系统代理", true, sys_enabled, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[
        &start_proxy_item,
        &stop_proxy_item,
        &toggle_system_proxy_item,
        &separator,
        &quit_item,
    ])?;

    // 创建托盘图标(左键单击显示/隐藏主窗口；右键弹出菜单)
    let tray_icon = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .icon(app.default_window_icon().unwrap().clone())
        .tooltip("ECH-Workers 客户端")
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(window) = app.get_webview_window("main") {
                    if window.is_visible().unwrap_or(false) {
                        let _ = window.hide();
                    } else {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
        })
        .on_menu_event(handle_menu_event)
        .build(app)?;

    // 托盘句柄存入全局状态，保持存活(AppState.tray 字段原本就预留了)
    {
        let state = app.state::<crate::AppState>();
        let tray_slot = &state.tray;
        let lock_result = tray_slot.lock();
        if let Ok(mut guard) = lock_result {
            *guard = Some(tray_icon);
        }
    }

    // 后台同步菜单项状态: 仅在 托管运行状态/系统代理状态 变化时才改写菜单项，
    // 平时不触碰菜单，避免菜单展开期间被改写导致点击失效
    {
        let start_item = start_proxy_item.clone();
        let stop_item = stop_proxy_item.clone();
        let sys_item = toggle_system_proxy_item.clone();
        let handle = app.app_handle().clone();
        tauri::async_runtime::spawn(async move {
            let mut last_managed: Option<bool> = None;
            let mut last_sys: Option<bool> = None;
            loop {
                let state = handle.state::<crate::AppState>();
                if state.exiting.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let is_managed_running = {
                    state
                        .proxy_server
                        .lock()
                        .map(|g| g.is_some())
                        .unwrap_or(false)
                };
                let sys_enabled = crate::sysproxy::is_system_proxy_enabled().unwrap_or(false);

                if last_managed != Some(is_managed_running) {
                    let _ = start_item.set_enabled(!is_managed_running);
                    let _ = stop_item.set_enabled(is_managed_running);
                    last_managed = Some(is_managed_running);
                }
                if last_sys != Some(sys_enabled) {
                    let _ = sys_item.set_checked(sys_enabled);
                    last_sys = Some(sys_enabled);
                }

                tokio::time::sleep(std::time::Duration::from_millis(2000)).await;
            }
        });
    }

    Ok(())
}

/// 托盘菜单点击事件处理
fn handle_menu_event(app: &AppHandle, event: MenuEvent) {
    log::info!("Tray menu event received: id={:?}", event.id.as_ref());
    match event.id.as_ref() {
        "start_proxy" => {
            log::info!("Start proxy requested from tray menu");
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<crate::AppState>();
                let cfg = {
                    let config_guard = state.config.lock().await;
                    config_guard.get_proxy_config()
                };
                match crate::start_proxy(state, cfg).await {
                    Ok(msg) => log::info!("Start proxy (tray): {}", msg),
                    Err(e) => log::error!("Start proxy (tray) failed: {}", e),
                }
            });
        }
        "stop_proxy" => {
            log::info!("Stop proxy requested from tray menu");
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<crate::AppState>();
                match crate::stop_proxy(state).await {
                    Ok(msg) => log::info!("Stop proxy (tray): {}", msg),
                    Err(e) => log::error!("Stop proxy (tray) failed: {}", e),
                }
            });
        }
        "toggle_system_proxy" => {
            log::info!("Toggle system proxy requested from tray menu");
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<crate::AppState>();
                let enabled = crate::sysproxy::is_system_proxy_enabled().unwrap_or(false);
                let target = !enabled;
                match crate::set_system_proxy(target, state).await {
                    Ok(_) => log::info!("System proxy (tray) set to {}", target),
                    Err(e) => log::error!("Toggle system proxy (tray) failed: {}", e),
                }
            });
        }
        "quit" => {
            log::info!("=== Quit menu item clicked ===");
            let handle = app.clone();
            // 先设置退出标志，防止窗口关闭事件阻止退出
            {
                let state = handle.state::<crate::AppState>();
                state.exiting.store(true, std::sync::atomic::Ordering::SeqCst);
                log::info!("Exit flag set to true");
            }
            // 使用 block_on 同步执行清理操作，然后退出。
            // 提速: stop_proxy 内部已包含系统代理关闭,不再重复调用;
            // 停止代理与清理残留进程并行执行。
            log::info!("Starting synchronous cleanup...");
            let handle_clone = handle.clone();
            tauri::async_runtime::block_on(async {
                log::info!("Cleanup task started");
                let state = handle_clone.state::<crate::AppState>();
                log::info!("Stopping proxy and cleaning up processes in parallel...");
                let (stop_res, _) = tokio::join!(
                    crate::stop_proxy(state.clone()),
                    crate::cleanup_all_processes()
                );
                if let Err(e) = stop_res {
                    log::warn!("Stop proxy during quit: {}", e);
                }
                // 关闭所有窗口
                log::info!("Closing windows...");
                for (_, w) in handle_clone.webview_windows() {
                    let _ = w.close();
                }
                log::info!("Cleanup completed");
            });
            // 清理完成后，直接退出
            log::info!("Exiting application...");
            handle.exit(0);
            std::process::exit(0);
        }
        _ => {}
    }
}

pub fn hide_window_to_tray(
    window: &WebviewWindow,
) -> Result<(), Box<dyn std::error::Error>> {
    window.hide()?;
    Ok(())
}
