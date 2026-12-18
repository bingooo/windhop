//! Android JNI entrypoints bound to `com.windhop.android.WindhopCore`.

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong, jstring};

use crate::{
    clear_logs, is_running, logs_json, on_network_changed, probe_latency_ms, proxy_download_file,
    proxy_http_get, set_adblock, set_route_mode, start_with_tun_fd, stats_json, stop_engine,
    switch_node, update_rules_now, version,
};

fn into_jstring(env: &JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn get_string(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<String, String> {
    env.get_string(s)
        .map(Into::into)
        .map_err(|e| format!("invalid JNI string: {e}"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeStartWithTunFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    tun_fd: jint,
    mtu: jint,
) -> jstring {
    let json = match get_string(&mut env, &config_json) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    let mtu_u16 = mtu.clamp(1280, 9000) as u16;
    match start_with_tun_fd(&json, tun_fd, mtu_u16) {
        Ok(()) => into_jstring(&env, ""),
        Err(e) => into_jstring(&env, &format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeStop<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    stop_engine();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeIsRunning<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jboolean {
    if is_running() { JNI_TRUE } else { JNI_FALSE }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeSwitchNode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    server: JString<'local>,
    psk: JString<'local>,
    sni: JString<'local>,
) -> jstring {
    let server = match get_string(&mut env, &server) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    let psk = match get_string(&mut env, &psk) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    let sni = match get_string(&mut env, &sni) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    match switch_node(&server, &psk, &sni) {
        Ok(()) => into_jstring(&env, ""),
        Err(e) => into_jstring(&env, &format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeSetRouteMode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    mode: JString<'local>,
) -> jstring {
    let mode = match get_string(&mut env, &mode) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    match set_route_mode(&mode) {
        Ok(()) => into_jstring(&env, ""),
        Err(e) => into_jstring(&env, &format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeSetAdblock<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    enable: jboolean,
) -> jstring {
    match set_adblock(enable == JNI_TRUE) {
        Ok(()) => into_jstring(&env, ""),
        Err(e) => into_jstring(&env, &format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeStatsJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    into_jstring(&env, &stats_json())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeLogsJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    limit: jint,
) -> jstring {
    into_jstring(&env, &logs_json(limit.max(0) as usize))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeClearLogs<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    clear_logs();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeUpdateRules<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let out = match update_rules_now() {
        Ok(report_json) => format!(r#"{{"ok":true,"report":{report_json}}}"#),
        Err(e) => serde_json::json!({"ok": false, "error": format!("{e:#}")}).to_string(),
    };
    into_jstring(&env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeProbeLatencyMs<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    url: JString<'local>,
) -> jlong {
    let Ok(url) = get_string(&mut env, &url) else {
        return -1;
    };
    probe_latency_ms(&url).unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeHttpGet<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    url: JString<'local>,
) -> jstring {
    let url = match get_string(&mut env, &url) {
        Ok(s) => s,
        Err(e) => {
            return into_jstring(
                &env,
                &serde_json::json!({"ok": false, "error": e}).to_string(),
            );
        }
    };
    let out = match proxy_http_get(&url) {
        Ok(body) => serde_json::json!({"ok": true, "body": body}).to_string(),
        Err(e) => serde_json::json!({"ok": false, "error": format!("{e:#}")}).to_string(),
    };
    into_jstring(&env, &out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeDownloadFile<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    url: JString<'local>,
    dest_path: JString<'local>,
) -> jstring {
    let url = match get_string(&mut env, &url) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    let dest = match get_string(&mut env, &dest_path) {
        Ok(s) => s,
        Err(e) => return into_jstring(&env, &e),
    };
    match proxy_download_file(&url, &dest) {
        Ok(_) => into_jstring(&env, ""),
        Err(e) => into_jstring(&env, &format!("{e:#}")),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeVersion<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    into_jstring(&env, version())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_windhop_android_WindhopCore_nativeOnNetworkChanged<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    on_network_changed();
}
