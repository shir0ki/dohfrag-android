mod config;
mod doh;
mod engine;
mod tls;

use config::NativeConfig;
use engine::EngineCallbacks;
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use once_cell::sync::Lazy;
use std::sync::{Arc, Mutex, RwLock};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

struct EngineHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    config: Arc<RwLock<NativeConfig>>,
}

static RUNTIME: Lazy<Runtime> = Lazy::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("failed to create tokio runtime")
});

static ENGINE: Lazy<Mutex<Option<EngineHandle>>> = Lazy::new(|| Mutex::new(None));

struct JniCallbacks {
    jvm: JavaVM,
    target_class: GlobalRef,
}

impl EngineCallbacks for JniCallbacks {
    fn log(&self, level: i32, msg: &str) {
        if let Ok(mut env) = self.jvm.attach_current_thread() {
            if let Ok(jmsg) = env.new_string(msg) {
                let _ = env.call_static_method(
                    &self.target_class,
                    "onNativeLog",
                    "(ILjava/lang/String;)V",
                    &[JValue::Int(level), JValue::Object(&jmsg)],
                );
            }
        }
    }

    fn on_doh_query(&self) {
        if let Ok(mut env) = self.jvm.attach_current_thread() {
            let _ = env.call_static_method(
                &self.target_class,
                "onNativeDohQuery",
                "()V",
                &[],
            );
        }
    }

    fn on_fragment(&self) {
        if let Ok(mut env) = self.jvm.attach_current_thread() {
            let _ = env.call_static_method(
                &self.target_class,
                "onNativeFragment",
                "()V",
                &[],
            );
        }
    }

    fn on_active_tcp(&self, count: i32) {
        if let Ok(mut env) = self.jvm.attach_current_thread() {
            let _ = env.call_static_method(
                &self.target_class,
                "onNativeActiveTcp",
                "(I)V",
                &[JValue::Int(count)],
            );
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dohfrag_app_vpn_NativeCore_nativeStart(
    mut env: JNIEnv,
    class: JClass,
    tun_fd: jint,
    config_json: JString,
) -> jboolean {
    let json_str: String = match env.get_string(&config_json) {
        Ok(s) => s.into(),
        Err(_) => return JNI_FALSE,
    };
    let parsed: NativeConfig = match serde_json::from_str(&json_str) {
        Ok(c) => c,
        Err(_) => return JNI_FALSE,
    };

    let jvm = match env.get_java_vm() {
        Ok(vm) => vm,
        Err(_) => return JNI_FALSE,
    };
    let native_cls = match env.find_class("com/dohfrag/app/vpn/NativeCore") {
        Ok(c) => c,
        Err(_) => return JNI_FALSE,
    };
    let class_ref = match env.new_global_ref(JObject::from(native_cls)) {
        Ok(r) => r,
        Err(_) => return JNI_FALSE,
    };

    let config_arc = Arc::new(RwLock::new(parsed));
    let (tx, rx) = oneshot::channel();

    // Stop any previous instance
    {
        let mut guard = ENGINE.lock().unwrap();
        if let Some(mut old) = guard.take() {
            if let Some(stop_tx) = old.shutdown_tx.take() {
                let _ = stop_tx.send(());
            }
        }
        *guard = Some(EngineHandle {
            shutdown_tx: Some(tx),
            config: config_arc.clone(),
        });
    }

    let cb: Arc<dyn EngineCallbacks> = Arc::new(JniCallbacks {
        jvm,
        target_class: class_ref,
    });

    RUNTIME.spawn(async move {
        engine::run_engine(tun_fd, config_arc, cb, rx).await;
    });

    JNI_TRUE
}

#[no_mangle]
pub extern "system" fn Java_com_dohfrag_app_vpn_NativeCore_nativeUpdateConfig(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) {
    let Ok(json_str) = env.get_string(&config_json) else {
        return;
    };
    let json: String = json_str.into();
    let Ok(parsed) = serde_json::from_str::<NativeConfig>(&json) else {
        return;
    };
    if let Ok(guard) = ENGINE.lock() {
        if let Some(ref handle) = *guard {
            if let Ok(mut cfg) = handle.config.write() {
                *cfg = parsed;
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dohfrag_app_vpn_NativeCore_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(mut guard) = ENGINE.lock() {
        if let Some(mut handle) = guard.take() {
            if let Some(tx) = handle.shutdown_tx.take() {
                let _ = tx.send(());
            }
        }
    }
}
