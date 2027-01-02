//! `libdds_android.so`: the DDS node inside the Android app. These are the
//! functions of the Kotlin object `com.dds.android.node.NativeNode`
//! (`platform/android/DESIGN.md`, section 4). Each answers with JSON,
//! `{"ok":true,...}` or `{"ok":false,"error":"sentence"}`, and never throws.
//!
//! This file only moves the values across; [`api`] does the work.

mod api;
mod log;

use std::panic::{AssertUnwindSafe, catch_unwind};

use jni::errors::{LogErrorAndDefault, Result as JniResult};
use jni::objects::{JByteArray, JObject, JString};
use jni::refs::Reference as _;
use jni::sys::jint;
use jni::{Env, EnvUnowned};
use zeroize::Zeroizing;

/// Run `call` and hand its reply to Java. A failure or a panic becomes a reply
/// too: nothing unwinds into Java and nothing is thrown.
fn answer<'local>(
    mut unowned: EnvUnowned<'local>,
    call: impl FnOnce(&mut Env<'local>) -> JniResult<String>,
) -> JString<'local> {
    unowned
        .with_env(|env| -> JniResult<JString<'local>> {
            let reply = match catch_unwind(AssertUnwindSafe(|| call(env))) {
                Ok(Ok(reply)) => reply,
                Ok(Err(e)) => {
                    env.exception_clear();
                    api::failed(&format!("The app gave DDS a value it cannot read ({e})."))
                }
                Err(_) => api::failed("DDS failed. The node log has more."),
            };
            env.new_string(reply)
        })
        // Only when Java cannot make the string either; then it gets null.
        .resolve::<LogErrorAndDefault>()
}

/// The bytes of a Java array, wiped when dropped.
fn bytes(env: &Env<'_>, array: &JByteArray<'_>) -> JniResult<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(env.convert_byte_array(array)?))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeStart<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    data_dir: JString<'local>,
    passphrase: JByteArray<'local>,
) -> JString<'local> {
    answer(env, |env| {
        let data_dir = data_dir.try_to_string(env)?;
        Ok(api::start(&data_dir, &bytes(env, &passphrase)?))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeStop<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    answer(env, |_| Ok(api::stop()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeState<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    answer(env, |_| Ok(api::state()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeRequest<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    method: JString<'local>,
    path: JString<'local>,
    body: JString<'local>,
) -> JString<'local> {
    answer(env, |env| {
        let method = method.try_to_string(env)?;
        let path = path.try_to_string(env)?;
        let body = if body.is_null() {
            None
        } else {
            Some(body.try_to_string(env)?)
        };
        Ok(api::request(&method, &path, body.as_deref()))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeCreateJoinRequest<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    data_dir: JString<'local>,
    passphrase: JByteArray<'local>,
    device_name: JString<'local>,
) -> JString<'local> {
    answer(env, |env| {
        let data_dir = data_dir.try_to_string(env)?;
        let device_name = device_name.try_to_string(env)?;
        Ok(api::create_join_request(
            &data_dir,
            &bytes(env, &passphrase)?,
            &device_name,
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeInspectJoinFile<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    data_dir: JString<'local>,
    passphrase: JByteArray<'local>,
    join_file: JByteArray<'local>,
) -> JString<'local> {
    answer(env, |env| {
        let data_dir = data_dir.try_to_string(env)?;
        Ok(api::inspect_join_file(
            &data_dir,
            &bytes(env, &passphrase)?,
            &bytes(env, &join_file)?,
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeApplyJoinFile<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    data_dir: JString<'local>,
    passphrase: JByteArray<'local>,
    join_file: JByteArray<'local>,
) -> JString<'local> {
    answer(env, |env| {
        let data_dir = data_dir.try_to_string(env)?;
        Ok(api::apply_join_file(
            &data_dir,
            &bytes(env, &passphrase)?,
            &bytes(env, &join_file)?,
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_dds_android_node_NativeNode_nativeLogTail<'local>(
    env: EnvUnowned<'local>,
    _this: JObject<'local>,
    data_dir: JString<'local>,
    max_lines: jint,
) -> JString<'local> {
    answer(env, |env| {
        let data_dir = data_dir.try_to_string(env)?;
        Ok(api::log_tail(&data_dir, max_lines))
    })
}
