use jni::{
    JNIEnv, JavaVM,
    objects::{JClass, JObject, JString, JValue},
};
use std::{
    os::fd::{FromRawFd, OwnedFd},
    path::PathBuf,
};

fn with_context<T>(
    call: impl FnOnce(&mut JNIEnv, &JObject) -> jni::errors::Result<T>,
) -> Result<T, String> {
    let android = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(android.vm().cast()) }.map_err(|e| e.to_string())?;
    let mut env = vm.attach_current_thread().map_err(|e| e.to_string())?;
    let ctx = unsafe { JObject::from_raw(android.context().cast()) };
    match call(&mut env, &ctx) {
        Ok(value) => Ok(value),
        Err(error) => {
            let exception = env.exception_occurred().ok();
            let _ = env.exception_clear();
            let message = exception
                .filter(|e| !e.is_null())
                .and_then(|e| {
                    env.call_method(e, "getMessage", "()Ljava/lang/String;", &[])
                        .ok()?
                        .l()
                        .ok()
                })
                .and_then(|s| env.get_string(&JString::from(s)).ok().map(String::from));
            Err(message.unwrap_or_else(|| error.to_string()))
        }
    }
}
fn bridge<'a>(env: &mut JNIEnv<'a>, ctx: &JObject) -> jni::errors::Result<JClass<'a>> {
    let loader = env
        .call_method(ctx, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
        .l()?;
    let name = env.new_string("dev.lingcore.orbsi.OrbsiVpn")?;
    Ok(env
        .call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&name)],
        )?
        .l()?
        .into())
}
pub fn data_dir() -> Result<PathBuf, String> {
    with_context(|env, ctx| {
        let file = env
            .call_method(ctx, "getFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        let path = env
            .call_method(file, "getAbsolutePath", "()Ljava/lang/String;", &[])?
            .l()?;
        Ok(PathBuf::from(String::from(env.get_string(&path.into())?)))
    })
}
pub fn native_library_dir() -> Result<PathBuf, String> {
    with_context(|env, ctx| {
        let info = env
            .call_method(
                ctx,
                "getApplicationInfo",
                "()Landroid/content/pm/ApplicationInfo;",
                &[],
            )?
            .l()?;
        let path = env
            .get_field(info, "nativeLibraryDir", "Ljava/lang/String;")?
            .l()?;
        Ok(PathBuf::from(String::from(env.get_string(&path.into())?)))
    })
}
pub struct Lease {
    pub id: i32,
    pub fd: OwnedFd,
}
impl Lease {
    pub fn acquire(ipv6: bool) -> Result<Self, String> {
        let value = with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            env.call_static_method(
                cls,
                "acquire",
                "(Landroid/content/Context;Z)J",
                &[JValue::Object(ctx), JValue::Bool(ipv6.into())],
            )?
            .j()
        })?;
        Ok(Self {
            id: (value >> 32) as i32,
            fd: unsafe { OwnedFd::from_raw_fd(value as i32) },
        })
    }
    pub fn await_revocation(id: i32) -> Result<(), String> {
        with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            env.call_static_method(cls, "awaitRevocation", "(I)V", &[JValue::Int(id)])?
                .v()
        })
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = with_context(|env, ctx| {
            let cls = bridge(env, ctx)?;
            env.call_static_method(
                cls,
                "release",
                "(Landroid/content/Context;I)V",
                &[JValue::Object(ctx), JValue::Int(self.id)],
            )?
            .v()
        });
    }
}

pub fn finish_activity() -> Result<(), String> {
    with_context(|env, ctx| {
        let cls = bridge(env, ctx)?;
        env.call_static_method(
            cls,
            "finishActivity",
            "(Landroid/content/Context;)V",
            &[JValue::Object(ctx)],
        )?
        .v()
    })
}
