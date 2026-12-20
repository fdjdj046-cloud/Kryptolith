#![windows_subsystem = "windows"]
// Native GUI entry point for the portable Kryptolith desktop bundle.
// No downloads, elevation, persistence, installation or shell commands.
use std::{
    env,
    ffi::{c_void, OsStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(owner: *mut c_void, text: *const u16, title: *const u16, typ: u32) -> i32;
}

fn alert(text: &str, self_test: bool) {
    if self_test {
        return;
    }
    let body: Vec<u16> = OsStr::new(text).encode_wide().chain(Some(0)).collect();
    let title: Vec<u16> = OsStr::new("Kryptolith — ошибка запуска")
        .encode_wide()
        .chain(Some(0))
        .collect();
    // Both UTF-16 strings remain alive and NUL-terminated during the call.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), body.as_ptr(), title.as_ptr(), 0x10);
    }
}

fn open_log() -> io::Result<(PathBuf, File)> {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("LOCALAPPDATA отсутствует"))?;
    let dir = base.join("Kryptolith").join("logs");
    fs::create_dir_all(&dir)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let path = dir.join(format!("startup-{timestamp}-{}.log", process::id()));
    let file = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&path)?;
    Ok((path, file))
}

fn required(path: &Path) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!("Ожидался файл: {}", path.display())),
        Err(e) => Err(format!("Файл недоступен: {}\n{}", path.display(), e)),
    }
}

fn start(log_path: &Path, log: &mut File, self_test: bool) -> Result<(), String> {
    let exe =
        env::current_exe().map_err(|e| format!("Не удалось определить путь программы: {e}"))?;
    let root = exe
        .parent()
        .ok_or("Не удалось определить каталог программы")?;
    let child = root.join("app").join("Kryptolith-Server-UI.exe");
    let server = root.join("bin").join("kryptolith-server.exe");
    let python = root.join("app").join("_internal").join("python312.dll");
    for path in [&child, &server, &python] {
        required(path)?;
    }
    writeln!(
        log,
        "Kryptolith Server Studio 1.0.0 Windows Desktop\nПроверены файлы приложения и SDK."
    )
    .map_err(|e| format!("Не удалось записать журнал: {e}"))?;
    let out = log.try_clone().map_err(|e| e.to_string())?;
    let err = log.try_clone().map_err(|e| e.to_string())?;
    let mut command = Command::new(&child);
    command
        .current_dir(root)
        .arg("--server")
        .arg(&server)
        .arg("--log")
        .arg(log_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        // Do not open an extra console for the visible GUI. The child output is
        // redirected to a local diagnostic log instead.
        .creation_flags(0x0800_0000);
    if self_test {
        command.arg("--self-test");
    }
    let status = command
        .status()
        .map_err(|e| format!("Не удалось запустить GUI: {e}"))?;
    if !status.success() {
        let code = status
            .code()
            .map(|n| format!("{n} (0x{:08X})", n as u32))
            .unwrap_or_else(|| "неизвестен".into());
        return Err(format!("Kryptolith Server Studio завершился с ошибкой. Код: {code}.\nПодробности загрузчика и Qt записаны в журнал."));
    }
    writeln!(log, "Kryptolith Server Studio завершился успешно.").map_err(|e| e.to_string())?;
    Ok(())
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let self_test = args.len() == 1 && args[0] == "--self-test";
    if !args.is_empty() && !self_test {
        alert("Запустите Kryptolith-Server.exe без параметров.", false);
        process::exit(2);
    }
    let (path, mut log) = match open_log() {
        Ok(v) => v,
        Err(e) => {
            alert(
                &format!(
                    "Не удалось создать журнал диагностики в LOCALAPPDATA\\Kryptolith\\logs:\n{e}"
                ),
                self_test,
            );
            process::exit(1);
        }
    };
    if let Err(error) = start(&path, &mut log, self_test) {
        let _ = writeln!(log, "STARTUP FAILURE: {error}");
        let _ = log.flush();
        alert(
            &format!(
                "{error}\n\nРаспакуйте весь архив в новую папку.\nЖурнал диагностики:\n{}",
                path.display()
            ),
            self_test,
        );
        process::exit(1);
    }
}
