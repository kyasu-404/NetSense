use std::sync::OnceLock;

use ns_platform::CancellationToken;
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::core::BOOL;

static CANCEL_TOKEN: OnceLock<CancellationToken> = OnceLock::new();

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> BOOL {
    if let Some(tok) = CANCEL_TOKEN.get() {
        tok.cancel();
    }
    BOOL(1)
}

pub fn install_ctrl_c_handler(cancel: CancellationToken) {
    let _ = CANCEL_TOKEN.set(cancel);
    let _ = unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), true) };
}
