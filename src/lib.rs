pub mod control;
pub mod engine;
pub mod policy;
pub mod rules;
pub mod system;
pub mod wfp;

pub mod region;

// All callers pass a writable managed byte array of exactly len bytes.
// Negative lengths carry a short ASCII diagnostic, never profile contents.
fn output<T: serde::Serialize>(out: *mut u8, len: i32, data: Result<T, &'static str>) -> i32 {
    if out.is_null() || len <= 0 {
        return 0;
    }
    let (bytes, sign) = match data.and_then(|v| serde_json::to_vec(&v).map_err(|_| "JSON_INVALID"))
    {
        Ok(bytes) => (bytes, 1),
        Err(code) => (code.as_bytes().to_vec(), -1),
    };
    if bytes.len() > len as usize {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    sign * bytes.len() as i32
}

mod snapshot;

mod sqlite;

pub mod incy;

mod monitor;

mod capture;

mod services;
pub use services::startup;

mod settings;

pub mod recovery;

pub mod launch;

pub mod guard;

pub mod commands;

pub mod regional;
#[cfg(feature = "installer")]
pub mod setup;

mod provision;
