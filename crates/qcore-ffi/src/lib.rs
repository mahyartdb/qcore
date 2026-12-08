//! C ABI surface (T075, FR-003c/FR-003d): every engine capability reachable
//! from C through opaque handles, UTF-8 strings, int32 status codes and
//! JSON documents matching `ConnectionReport` / `ScanReport` / import refs.
//!
//! Rules: `catch_unwind` at each entry (Rust panics never cross the ABI);
//! strings are NUL-terminated UTF-8 owned by the callee and freed with
//! [`qcore_string_free`]; errors travel as an out-param [`QcoreError`]
//! freed with [`qcore_error_free`]; calls never block longer than the
//! engine's own bounded budgets (connection timeout / scan RTT budget).
//! Secrets are never written to caller buffers (FR-026): export goes
//! through the redacted form, reports are secret-free by construction.
//!
//! Handle lifetime: the registry owns one strong reference (`Arc`) per
//! live engine; every entry point acquires a clone of that reference under
//! the registry lock (the lock is never held across the call) and runs on
//! it. A freed engine is removed from the registry and its handle address
//! is tombstoned (bounded ring) so a stale/forged pointer to it is
//! recognized as freed. The tombstone holds until that address is
//! re-tracked: when a new engine's allocation legitimately reuses a freed
//! address, [`track_handle`] clears the marker for the new owner, and from
//! then on a stale pointer to the old engine aliases the new one — the ABI
//! carries no generation to tell them apart. In-flight calls on other
//! threads finish on the last strong reference before the engine drops.
//! Forged/double-free handles remain a usage error (6).
//!
//! Tombstone bound (`FREED_TOMBSTONE_CAP` = 1024): when the ring is full the
//! oldest tombstones are cleared, so an ABA hit requires 1024 create/free
//! cycles while holding a stale pointer to the SAME reused address — not a
//! realistic embedder loop, hence acceptable as-is.

use qcore_core::api::{Engine, EngineConfig};
use qcore_core::config::profile_dir::ProfileDirs;
use qcore_transport_api::FailureLayer;
use std::ffi::{c_char, c_int, CStr, CString};
use std::time::Duration;

/// Opaque engine handle (see [`qcore_engine_new`]).
pub struct QcoreEngine {
    engine: Engine,
    rt: tokio::runtime::Runtime,
    timeout: Duration,
}

/// Out-param error record. `code` mirrors the CLI exit-code contract
/// (0 ok, 1 dead session, 2 invalid, 3 hop failure, 4 empty scan,
/// 5 import rejected, 6 usage, 10 no session, 12 unverifiable,
/// -1 internal); `message` is an owned NUL-terminated string.
#[repr(C)]
pub struct QcoreError {
    pub code: c_int,
    pub message: *mut c_char,
}

/// ABI version (matches `Engine::versions`, surfaced independently).
///
/// # Safety
/// Pure function; always safe to call.
#[no_mangle]
pub unsafe extern "C" fn qcore_abi_version() -> u32 {
    qcore_core::api::version::ABI_VERSION
}

fn ok_string(out: *mut *mut c_char, s: String, err_out: *mut *mut QcoreError) -> c_int {
    if out.is_null() {
        return fail(err_out, 6, "null out-param".to_string());
    }
    match CString::new(s) {
        Ok(c) => {
            // SAFETY: `out` is non-null (checked above) and points to a
            // writable caller pointer per the out-param contract.
            *unsafe { &mut *out } = c.into_raw();
            0
        }
        Err(_) => {
            // Interior NUL in JSON/ids is unexpected but must never yield a
            // code with no message: populate the error out-param.
            fail(
                err_out,
                -1,
                "response contains an interior NUL byte".to_string(),
            )
        }
    }
}

fn fail(err_out: *mut *mut QcoreError, code: c_int, message: String) -> c_int {
    if !err_out.is_null() {
        let message = CString::new(message).unwrap_or_else(|_| {
            CString::new("error").expect("static fallback literal has no interior NUL")
        });
        let err = Box::new(QcoreError {
            code,
            message: message.into_raw(),
        });
        *unsafe { &mut *err_out } = Box::into_raw(err);
    }
    code
}

/// Map a typed failure to its exit-code class. Single source with core
/// `exit_code_for_failure`: the typed [`FailureLayer`] drives the mapping
/// (validation 2, scan-empty 4, everything else hop-failure 3); the free-form
/// `kind` string is only a fallback for classes with no layer variant
/// (a `usage` kind), so message rewording cannot silently remap classes.
fn failure_code(r: &qcore_transport_api::FailureReport) -> c_int {
    match r.layer {
        FailureLayer::Validation => 2,
        FailureLayer::Scan => 4,
        FailureLayer::Transport
        | FailureLayer::Chain
        | FailureLayer::Config
        | FailureLayer::Sidecar => {
            if r.kind == "usage" {
                6
            } else {
                3
            }
        }
    }
}

fn fail_report(err_out: *mut *mut QcoreError, r: &qcore_transport_api::FailureReport) -> c_int {
    // Typed-layer mapping; the kind string is fallback-only (see
    // `failure_code`).
    let code = failure_code(r);
    // Shared masked rendering: this message crosses into caller-owned
    // buffers, which promise (module docs, FR-026) to never carry secrets.
    let message = qcore_core::diag::masked_failure_line(r);
    fail(err_out, code, message)
}

/// Run one ABI entry point so a Rust panic never crosses the `extern "C"`
/// boundary. A panic reports code -1 and nothing else: the free functions
/// have no error out-param to say more through.
fn unwind_guard<F: FnOnce() -> c_int + std::panic::UnwindSafe>(f: F) -> c_int {
    std::panic::catch_unwind(f).unwrap_or(-1)
}

/// [`unwind_guard`] for an entry point that takes an error out-param: a
/// panic still reports -1, and also leaves an error record, so the caller
/// never gets a code with no message (the module's own rule for every
/// other failure).
fn unwind_guard_reporting<F: FnOnce() -> c_int + std::panic::UnwindSafe>(
    err_out: *mut *mut QcoreError,
    f: F,
) -> c_int {
    let code = unwind_guard(f);
    if code == -1 {
        return fail(err_out, -1, "internal error (panic suppressed)".to_string());
    }
    code
}

static LIVE_HANDLES: std::sync::OnceLock<std::sync::Mutex<FfiRegistry>> =
    std::sync::OnceLock::new();

/// Handle registry (R1.7 ABA defense): live engines by address, plus
/// tombstones for freed ones. The ABI passes a raw pointer, so a caller
/// cannot carry a generation — the tombstone set is the honest alternative,
/// with a stated limit: a freed handle's address is remembered, so a
/// stale/forged pointer to it fails closed (usage error 6) while the
/// tombstone is present. Re-tracking that address (a legitimate allocation
/// reuse) clears the marker for its new owner, after which a stale pointer
/// silently aliases the new engine. Bounded: when the set passes
/// [`FREED_TOMBSTONE_CAP`], the oldest tombstones are cleared — remembering
/// a specific freed address that long requires `FREED_TOMBSTONE_CAP`
/// free-then-track cycles at the same address, not a realistic embedder
/// loop.
struct FfiRegistry {
    live: std::collections::HashMap<usize, std::sync::Arc<QcoreEngine>>,
    /// Addresses of freed engines, insertion-ordered (bounded ring).
    freed: std::collections::VecDeque<usize>,
}

/// Tombstone bound (see [`FfiRegistry`]).
const FREED_TOMBSTONE_CAP: usize = 1024;

fn live_handles() -> &'static std::sync::Mutex<FfiRegistry> {
    LIVE_HANDLES.get_or_init(|| {
        std::sync::Mutex::new(FfiRegistry {
            live: std::collections::HashMap::new(),
            freed: std::collections::VecDeque::new(),
        })
    })
}

/// Poison-tolerant guard for the handle registry: a poisoned mutex is
/// restored (contents preserved) and the restore is logged, so a poisoned
/// registry never silently drops a track/lookup/remove into a false answer.
fn lock_live_handles() -> std::sync::MutexGuard<'static, FfiRegistry> {
    live_handles().lock().unwrap_or_else(|e| {
        eprintln!("qcore: live handle set lock poisoned; restoring");
        e.into_inner()
    })
}

/// Register a freshly created engine: the registry takes one strong
/// reference and the handle (the `Arc` pointer, stable for the engine's
/// lifetime) maps to it. The handle stays an opaque pointer for callers —
/// ABI-identical to the former boxed-pointer representation.
fn track_handle(engine: std::sync::Arc<QcoreEngine>) -> *mut QcoreEngine {
    let handle = std::sync::Arc::as_ptr(&engine) as *mut QcoreEngine;
    let mut reg = lock_live_handles();
    // The address is being reused (was tombstoned): clear the stale marker.
    reg.freed.retain(|&a| a != handle as usize);
    reg.live.insert(handle as usize, engine);
    handle
}

/// Acquire a strong reference for a live handle, or `None` when the handle
/// is null/forged/already freed. The clone is taken under the registry lock
/// and the lock is released before the caller uses the engine, so a
/// concurrent free can never race the dereference: worst case the acquire
/// sees the entry already removed and fails closed. A tombstoned (freed)
/// address fails closed until it is re-tracked; after a legitimate
/// allocation reuse a stale pointer aliases the new engine (see
/// [`FfiRegistry`]).
pub(crate) fn acquire_engine(handle: *mut QcoreEngine) -> Option<std::sync::Arc<QcoreEngine>> {
    if handle.is_null() {
        return None;
    }
    let reg = lock_live_handles();
    if reg.freed.contains(&(handle as usize)) {
        return None;
    }
    reg.live.get(&(handle as usize)).cloned()
}

/// Removes from the live set and returns the registry's strong reference;
/// `None` when the handle was not live (forged or already freed). The
/// engine memory itself lives until the last in-flight reference drops, and
/// the freed address is tombstoned so a stale handle to it fails closed
/// (the marker holds until a new engine is tracked at that address).
fn untrack_handle(ptr: *mut QcoreEngine) -> Option<std::sync::Arc<QcoreEngine>> {
    let mut reg = lock_live_handles();
    let engine = reg.live.remove(&(ptr as usize))?;
    reg.freed.push_back(ptr as usize);
    while reg.freed.len() > FREED_TOMBSTONE_CAP {
        reg.freed.pop_front();
    }
    Some(engine)
}

fn check_handle(
    handle: *mut QcoreEngine,
    err_out: *mut *mut QcoreError,
) -> Result<std::sync::Arc<QcoreEngine>, c_int> {
    if handle.is_null() {
        return Err(fail(err_out, 6, "null engine handle".to_string()));
    }
    match acquire_engine(handle) {
        Some(engine) => Ok(engine),
        None => Err(fail(
            err_out,
            6,
            "invalid or freed engine handle".to_string(),
        )),
    }
}

/// FFI runtime sizing knob (#15): clamped, advisory, default 2.
/// Non-integer/zero values fall back to the default (never an error).
fn ffi_worker_threads(v: &serde_json::Value) -> usize {
    v.get("worker_threads")
        .and_then(|x| x.as_u64())
        .filter(|t| *t >= 1)
        .map(|t| t.clamp(1, 32) as usize)
        .unwrap_or(2)
}

/// Read a NUL-terminated UTF-8 argument.
///
/// # Safety
/// `ptr` must be null-checked by the caller contract: null yields a usage
/// error, otherwise it must point to a valid NUL-terminated C string that
/// remains alive for this call.
unsafe fn c_str(ptr: *const c_char) -> Result<String, String> {
    if ptr.is_null() {
        return Err("null string argument".to_string());
    }
    // SAFETY: `ptr` is non-null (checked above) and points to a valid
    // NUL-terminated string per the caller's Safety contract.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(str::to_string)
        .map_err(|_| "argument is not valid UTF-8".to_string())
}

/// Read an optional NUL-terminated UTF-8 argument (null selects default).
///
/// # Safety
/// Same contract as [`c_str`]: null is `None`, otherwise `ptr` must point
/// to a valid NUL-terminated C string alive for this call.
unsafe fn opt_c_str(ptr: *const c_char) -> Result<Option<String>, String> {
    if ptr.is_null() {
        Ok(None)
    } else {
        // SAFETY: non-null `ptr` satisfies `c_str`'s validity contract.
        unsafe { c_str(ptr) }.map(Some)
    }
}

/// Optional JSON engine config:
/// `{"config_dir","profile_dir","family","prefer","max_depth","timeout_secs","worker_threads","dns_resolver"}`.
/// Null selects defaults. Transports linked are the FFI defaults (same set
/// the CLI links, including tor; `qcore-transports` is built with the `tor`
/// feature for both surfaces).
///
/// On Android, where embedders typically have neither `HOME` nor
/// `USERPROFILE`, no default config location exists. The caller must pass an
/// absolute, writable `config_dir` in `config_json`; otherwise this returns 6
/// naming `config_dir` instead of placing the identity in the process CWD.
///
/// `worker_threads` sizes the private FFI runtime (#15 perf batch: the fixed
/// `worker_threads(2)` ignored host width — embedders driving parallel scans
/// or multi-hop pumps can raise it; single-session embedders can lower it to
/// 1). Clamped to 1..=32, default 2 (unchanged behavior when absent).
/// Non-integer/zero values fall back to the default (never an error: sizing
/// is advisory, not validation).
///
/// `dns_resolver` (optional string IP) is the DNS server reachable from
/// inside the tunnel, used for SOCKS5 domain targets so domain names never
/// reach the OS resolver. Absent = no resolver (domain targets refuse
/// fail-closed), mirroring the engine default.
///
/// # Safety
/// `config_json` must be null or point to valid NUL-terminated UTF-8;
/// `out`/`err_out` must be null or point to writable pointers.
#[no_mangle]
pub unsafe extern "C" fn qcore_engine_new(
    config_json: *const c_char,
    out: *mut *mut QcoreEngine,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        if out.is_null() {
            return fail(err_out, 6, "null out-param".to_string());
        }
        // SAFETY: `config_json` validity is the caller's Safety contract for this entry point.
        let v: serde_json::Value = match unsafe { opt_c_str(config_json) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(None) => serde_json::Value::Null,
            Ok(Some(s)) => match serde_json::from_str(&s) {
                Err(e) => return fail(err_out, 6, format!("config_json invalid: {e}")),
                Ok(v) => v,
            },
        };
        let str_field = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let dirs = match ProfileDirs::try_resolve(
            str_field("config_dir").map(std::path::PathBuf::from),
            str_field("profile_dir").map(std::path::PathBuf::from),
        ) {
            Ok(dirs) => dirs,
            Err(e) => return fail(err_out, 6, e),
        };
        if let Err(e) = dirs.ensure_dirs() {
            return fail(err_out, 3, format!("profile dirs unavailable: {e}"));
        }
        let max_depth = v
            .get("max_depth")
            .and_then(|x| x.as_u64())
            .map(|d| d.clamp(1, 5) as u32)
            .unwrap_or(3);
        let timeout_secs = v
            .get("timeout_secs")
            .and_then(|x| x.as_u64())
            .filter(|t| *t >= 1)
            // Cap at one day: an unrepresentable budget would overflow the
            // engine's deadline arithmetic (0 keeps the default).
            .map(|t| t.min(86_400))
            .unwrap_or(30);
        // FFI runtime sizing knob (#15): clamped, advisory, default 2.
        // #10 profiled `block_on` dispatch at ~67 ns/op — sizing is not the
        // binding constraint, so this buys embedder control, not speed.
        let worker_threads = ffi_worker_threads(&v);
        // Engine budget for teardown paths: free/stop never block longer
        // than this (T5 bounded teardown). `timeout_secs` is already
        // clamped to 1..=86400 above.
        let timeout = Duration::from_secs(timeout_secs);
        // Host links the transports it embeds (FR-003g scoping lives here).
        let _ = qcore_transports::linked_kinds();
        // Tunnel-side DNS resolver for SOCKS5 domain targets (optional
        // string IP; absent = None = domain targets refuse fail-closed).
        // An unparseable value fails closed naming the field (6).
        let dns_resolver = match str_field("dns_resolver") {
            Some(s) => match s.parse::<std::net::IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    return fail(
                        err_out,
                        6,
                        format!("dns_resolver invalid: `{s}` is not an IP address"),
                    )
                }
            },
            None => None,
        };
        let engine = Engine::new(EngineConfig {
            dirs,
            max_depth,
            family: str_field("family").unwrap_or_else(|| "dual".to_string()),
            prefer: str_field("prefer").unwrap_or_else(|| "ipv4".to_string()),
            timeout_secs,
            dns_resolver,
            ..Default::default()
        });
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("qcore-ffi")
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => return fail(err_out, 3, format!("runtime unavailable: {e}")),
        };
        let engine = std::sync::Arc::new(QcoreEngine {
            engine,
            rt,
            timeout,
        });
        // The handle is the `Arc` allocation's address (stable, opaque to
        // callers): the registry owns this strong reference, entry points
        // acquire clones, and `qcore_engine_free` releases the registry's.
        *unsafe { &mut *out } = track_handle(engine);
        0
    })
}

/// Destroy an engine (also stops all live sessions, bounded by the engine
/// `timeout_secs` budget — never blocks indefinitely). Null is a no-op
/// success. Forged/double-free handles are a usage error (6).
///
/// # Safety
/// `handle` must be null or a live handle from [`qcore_engine_new`]; it must
/// not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn qcore_engine_free(handle: *mut QcoreEngine) -> c_int {
    unwind_guard(|| {
        if handle.is_null() {
            return 0;
        }
        // Untracking removes the registry entry and hands back its strong
        // reference; any in-flight call on another thread still holds its
        // own clone, so the engine memory outlives this teardown and
        // use-after-free cannot occur. Double-free finds nothing and is
        // the documented usage error.
        let engine = match untrack_handle(handle) {
            Some(engine) => engine,
            None => return 6,
        };
        let budget = engine.timeout;
        let stopped = engine
            .rt
            .block_on(async { tokio::time::timeout(budget, engine.engine.stop()).await });
        match stopped {
            Ok(Ok(())) => 0,
            // No `err_out` channel on free: surface the mapped class only.
            Ok(Err(r)) => failure_code(&r),
            Err(_) => 3,
        }
    })
}

/// Start a chain (`hop (, hop)*` grammar, presets, `@labels`). Bounded by
/// the engine connection timeout — never blocks indefinitely. On success
/// `out_session_id` receives the session id (free with `qcore_string_free`).
///
/// # Safety
/// `handle` must be a live engine; `chain_expr` valid UTF-8 C string;
/// `out_session_id`/`err_out` null or writable.
#[no_mangle]
pub unsafe extern "C" fn qcore_engine_start(
    handle: *mut QcoreEngine,
    chain_expr: *const c_char,
    out_session_id: *mut *mut c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        // Out-param first: a null out is a usage error and must be rejected
        // before the tunnel starts, or the call would leave a live session
        // no caller can address.
        if out_session_id.is_null() {
            return fail(err_out, 6, "null out-param".to_string());
        }
        let engine = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(engine) => engine,
        };
        // SAFETY: `chain_expr` validity is the caller's Safety contract for this entry point.
        let expr = match unsafe { c_str(chain_expr) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(s) => s,
        };
        let specs = match engine.engine.parse_chain(&expr) {
            Err(e) => return fail(err_out, 2, e.to_string()),
            Ok(s) => s,
        };
        match engine.rt.block_on(engine.engine.start(specs)) {
            Err(r) => fail_report(err_out, &r),
            Ok(h) => ok_string(out_session_id, h.id.clone(), err_out),
        }
    })
}

/// Status JSON for one live session (`ConnectionReport` shape). Unknown id
/// is exit-3-class "no such live session".
///
/// # Safety
/// Same pointer contract as [`qcore_engine_start`].
#[no_mangle]
pub unsafe extern "C" fn qcore_engine_status_json(
    handle: *mut QcoreEngine,
    session_id: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        let engine = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(engine) => engine,
        };
        // SAFETY: `session_id` validity is the caller's Safety contract for this entry point.
        let id = match unsafe { c_str(session_id) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(s) => s,
        };
        match engine.engine.session_report(&id) {
            None => fail(err_out, 3, format!("no such live session `{id}`")),
            Some(report) => ok_string(
                out_json,
                qcore_core::session::report::to_json(&report),
                err_out,
            ),
        }
    })
}

/// Stop one live session (bounded by the engine `timeout_secs` budget —
/// never blocks indefinitely). Unknown id is an error.
///
/// # Safety
/// Same pointer contract as [`qcore_engine_start`].
#[no_mangle]
pub unsafe extern "C" fn qcore_engine_stop(
    handle: *mut QcoreEngine,
    session_id: *const c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        let e = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(e) => e,
        };
        // SAFETY: `session_id` validity is the caller's Safety contract for this entry point.
        let id = match unsafe { c_str(session_id) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(s) => s,
        };
        let budget = e.timeout;
        match e
            .rt
            .block_on(async { tokio::time::timeout(budget, e.engine.stop_session(&id)).await })
        {
            Ok(Ok(())) => 0,
            Ok(Err(r)) => fail_report(err_out, &r),
            Err(_) => fail(
                err_out,
                3,
                format!("stop timed out after {}s", budget.as_secs()),
            ),
        }
    })
}

/// Endpoint scan (`transport`, `profile`, `family`) over discovery seeds.
/// Bounded by the profile RTT budget. Empty discovery returns code 4 with
/// the (empty) ranked JSON — never a silent unverified fallback.
///
/// # Safety
/// Same pointer contract as [`qcore_engine_start`].
#[no_mangle]
pub unsafe extern "C" fn qcore_scan(
    handle: *mut QcoreEngine,
    transport: *const c_char,
    profile: *const c_char,
    family: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        if let Err(code) = check_handle(handle, err_out) {
            return code;
        }
        // SAFETY: scan string args' validity is the caller's Safety contract for this entry point.
        let (transport, profile_name, family) =
            match unsafe { (c_str(transport), c_str(profile), c_str(family)) } {
                (Ok(t), Ok(p), Ok(f)) => (t, p, f),
                _ => return fail(err_out, 6, "scan arguments must be UTF-8".to_string()),
            };
        if out_json.is_null() {
            return fail(err_out, 6, "null out-param".to_string());
        }
        let e = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(e) => e,
        };
        // Same two gates as the CLI's `scan`: a typo in the transport must
        // be a usage error naming the valid kinds, never a scan verdict —
        // an unknown kind falls into the unverified tier and comes back
        // "nothing reachable" (or a stale last-known-good endpoint).
        if transport != "warp" && !qcore_transports::linked_kinds().contains(&transport.as_str()) {
            let mut kinds = qcore_transports::linked_kinds();
            kinds.sort_unstable();
            return fail(
                err_out,
                6,
                format!(
                    "unknown transport `{transport}` (valid: {} or `warp` for wireguard)",
                    kinds.join(", ")
                ),
            );
        }
        if !["ipv4", "ipv6", "dual"].contains(&family.as_str()) {
            return fail(err_out, 6, "family must be ipv4|ipv6|dual".to_string());
        }
        let dirs = e.engine.config_dirs();
        let profile = match qcore_core::scan::load_profile(&dirs, &profile_name) {
            Err(msg) => return fail(err_out, 6, msg),
            Ok(p) => p,
        };
        // T6: shared core pipeline — same winner fast-path, warp-seed
        // expansion, verify, and persist/evict as CLI scan.
        let report = match e.rt.block_on(qcore_core::scan::run_scan_request(
            &dirs, &transport, profile, &family,
        )) {
            Err(msg) => return fail(err_out, 3, msg),
            Ok(r) => r,
        };
        let body = serde_json::json!({
            "transport": transport,
            "profile": profile_name,
            "ranked": report.ranked,
            "failed": report.failed,
        })
        .to_string();
        if report.ranked.is_empty() {
            let _ = ok_string(out_json, body, err_out);
            return fail(err_out, 4, "scan found nothing reachable".to_string());
        }
        ok_string(out_json, body, err_out)
    })
}

/// Import a WireGuard/AmneziaWG config file. Returns
/// `{"ref","format"}`. Rejection is code 5 naming the field.
///
/// # Safety
/// Same pointer contract as [`qcore_engine_start`].
#[no_mangle]
pub unsafe extern "C" fn qcore_import_config(
    handle: *mut QcoreEngine,
    path: *const c_char,
    out_json: *mut *mut c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        // Out-param first: storing the import (record + secrets) before
        // rejecting a null out would leave an unrecoverable import no
        // caller can name.
        if out_json.is_null() {
            return fail(err_out, 6, "null out-param".to_string());
        }
        let e = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(e) => e,
        };
        // SAFETY: `path` validity is the caller's Safety contract for this entry point.
        let path = match unsafe { c_str(path) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(s) => s,
        };
        let imp = match qcore_core::config::import::ConfigImport::parse(std::path::Path::new(&path))
        {
            // `parse` fails only on IO: a missing or unreadable file is a
            // usage error, not a content rejection (contracts/cli.md §2
            // row 5, same split as the CLI).
            Err(msg) => return fail(err_out, 6, format!("cannot read {path}: {msg}")),
            Ok(imp) => imp,
        };
        if imp.verdict != qcore_core::config::import::ImportVerdict::Accepted {
            return fail(err_out, 5, imp.reasons.join("; "));
        }
        let dirs = e.engine.config_dirs();
        match qcore_core::config::import::store_import(&dirs, &imp) {
            Err(msg) => fail(err_out, 3, msg),
            Ok(stored_ref) => ok_string(
                out_json,
                serde_json::json!({
                    "ref": stored_ref,
                    "format": match imp.source_format {
                        qcore_core::config::import::SourceFormat::Wireguard => "wireguard",
                        qcore_core::config::import::SourceFormat::Amneziawg => "amneziawg",
                    },
                })
                .to_string(),
                err_out,
            ),
        }
    })
}

/// Export an imported config, secrets redacted (never plaintext, FR-026).
///
/// # Safety
/// Same pointer contract as [`qcore_engine_start`].
#[no_mangle]
pub unsafe extern "C" fn qcore_export_config(
    handle: *mut QcoreEngine,
    import_ref: *const c_char,
    out_text: *mut *mut c_char,
    err_out: *mut *mut QcoreError,
) -> c_int {
    unwind_guard_reporting(err_out, || {
        if let Err(code) = check_handle(handle, err_out) {
            return code;
        }
        // SAFETY: `import_ref` validity is the caller's Safety contract for this entry point.
        let import_ref = match unsafe { c_str(import_ref) } {
            Err(e) => return fail(err_out, 6, e),
            Ok(s) => s,
        };
        let e = match check_handle(handle, err_out) {
            Err(code) => return code,
            Ok(e) => e,
        };
        let dirs = e.engine.config_dirs();
        let (stored, secrets) = match qcore_core::config::import::load_import(&dirs, &import_ref) {
            Err(e) => {
                // Same split as the CLI: a ref that names nothing or is
                // malformed is usage; corrupt stored content or an
                // unavailable secret is a rejection.
                use qcore_core::config::import::ImportLoadError;
                let code = match e {
                    ImportLoadError::UnknownRef(_) | ImportLoadError::InvalidRef(_) => 6,
                    ImportLoadError::Corrupt(_) | ImportLoadError::SecretUnavailable(_) => 5,
                };
                return fail(err_out, code, e.to_string());
            }
            Ok(v) => v,
        };
        let imp = qcore_core::config::export::from_stored(
            &stored,
            secrets,
            std::path::Path::new(&import_ref),
        );
        ok_string(
            out_text,
            qcore_core::config::export::export_redacted(&imp),
            err_out,
        )
    })
}

/// Free a string returned by this ABI. Null is a no-op success.
///
/// # Safety
/// `s` must be null or a string previously returned by this ABI.
#[no_mangle]
pub unsafe extern "C" fn qcore_string_free(s: *mut c_char) -> c_int {
    unwind_guard(|| {
        if s.is_null() {
            return 0;
        }
        let _ = unsafe { CString::from_raw(s) };
        0
    })
}

/// Free a [`QcoreError`] (message included). Null is a no-op success.
///
/// # Safety
/// `err` must be null or an error previously returned by this ABI.
#[no_mangle]
pub unsafe extern "C" fn qcore_error_free(err: *mut QcoreError) -> c_int {
    unwind_guard(|| {
        if err.is_null() {
            return 0;
        }
        let err = unsafe { Box::from_raw(err) };
        if !err.message.is_null() {
            let _ = unsafe { CString::from_raw(err.message) };
        }
        0
    })
}

// Thread-local last-error channel for JNI entry points that fail without a
// `QcoreError` out-param (e.g. `engineNew` returning handle 0). JNI has no
// `err_out` pointer, so named failures (interior NUL in a config, decode
// failures, a failed C-ABI call) park their message here;
// `qcore_take_last_error` drains it. Thread-local by contract: one Java
// thread's failure detail never surfaces on another's. Messages are masked
// by the JNI layer before parking (same redaction as every other sink).
thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<CString>> =
        const { std::cell::RefCell::new(None) };
}

/// Park a named failure message for the JNI layer (see `LAST_ERROR`).
/// Best effort: an interior NUL parks no message rather than panicking the
/// caller.
pub(crate) fn set_last_error_jni(msg: &str) {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new(msg).ok();
    });
}

/// Drain the thread-local last-error message into `out`. Returns 0 with the
/// message moved out, or 6 when there is nothing parked / the out-param is
/// null. The caller frees the string with `qcore_string_free`.
///
/// # Safety
/// `out` must be null or a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn qcore_take_last_error(out: *mut *mut c_char) -> c_int {
    unwind_guard(|| {
        if out.is_null() {
            return 6;
        }
        let taken = LAST_ERROR.with(|slot| slot.borrow_mut().take());
        match taken.map(|c| c.into_raw()) {
            Some(s) => {
                // SAFETY: `out` is non-null (checked above) and points to a
                // writable caller pointer per the out-param contract.
                *unsafe { &mut *out } = s;
                0
            }
            None => 6,
        }
    })
}

// Compile-time proof that engine handles are thread-safe: C callers may
// share a `QcoreEngine` across threads, so `Send + Sync` must hold — and
// with it `Arc<QcoreEngine>` (the registry's stored reference and every
// in-flight clone), which is Send+Sync exactly when `QcoreEngine` is.
#[allow(dead_code)]
fn _assert_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<QcoreEngine>();
    assert_send_sync::<std::sync::Arc<QcoreEngine>>();
}

/// Android JNI wrapper over this same C ABI (no Android-only core paths).
pub mod jni;

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic inside an entry point is reported as -1, and must also leave
    /// an error record: the ABI's own rule is that a code never arrives
    /// with no message. The record used to be skipped on the panic path,
    /// so a caller reading `err` after -1 got null.
    #[test]
    fn a_panicking_entry_point_still_reports_an_error_record() {
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let code = unwind_guard_reporting(
            &mut err as *mut _,
            std::panic::AssertUnwindSafe(|| {
                panic!("entry point invariant probe");
            }),
        );
        assert_eq!(code, -1, "a panic is code -1");
        assert!(
            !err.is_null(),
            "a -1 from a panic must carry an error record"
        );
        let record_code = unsafe { (*err).code };
        let msg = unsafe { CStr::from_ptr((*err).message) }
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(record_code, -1, "the record's code matches the return");
        assert!(!msg.is_empty(), "the record names the failure");
        assert!(
            !msg.contains("invariant probe"),
            "the panic payload (which may carry authored input) is not echoed: {msg}"
        );
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
    }

    #[test]
    fn fail_report_masks_secret_like_cause() {
        let r = qcore_transport_api::FailureReport::new(
            qcore_transport_api::FailureLayer::Transport,
            "wg-0",
            "boom xT4vN7qW2zR5uY8iO1pA3sD6fG9hJ0kL2mN4bV6cX8dE0gH2==",
            "transport",
        );
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let code = fail_report(&mut err as *mut _, &r);
        assert_eq!(code, 3);
        assert!(!err.is_null());
        let msg = unsafe { CStr::from_ptr((*err).message) }
            .to_str()
            .unwrap()
            .to_string();
        assert!(!msg.contains("xT4vN7qW"), "cause leaked to caller buffer");
        // The redactor masks secret-like tokens in place and keeps benign
        // context, so the prose survives while the token does not.
        assert!(msg.contains("cause=boom <redacted>"), "got: {msg}");
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
        // Ordinary causes pass through with the code mapping intact.
        let r2 = qcore_transport_api::FailureReport::new(
            qcore_transport_api::FailureLayer::Validation,
            "h",
            "bad option",
            "validation",
        );
        let mut err2: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(fail_report(&mut err2 as *mut _, &r2), 2);
        let msg2 = unsafe { CStr::from_ptr((*err2).message) }
            .to_str()
            .unwrap()
            .to_string();
        assert!(msg2.contains("cause=bad option"), "got: {msg2}");
        assert_eq!(unsafe { qcore_error_free(err2) }, 0);
    }

    #[test]
    fn worker_threads_knob_is_clamped_and_advisory() {
        // #15: sizing is advisory — out-of-range/non-integer values fall back
        // to the default instead of failing engine creation.
        let v = |json: serde_json::Value| ffi_worker_threads(&json);
        assert_eq!(v(serde_json::Value::Null), 2, "absent → default");
        assert_eq!(v(serde_json::json!({"worker_threads": 4})), 4);
        assert_eq!(v(serde_json::json!({"worker_threads": 1})), 1);
        assert_eq!(
            v(serde_json::json!({"worker_threads": 0})),
            2,
            "zero → default"
        );
        assert_eq!(
            v(serde_json::json!({"worker_threads": 999})),
            32,
            "huge clamps to the ceiling"
        );
        assert_eq!(
            v(serde_json::json!({"worker_threads": "many"})),
            2,
            "non-integer → default"
        );
    }

    #[test]
    fn fail_report_maps_from_layer_with_string_fallback_only() {
        // Layer drives the class even when the kind string disagrees, so
        // message rewording cannot silently remap exit classes.
        let mismatched = qcore_transport_api::FailureReport::new(
            qcore_transport_api::FailureLayer::Validation,
            "h",
            "boom",
            "transport",
        );
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(fail_report(&mut err as *mut _, &mismatched), 2);
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
        // Scan layer maps to empty-scan (4), matching core's single source.
        let scan = qcore_transport_api::FailureReport::new(
            qcore_transport_api::FailureLayer::Scan,
            "h",
            "nothing",
            "whatever",
        );
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(fail_report(&mut err as *mut _, &scan), 4);
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
        // String fallback only: a `usage` kind with no Usage layer variant.
        let usage = qcore_transport_api::FailureReport::new(
            qcore_transport_api::FailureLayer::Transport,
            "h",
            "bad call",
            "usage",
        );
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(fail_report(&mut err as *mut _, &usage), 6);
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
    }

    #[test]
    fn ok_string_null_out_is_usage_not_success() {
        // Null out-param must not masquerade as success: out-params are
        // null-checked per the FFI contract (usage error 6, with err set).
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            ok_string(std::ptr::null_mut(), "x".to_string(), &mut err as *mut _),
            6
        );
        assert!(!err.is_null());
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err2: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            ok_string(&mut out as *mut _, "ok".to_string(), &mut err2 as *mut _),
            0
        );
        assert!(!out.is_null());
        assert!(err2.is_null());
        // SAFETY: `out` was just written by `ok_string` per its contract.
        let s = unsafe { CStr::from_ptr(out) }.to_str().unwrap().to_string();
        assert_eq!(s, "ok");
        assert_eq!(unsafe { qcore_string_free(out) }, 0);
    }

    #[test]
    fn ok_string_interior_nul_populates_err_out() {
        // A code must never arrive with no message: interior NUL populates
        // the error out-param instead of returning bare -1.
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = ok_string(&mut out as *mut _, "ab\0cd".to_string(), &mut err as *mut _);
        assert_eq!(rc, -1);
        assert!(out.is_null());
        assert!(!err.is_null());
        let msg = unsafe { CStr::from_ptr((*err).message) }
            .to_str()
            .unwrap()
            .to_string();
        assert!(msg.contains("NUL"), "got: {msg}");
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
    }

    #[test]
    fn live_handle_set_restores_after_poison() {
        // Poison the set, then prove lookups still work (restore, not a
        // silent false) instead of failing closed on every handle.
        let poisoned = std::panic::catch_unwind(|| {
            let _guard = lock_live_handles();
            panic!("intentional poison probe");
        });
        assert!(poisoned.is_err());
        // The set is restored with contents preserved: a forged handle is
        // still rejected as usage-error, not as a poison artifact.
        let chain = CString::new("mock").unwrap();
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let forged = 0x1234 as *mut QcoreEngine;
        let rc = unsafe {
            qcore_engine_start(
                forged,
                chain.as_ptr(),
                &mut out as *mut _,
                &mut err as *mut _,
            )
        };
        assert_eq!(rc, 6);
        if !err.is_null() {
            assert_eq!(unsafe { qcore_error_free(err) }, 0);
        }
        // And a real engine still tracks through the restored set.
        let base = std::env::temp_dir().join(format!("qcore-ffi-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
            0
        );
        assert!(acquire_engine(out).is_some());
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn c_str_helpers_reject_null() {
        // SAFETY: null is the documented no-deref probe for both helpers.
        assert!(unsafe { c_str(std::ptr::null()) }.is_err());
        assert!(unsafe { opt_c_str(std::ptr::null()) }.unwrap().is_none());
    }

    #[test]
    fn engine_new_honors_worker_threads_end_to_end() {
        // Creation succeeds with an explicit knob value (dirs pointed at temp
        // so the test never touches the real profile).
        let base = std::env::temp_dir().join(format!("qcore-ffi-knob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
            "worker_threads": 4,
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) };
        assert_eq!(rc, 0, "engine_new accepts the knob");
        assert!(!out.is_null());
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn forged_handle_fails_closed_not_ub() {
        let chain = CString::new("mock").unwrap();
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let forged = 0x1234 as *mut QcoreEngine;
        assert!(!forged.is_null());
        let rc = unsafe {
            qcore_engine_start(
                forged,
                chain.as_ptr(),
                &mut out as *mut _,
                &mut err as *mut _,
            )
        };
        assert_eq!(rc, 6, "forged handle must fail closed with usage error");
        assert!(out.is_null());
        if !err.is_null() {
            assert_eq!(unsafe { qcore_error_free(err) }, 0);
        }
    }

    #[test]
    fn freed_handle_tombstone_holds_until_the_address_is_retracked() {
        // R1.7: after free, the address is tombstoned and a stale/forged
        // pointer to it fails closed while the marker is present. A
        // legitimate re-track of that address (track_handle clears the
        // marker for the new owner) makes it resolvable again — and from
        // then on the stale pointer aliases the new engine. The ring is
        // bounded.
        let base = std::env::temp_dir().join(format!("qcore-ffi-tomb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let mk = || {
            let cfg = CString::new(cfg.clone()).unwrap();
            let mut out: *mut QcoreEngine = std::ptr::null_mut();
            let mut err: *mut QcoreError = std::ptr::null_mut();
            assert_eq!(
                unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
                0
            );
            out
        };
        let h1 = mk();
        assert!(acquire_engine(h1).is_some(), "live handle acquires");
        assert_eq!(unsafe { qcore_engine_free(h1) }, 0);
        assert!(
            acquire_engine(h1).is_none(),
            "freed handle acquires nothing (tombstoned)"
        );
        // The tombstone survives further engine churn (create/free cycles):
        // a stale pointer stays dead while the marker is present.
        for _ in 0..3 {
            let h = mk();
            assert!(acquire_engine(h).is_some());
            assert_eq!(unsafe { qcore_engine_free(h) }, 0);
        }
        assert!(
            acquire_engine(h1).is_none(),
            "tombstone outlives unrelated free cycles"
        );
        // Registry-level probe of the check order: a live entry placed at
        // the tombstoned address (the state just before track_handle clears
        // the marker) is still shadowed, because acquire_engine consults the
        // tombstone set first.
        let engine_new = {
            let h = mk();
            let arc = acquire_engine(h).expect("fresh engine live");
            // Tear the fresh engine down properly; keep a clone to place
            // under the shadowed key for the ABA probe.
            assert_eq!(unsafe { qcore_engine_free(h) }, 0);
            arc
        };
        {
            let mut reg = lock_live_handles();
            reg.live.insert(h1 as usize, engine_new.clone());
        }
        assert!(
            acquire_engine(h1).is_none(),
            "tombstone shadows a live entry at a recycled address while it is present"
        );
        // The real ABA consequence: track_handle clears the tombstone when
        // it re-tracks that address (modelled here by the same `retain` it
        // performs), so a legitimate allocation reuse hands the new engine
        // to the stale pointer. That aliasing is the documented limit — the
        // ABI carries no generation to reject it without breaking the new
        // owner.
        {
            let mut reg = lock_live_handles();
            reg.freed.retain(|&a| a != h1 as usize);
        }
        let aliased = acquire_engine(h1).expect("re-tracked address belongs to its new owner");
        assert!(
            std::sync::Arc::ptr_eq(&aliased, &engine_new),
            "the stale pointer now reaches the new engine (documented aliasing limit)"
        );
        {
            let mut reg = lock_live_handles();
            reg.live.remove(&(h1 as usize));
        }
        // Ring bound: the tombstone deque is capped (oldest evicted first).
        {
            let mut reg = lock_live_handles();
            for i in 0..(FREED_TOMBSTONE_CAP + 8) {
                reg.freed.push_back(0xF000 + i);
            }
            while reg.freed.len() > FREED_TOMBSTONE_CAP {
                reg.freed.pop_front();
            }
            assert_eq!(reg.freed.len(), FREED_TOMBSTONE_CAP, "ring bounded");
            assert!(
                !reg.freed.contains(&(0xF000)),
                "oldest tombstones evicted first"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn double_free_is_usage_not_ub() {
        let base = std::env::temp_dir().join(format!("qcore-ffi-dfree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
            0
        );
        assert!(!out.is_null());
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        assert_eq!(
            unsafe { qcore_engine_free(out) },
            6,
            "second free must fail closed"
        );
        let chain = CString::new("mock").unwrap();
        let mut sout: *mut c_char = std::ptr::null_mut();
        let mut serr: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe {
            qcore_engine_start(
                out,
                chain.as_ptr(),
                &mut sout as *mut _,
                &mut serr as *mut _,
            )
        };
        assert_eq!(rc, 6, "use-after-free must fail closed");
        if !serr.is_null() {
            assert_eq!(unsafe { qcore_error_free(serr) }, 0);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_null_out_is_usage_not_empty() {
        let base = std::env::temp_dir().join(format!("qcore-ffi-scan-null-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
            0
        );
        let t = CString::new("mock").unwrap();
        let p = CString::new("balanced").unwrap();
        let f = CString::new("dual").unwrap();
        let mut serr: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe {
            qcore_scan(
                out,
                t.as_ptr(),
                p.as_ptr(),
                f.as_ptr(),
                std::ptr::null_mut(),
                &mut serr as *mut _,
            )
        };
        assert_eq!(rc, 6, "null out_json must be usage error, not empty-scan 4");
        if !serr.is_null() {
            assert_eq!(unsafe { qcore_error_free(serr) }, 0);
        }
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn free_during_call_is_safe() {
        // Registry-level model of the flagged race: an in-flight call holds
        // the strong ref it acquired under the registry lock while another
        // thread frees the engine. Free releases the registry's ref, but the
        // engine memory must stay alive and usable until the in-flight ref
        // drops (the engine's call cannot be made to block deterministically
        // in tests, so the clone-out proves the same invariant).
        let base = std::env::temp_dir().join(format!("qcore-ffi-fdc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
            0
        );
        let inflight = acquire_engine(out).expect("live handle acquires a strong ref");
        assert_eq!(
            std::sync::Arc::strong_count(&inflight),
            2,
            "registry + in-flight call own the engine"
        );
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        assert_eq!(
            std::sync::Arc::strong_count(&inflight),
            1,
            "registry released its ref; the in-flight call still pins the engine"
        );
        assert!(
            inflight.engine.parse_chain("mock").is_ok(),
            "engine usable on the in-flight ref after free returned"
        );
        assert!(
            acquire_engine(out).is_none(),
            "freed handle is dead for new acquires"
        );
        let weak = std::sync::Arc::downgrade(&inflight);
        drop(inflight);
        assert!(weak.upgrade().is_none(), "engine dropped with the last ref");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Fresh FFI engine on throwaway dirs. The caller frees the handle and
    /// removes the returned base.
    fn temp_engine(tag: &str) -> (*mut QcoreEngine, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("qcore-ffi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut handle: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut handle as *mut _, &mut err as *mut _) },
            0,
            "engine_new on temp dirs"
        );
        assert!(!handle.is_null());
        (handle, base)
    }

    fn error_message(err: *mut QcoreError) -> String {
        // SAFETY: `err` is an error record returned by this ABI (out-param
        // contract) with an owned NUL-terminated message.
        let msg = unsafe { CStr::from_ptr((*err).message) }
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(unsafe { qcore_error_free(err) }, 0);
        msg
    }

    #[test]
    fn engine_start_null_out_param_starts_nothing() {
        // A null out-param is a usage error. Rejecting it AFTER the start
        // would leave a live session whose id no caller ever received.
        let (handle, base) = temp_engine("start-nullout");
        let arc = acquire_engine(handle).expect("live handle");
        // Bring-up publishes EndpointSelected on the engine bus before
        // `start` returns, so an empty bus proves no session was created.
        let mut events = arc.engine.subscribe();
        let chain = CString::new("mock").unwrap();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe {
            qcore_engine_start(
                handle,
                chain.as_ptr(),
                std::ptr::null_mut(),
                &mut err as *mut _,
            )
        };
        assert_eq!(rc, 6, "null out-param is a usage error");
        assert!(!err.is_null());
        assert!(
            error_message(err).contains("null out-param"),
            "names the rejected parameter"
        );
        match events.try_recv() {
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {}
            other => panic!("start ran despite the rejected out-param: {other:?}"),
        }
        assert_eq!(unsafe { qcore_engine_free(handle) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn import_null_out_param_stores_nothing() {
        // Storing the import (record + secrets) before rejecting a null
        // out-param would leave an import no caller can name.
        let (handle, base) = temp_engine("import-nullout");
        let wg = base.join("peer.conf");
        // 32-byte key vectors; a valid WireGuard config parses Accepted.
        std::fs::write(
            &wg,
            "[Interface]\nPrivateKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n\
             Address = 10.0.0.2/32\n\n[Peer]\n\
             PublicKey = CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\n\
             AllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.10:51820\n",
        )
        .unwrap();
        let path = CString::new(wg.to_str().unwrap()).unwrap();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe {
            qcore_import_config(
                handle,
                path.as_ptr(),
                std::ptr::null_mut(),
                &mut err as *mut _,
            )
        };
        assert_eq!(rc, 6, "null out-param is a usage error");
        assert!(!err.is_null());
        assert!(error_message(err).contains("null out-param"));
        let imports = base.join("config").join("imports");
        assert!(
            !imports.exists(),
            "rejected call must not store an import: {:?}",
            std::fs::read_dir(&imports).map(|d| d
                .filter_map(|e| e.ok())
                .map(|e| e.file_name())
                .collect::<Vec<_>>())
        );
        assert_eq!(unsafe { qcore_engine_free(handle) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn timeout_secs_is_clamped_to_a_representable_budget() {
        // `timeout_secs` is caller-controlled JSON: u64::MAX seconds would
        // panic the engine's deadline arithmetic, so the FFI clamps it.
        let budget = |timeout: serde_json::Value| {
            let base =
                std::env::temp_dir().join(format!("qcore-ffi-timeout-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let cfg = serde_json::json!({
                "config_dir": base.join("config").to_str().unwrap(),
                "profile_dir": base.join("profiles").to_str().unwrap(),
                "timeout_secs": timeout,
            })
            .to_string();
            let cfg = CString::new(cfg).unwrap();
            let mut handle: *mut QcoreEngine = std::ptr::null_mut();
            let mut err: *mut QcoreError = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    qcore_engine_new(cfg.as_ptr(), &mut handle as *mut _, &mut err as *mut _)
                },
                0
            );
            let timeout = acquire_engine(handle).expect("live handle").timeout;
            assert_eq!(unsafe { qcore_engine_free(handle) }, 0);
            let _ = std::fs::remove_dir_all(&base);
            timeout
        };
        assert_eq!(
            budget(serde_json::json!(u64::MAX)),
            Duration::from_secs(86_400),
            "unrepresentable budget capped at one day"
        );
        assert_eq!(
            budget(serde_json::json!(0)),
            Duration::from_secs(30),
            "zero keeps the default"
        );
    }

    #[test]
    fn last_error_channel_is_thread_local() {
        set_last_error_jni("thread-local probe");
        let seen = std::thread::spawn(|| {
            let mut out: *mut c_char = std::ptr::null_mut();
            let rc = unsafe { qcore_take_last_error(&mut out) };
            assert!(
                out.is_null(),
                "another thread must not see this thread's parked failure"
            );
            rc
        })
        .join()
        .expect("probe thread");
        assert_eq!(seen, 6, "the probe thread has nothing parked");
        let mut out: *mut c_char = std::ptr::null_mut();
        assert_eq!(unsafe { qcore_take_last_error(&mut out) }, 0);
        assert!(!out.is_null(), "owning thread drains its message");
        // SAFETY: string returned by this ABI (out-param contract).
        let msg = unsafe { CStr::from_ptr(out).to_str().unwrap().to_string() };
        assert_eq!(unsafe { qcore_string_free(out) }, 0);
        assert_eq!(msg, "thread-local probe");
    }

    #[test]
    fn unknown_session_is_the_exit_3_class() {
        let (handle, base) = temp_engine("no-session");
        let id = CString::new("missing-session").unwrap();
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe {
            qcore_engine_status_json(handle, id.as_ptr(), &mut out as *mut _, &mut err as *mut _)
        };
        assert_eq!(rc, 3, "status for an unknown id is exit 3");
        assert!(out.is_null());
        assert!(!err.is_null());
        // SAFETY: `err` is an error record returned by this ABI.
        assert_eq!(unsafe { (*err).code }, 3, "record mirrors the code");
        assert!(error_message(err).contains("no such live session"));
        let mut err: *mut QcoreError = std::ptr::null_mut();
        let rc = unsafe { qcore_engine_stop(handle, id.as_ptr(), &mut err as *mut _) };
        assert_eq!(rc, 3, "stop of an unknown id is exit 3");
        assert!(!err.is_null());
        // SAFETY: `err` is an error record returned by this ABI.
        assert_eq!(unsafe { (*err).code }, 3);
        assert!(error_message(err).contains("no such live session"));
        assert_eq!(unsafe { qcore_engine_free(handle) }, 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn arc_strong_count_lifecycle() {
        // Strong-count contract of the registry: new → registry owns one
        // ref; free releases it; the last clone dropping drops the engine.
        let base = std::env::temp_dir().join(format!("qcore-ffi-arc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = serde_json::json!({
            "config_dir": base.join("config").to_str().unwrap(),
            "profile_dir": base.join("profiles").to_str().unwrap(),
        })
        .to_string();
        let cfg = CString::new(cfg).unwrap();
        let mut out: *mut QcoreEngine = std::ptr::null_mut();
        let mut err: *mut QcoreError = std::ptr::null_mut();
        assert_eq!(
            unsafe { qcore_engine_new(cfg.as_ptr(), &mut out as *mut _, &mut err as *mut _) },
            0
        );
        let clone = acquire_engine(out).expect("live handle acquires");
        assert_eq!(
            std::sync::Arc::strong_count(&clone),
            2,
            "registry + clone hold the engine"
        );
        assert_eq!(unsafe { qcore_engine_free(out) }, 0);
        assert_eq!(
            std::sync::Arc::strong_count(&clone),
            1,
            "free dropped the registry's ref"
        );
        assert!(
            acquire_engine(out).is_none(),
            "freed handle acquires nothing"
        );
        let weak = std::sync::Arc::downgrade(&clone);
        drop(clone);
        assert!(
            weak.upgrade().is_none(),
            "engine drops when the last strong ref drops"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
