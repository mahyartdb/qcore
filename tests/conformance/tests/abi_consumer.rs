//! ABI consumer test with the Rust harness (T081, SC-002b).
//!
//! A second host personality — alongside `embed-host` (Rust API) — that
//! starts a session, reads its state, and stops it through the *documented
//! C ABI only* (`qcore_*` symbols, `QcoreEngine`/`QcoreError` as opaque
//! pointers, JSON documents), with no access to engine internals.
//! Runs offline against the mock transport.

use qcore_ffi::{QcoreEngine, QcoreError};
use std::ffi::{c_char, CStr, CString};
use std::ptr;

fn take_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "ABI returned null string on success");
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("ABI strings are UTF-8")
        .to_string();
    assert_eq!(unsafe { qcore_ffi::qcore_string_free(ptr) }, 0);
    s
}

/// Release an error record, clearing the caller's slot. Returns
/// `(code, message)`; asserts the ABI's invariant that a failure always
/// carries a record whose code matches the return value and a non-empty
/// message. The slot is nulled on return: a later call that succeeds
/// writes nothing, and a stale pointer left there would be a
/// use-after-free for whoever reads it next.
fn take_error(err: &mut *mut QcoreError, what: &str) -> (i32, String) {
    assert!(
        !err.is_null(),
        "a failure code must carry an error record: {what}"
    );
    // SAFETY: `err` is non-null (checked above) and was produced by the
    // ABI. The message is only READ here: `qcore_error_free` owns it and
    // releases it with the record (freeing it separately is a double free).
    let (code, message) = unsafe {
        let record = &**err;
        (
            record.code,
            CStr::from_ptr(record.message)
                .to_string_lossy()
                .into_owned(),
        )
    };
    assert_eq!(
        unsafe { qcore_ffi::qcore_error_free(*err) },
        0,
        "error records free cleanly: {what}"
    );
    *err = ptr::null_mut();
    assert!(!message.is_empty(), "a failure must name its cause: {what}");
    (code, message)
}

/// `qcore_scan` must validate its inputs exactly like the CLI's `scan`
/// (`cmd::scan::validate_transport`, the `ipv4|ipv6|dual` family gate):
/// both answer a caller mistake with usage code 6. Without the check an
/// unknown transport falls into the core's unverified tier, which reports
/// the last-known-good endpoint as a ranked `passed` candidate — a
/// network verdict for what is a typo.
#[test]
fn c_abi_scan_rejects_unknown_transport_and_bad_family_as_usage() {
    let cfg = config_json();
    let mut engine: *mut QcoreEngine = ptr::null_mut();
    let mut err: *mut QcoreError = ptr::null_mut();
    assert_eq!(
        unsafe { qcore_ffi::qcore_engine_new(cfg.as_ptr(), &mut engine, &mut err) },
        0,
        "engine_new"
    );

    let typo = CString::new("warrp").unwrap();
    let profile = CString::new("balanced").unwrap();
    let family = CString::new("dual").unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code = unsafe {
        qcore_ffi::qcore_scan(
            engine,
            typo.as_ptr(),
            profile.as_ptr(),
            family.as_ptr(),
            &mut out,
            &mut err,
        )
    };
    assert_ne!(code, 0, "an unknown transport must be rejected");
    let (record_code, msg) = take_error(&mut err, "unknown transport");
    assert_eq!(code, 6, "an unknown transport is a usage error: {msg}");
    assert_eq!(
        record_code, code,
        "the record's code matches the return value"
    );
    assert!(
        msg.starts_with("unknown transport `warrp`"),
        "the error names the mistake and the valid kinds: {msg}"
    );
    assert!(out.is_null(), "a rejected scan returns no document");

    let transport = CString::new("mock").unwrap();
    let bad_family = CString::new("ipx").unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code = unsafe {
        qcore_ffi::qcore_scan(
            engine,
            transport.as_ptr(),
            profile.as_ptr(),
            bad_family.as_ptr(),
            &mut out,
            &mut err,
        )
    };
    assert_ne!(code, 0, "an invalid family must be rejected");
    let (record_code, msg) = take_error(&mut err, "invalid family");
    assert_eq!(code, 6, "an invalid family is a usage error: {msg}");
    assert_eq!(
        record_code, code,
        "the record's code matches the return value"
    );
    assert!(out.is_null(), "a rejected scan returns no document");

    assert_eq!(unsafe { qcore_ffi::qcore_engine_free(engine) }, 0);
}

/// The C ABI answers caller mistakes with the same codes as the CLI
/// (contracts/cli.md §2 row 5): an import target that cannot be read, or
/// an export ref that names no stored import, is usage (6). A content
/// rejection stays 5. Both used to be flattened to 5, so an embedder
/// could not tell "I passed the wrong path" from "that config is invalid".
#[test]
fn c_abi_import_and_export_report_caller_mistakes_as_usage() {
    let dir = tests_conformance::testutil::unique_dir("qcore-abi-import-export");
    let _ = std::fs::remove_dir_all(&dir);
    let config_dir = dir.join("config");
    let cfg = CString::new(
        serde_json::json!({
            "config_dir": config_dir.to_str().unwrap(),
            "profile_dir": dir.join("profiles").to_str().unwrap(),
            "family": "dual",
            "timeout_secs": 30,
        })
        .to_string(),
    )
    .unwrap();
    let mut engine: *mut QcoreEngine = ptr::null_mut();
    let mut err: *mut QcoreError = ptr::null_mut();
    assert_eq!(
        unsafe { qcore_ffi::qcore_engine_new(cfg.as_ptr(), &mut engine, &mut err) },
        0,
        "engine_new"
    );

    // Import: the target file does not exist.
    let missing = CString::new(
        std::env::temp_dir()
            .join("qcore-abi-no-such-import.conf")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code =
        unsafe { qcore_ffi::qcore_import_config(engine, missing.as_ptr(), &mut out, &mut err) };
    let (record_code, msg) = take_error(&mut err, "import of a missing file");
    assert_eq!(code, 6, "an unreadable import target is usage: {msg}");
    assert_eq!(
        record_code, code,
        "the record's code matches the return value"
    );
    assert!(out.is_null(), "a rejected import returns no document");

    // Export: no import was ever stored under this ref.
    let bogus = CString::new("no-such-ref").unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code =
        unsafe { qcore_ffi::qcore_export_config(engine, bogus.as_ptr(), &mut out, &mut err) };
    let (record_code, msg) = take_error(&mut err, "export of an unknown ref");
    assert_eq!(code, 6, "an unknown export ref is usage: {msg}");
    assert_eq!(
        record_code, code,
        "the record's code matches the return value"
    );
    assert!(out.is_null(), "a rejected export returns no document");

    // Export: a stored record that is corrupt stays a content rejection
    // (5) — the usage split must not sweep it into 6.
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/standard-wg.conf");
    let fixture = CString::new(fixture.to_str().unwrap()).unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code =
        unsafe { qcore_ffi::qcore_import_config(engine, fixture.as_ptr(), &mut out, &mut err) };
    assert_eq!(code, 0, "the fixture imports cleanly");
    let doc: serde_json::Value =
        serde_json::from_str(&take_string(out)).expect("import returns a JSON document");
    let stored_ref = doc["ref"]
        .as_str()
        .expect("import names its ref")
        .to_string();
    let stored = config_dir
        .join("imports")
        .join(format!("{stored_ref}.toml"));
    let original = std::fs::read_to_string(&stored).expect("stored import record");
    // Stored records are machine-written complete: an unknown field at any
    // level is corruption and fails closed (see `StoredImport::from_toml`).
    std::fs::write(&stored, format!("garbage = 1\n{original}")).expect("corrupt the stored record");
    let stored_ref_c = CString::new(stored_ref).unwrap();
    let mut out: *mut c_char = ptr::null_mut();
    let code = unsafe {
        qcore_ffi::qcore_export_config(engine, stored_ref_c.as_ptr(), &mut out, &mut err)
    };
    let (record_code, msg) = take_error(&mut err, "export of a corrupt record");
    assert_eq!(code, 5, "a corrupt stored record is a rejection: {msg}");
    assert_eq!(
        record_code, code,
        "the record's code matches the return value"
    );
    assert!(out.is_null(), "a rejected export returns no document");

    assert_eq!(unsafe { qcore_ffi::qcore_engine_free(engine) }, 0);
}

fn config_json() -> CString {
    let dir = tests_conformance::testutil::unique_dir("qcore-abi-consumer");
    let _ = std::fs::remove_dir_all(&dir);
    CString::new(
        serde_json::json!({
            "config_dir": dir.join("config").to_str().unwrap(),
            "profile_dir": dir.join("profiles").to_str().unwrap(),
            "family": "dual",
            "timeout_secs": 30,
        })
        .to_string(),
    )
    .unwrap()
}

#[test]
fn abi_version_reported() {
    assert_eq!(
        unsafe { qcore_ffi::qcore_abi_version() },
        1,
        "ABI version pinned"
    );
}

#[test]
fn c_abi_session_lifecycle() {
    let cfg = config_json();
    let mut engine: *mut QcoreEngine = ptr::null_mut();
    let mut err: *mut QcoreError = ptr::null_mut();
    assert_eq!(
        unsafe { qcore_ffi::qcore_engine_new(cfg.as_ptr(), &mut engine, &mut err) },
        0,
        "engine_new"
    );
    assert!(!engine.is_null());

    // Start.
    let chain = CString::new("mock").unwrap();
    let mut session: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { qcore_ffi::qcore_engine_start(engine, chain.as_ptr(), &mut session, &mut err) },
        0,
        "engine_start"
    );
    let session_id = take_string(session);
    assert!(!session_id.is_empty());

    // State.
    let id_c = CString::new(session_id.clone()).unwrap();
    let mut status: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            qcore_ffi::qcore_engine_status_json(engine, id_c.as_ptr(), &mut status, &mut err)
        },
        0,
        "engine_status_json"
    );
    let doc = take_string(status);
    let v: serde_json::Value = serde_json::from_str(&doc).expect("status is JSON");
    assert_eq!(v["exit_hop_id"], "mock-0");
    assert_eq!(v["secret_redaction"], true);

    // Stop + free.
    assert_eq!(
        unsafe { qcore_ffi::qcore_engine_stop(engine, id_c.as_ptr(), &mut err) },
        0,
        "engine_stop"
    );
    // Unknown session is a shaped error, not a crash.
    let bogus = CString::new("sess-nope").unwrap();
    assert_ne!(
        unsafe { qcore_ffi::qcore_engine_stop(engine, bogus.as_ptr(), &mut err) },
        0,
        "unknown session errors"
    );
    assert_eq!(unsafe { qcore_ffi::qcore_engine_free(engine) }, 0);
}
