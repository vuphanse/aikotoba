//! Heap statistics cover the whole process, so this test lives in its own test binary,
//! away from the Argon2-heavy tests that would swamp the measurement.
#![cfg(target_os = "macos")]

use aikotoba_agent::touchid::biometrics_available;

const CALLS: usize = 2_000;
/// The unpooled check retained ~1.3 KB a call, about 2.6 MB over CALLS.
const ALLOWED_GROWTH: usize = 512 * 1024;

fn heap_in_use() -> usize {
    let mut stats = libc::malloc_statistics_t {
        blocks_in_use: 0,
        size_in_use: 0,
        max_size_in_use: 0,
        size_allocated: 0,
    };
    // SAFETY: a null zone asks for totals over all zones; stats is a valid out-pointer.
    unsafe { libc::malloc_zone_statistics(std::ptr::null_mut(), &mut stats) };
    stats.size_in_use
}

#[test]
fn availability_check_does_not_grow_the_heap_on_a_plain_thread() {
    // A plain std thread has no autorelease pool, like the app's watcher thread.
    let growth = std::thread::spawn(|| {
        biometrics_available(); // warm up one-time framework allocations
        let before = heap_in_use();
        for _ in 0..CALLS {
            biometrics_available();
        }
        heap_in_use().saturating_sub(before)
    })
    .join()
    .unwrap();
    assert!(growth < ALLOWED_GROWTH, "heap grew {growth} bytes over {CALLS} checks");
}
