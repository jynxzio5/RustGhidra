//! A program for the debugger's tests. It tells debuggers where its functions are.

use std::{hint::black_box, thread, time::Duration};

unsafe extern "system" {
    fn OutputDebugStringA(text: *const u8);
    fn GetModuleHandleA(name: *const u8) -> usize;
}

fn say(text: &str) {
    unsafe { OutputDebugStringA(format!("{text}\0").as_ptr()) };
}

/// Calls itself, so that the same instructions run on several levels.
#[inline(never)]
extern "C" fn count(left: u64) -> u64 {
    if black_box(left) == 0 {
        return 1;
    }
    black_box(count(left - 1)) + black_box(1)
}

#[inline(never)]
extern "C" fn work(number: u64) -> u64 {
    black_box(number) * 3
}

fn main() {
    let base = unsafe { GetModuleHandleA(std::ptr::null()) };
    say(&format!("count {}", count as *const () as usize - base));
    say(&format!("work {}", work as *const () as usize - base));
    match std::env::args().nth(1).as_deref() {
        Some("crash") => unsafe { black_box(8 as *mut u32).write_volatile(1) },
        Some("spin") => {
            say("spins 1");
            loop {
                thread::sleep(Duration::from_millis(1));
            }
        }
        Some("threads") => {
            let start = |_| thread::spawn(|| (0..50).map(|number| work(number)).sum::<u64>());
            let threads: Vec<_> = (0..4).map(start).collect();
            let sum: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
            assert_eq!(sum, 4 * 3 * (0..50).sum::<u64>());
        }
        _ => {
            let result = count(5);
            say(&format!("result {result}"));
            std::process::exit(result as i32);
        }
    }
}
