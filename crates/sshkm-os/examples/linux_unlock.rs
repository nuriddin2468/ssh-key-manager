//! Linux device unlock against a real system; the container tests in
//! `scripts/linux-unlock-test` drive it.
//!
//! ```sh
//! linux_unlock availability
//! linux_unlock create NAME CHALLENGE
//! linux_unlock sign NAME CHALLENGE
//! linux_unlock concurrent NAME CHALLENGE   # two signs at once
//! linux_unlock delete NAME
//! ```
//!
//! `create`, `sign` and `concurrent` print `READY <pid>` and wait for a line
//! on stdin, so a test agent can register for this process first. Each
//! prints one `RESULT` line. Keys are shown as hashes of their two halves,
//! never as they are.

#[cfg(target_os = "linux")]
fn main() {
    use std::io::BufRead;

    use sshkm_os::biometrics;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map_or("", String::as_str);
    let (name, challenge) = (arg(1).to_owned(), arg(2).as_bytes().to_vec());
    match arg(0) {
        "availability" => println!("RESULT {:?}", biometrics::availability()),
        "delete" => println!(
            "RESULT {}",
            show(biometrics::delete_bound_key(&name).map(|()| "deleted".to_owned()))
        ),
        op @ ("create" | "sign" | "concurrent") => {
            println!("READY {}", std::process::id());
            let _ = std::io::stdin().lock().lines().next();
            let result = match op {
                "create" => {
                    show(biometrics::create_bound_key(&name, &challenge).map(|k| digest(&k)))
                }
                "sign" => {
                    show(biometrics::sign_with_bound_key(&name, &challenge).map(|k| digest(&k)))
                }
                _ => {
                    let runs: Vec<_> = (0..2)
                        .map(|_| {
                            let (name, challenge) = (name.clone(), challenge.clone());
                            std::thread::spawn(move || {
                                biometrics::sign_with_bound_key(&name, &challenge)
                                    .map(|k| digest(&k))
                            })
                        })
                        .collect();
                    runs.into_iter()
                        .map(|run| show(run.join().expect("a sign thread panicked")))
                        .collect::<Vec<_>>()
                        .join(" | ")
                }
            };
            println!("RESULT {result}");
        }
        _ => {
            eprintln!(
                "usage: linux_unlock availability|create|sign|concurrent|delete [NAME] [CHALLENGE]"
            );
            std::process::exit(2);
        }
    }
}

#[cfg(target_os = "linux")]
fn digest(key: &[u8]) -> String {
    format!(
        "mac={:016x} half={:016x}",
        hash(&key[..32]),
        hash(&key[32..])
    )
}

#[cfg(target_os = "linux")]
fn hash(bytes: &[u8]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

#[cfg(target_os = "linux")]
fn show(result: sshkm_os::Result<String>) -> String {
    match result {
        Ok(text) => format!("ok {text}"),
        Err(error) => format!("err {} {error}", error.code()),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux_unlock runs on Linux only");
    std::process::exit(2);
}
