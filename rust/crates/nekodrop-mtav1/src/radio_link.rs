// SPDX-License-Identifier: GPL-2.0-only
//! Client of the NekoDropService control pipe for the devourer WLAN Direct
//! path (RTL8812CU, android peer mode): the radio inside the service hosts the
//! group owner (send) and joins the phone's group owner (receive), so MTA v1
//! asks the service instead of driving a WinRT hotspot on the same card.

use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PIPE_PATH: &str = r"\\.\pipe\nekodrop";

pub struct RadioLink {
    writer: Mutex<Option<std::fs::File>>,
    state: Mutex<Option<Value>>,
}

impl RadioLink {
    /// Opens the service control pipe and starts the snapshot reader. Returns
    /// `None` when the service is not reachable.
    pub fn connect() -> Option<Arc<Self>> {
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(PIPE_PATH)
            .ok()?;
        let writer = pipe.try_clone().ok()?;
        let link = Arc::new(Self {
            writer: Mutex::new(Some(writer)),
            state: Mutex::new(None),
        });
        let reader_link = Arc::clone(&link);
        thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                            if v["event"] == "state" {
                                *reader_link.state.lock().unwrap() = Some(v);
                            }
                        }
                    }
                }
            }
            *reader_link.writer.lock().unwrap() = None;
        });
        Some(link)
    }

    pub fn snapshot(&self) -> Option<Value> {
        self.state.lock().unwrap().clone()
    }

    pub fn send(&self, cmd: &Value) -> bool {
        let mut guard = self.writer.lock().unwrap();
        let Some(writer) = guard.as_mut() else {
            return false;
        };
        let line = format!("{cmd}\n");
        writer.write_all(line.as_bytes()).is_ok() && writer.flush().is_ok()
    }

    /// The RTL8812CU radio hosts the WLAN Direct group owner and joins phone
    /// groups itself: `peerMode == "android"` with `stationSwitch` reported.
    pub fn devourer_direct(&self) -> bool {
        self.snapshot().is_some_and(|s| devourer_direct_state(&s))
    }

    /// Waits until `pred` holds for a service snapshot.
    pub fn wait_until(
        &self,
        cancel: &AtomicBool,
        timeout: Duration,
        pred: impl Fn(&Value) -> bool,
    ) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            if let Some(s) = self.snapshot() {
                if pred(&s) {
                    return Some(s);
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

#[must_use]
pub fn devourer_direct_state(state: &Value) -> bool {
    state["peerMode"] == "android" && state["stationSwitch"] == true
}

pub const DIRECT_TAP_IP: [u8; 4] = [192, 168, 99, 1];

pub fn direct_join_cmd(p2p: &crate::crypto::P2pInfo) -> Value {
    let freq = p2p.freq.or(p2p.frequency);
    json!({
        "do": "mta-direct-join",
        "ssid": p2p.ssid,
        "psk": p2p.psk,
        "mac": p2p.mac,
        "freq": freq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devourer_direct_requires_android_rtl_radio() {
        assert!(devourer_direct_state(
            &json!({"peerMode": "android", "stationSwitch": true})
        ));
        assert!(!devourer_direct_state(
            &json!({"peerMode": "iphone", "stationSwitch": true})
        ));
        assert!(!devourer_direct_state(
            &json!({"peerMode": "android", "stationSwitch": false})
        ));
        assert!(!devourer_direct_state(&json!({})));
    }
}
