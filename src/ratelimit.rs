//! Token-bucket rate limiter shared across threads/tasks.
//! `--rate-limit N` = at most N requests/second (burst = max(1, N)).

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    rate: f64, // tokens per second
    burst: f64,
    state: Mutex<(f64, Instant)>, // (tokens, last refill)
    /// Tokens handed out so far (scanner + crawler + Chrome
    /// subresources via CDP Fetch interception)
    counted: std::sync::atomic::AtomicU64,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64) -> Option<std::sync::Arc<Self>> {
        if rate_per_sec <= 0.0 || !rate_per_sec.is_finite() {
            return None;
        }
        let burst = rate_per_sec.max(1.0);
        Some(std::sync::Arc::new(Self {
            rate: rate_per_sec,
            burst,
            state: Mutex::new((burst, Instant::now())),
            counted: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    /// Wait until one token is available, then consume it.
    pub async fn wait(&self) {
        loop {
            let wait = {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.duration_since(st.1).as_secs_f64();
                st.0 = (st.0 + elapsed * self.rate).min(self.burst);
                st.1 = now;
                if st.0 >= 1.0 {
                    st.0 -= 1.0;
                    self.counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                Duration::from_secs_f64((1.0 - st.0) / self.rate)
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Configured tokens/second (for WebSocket frame pacing in-page).
    pub fn rate(&self) -> f64 { self.rate }

    /// How many requests have been counted/throttled so far.
    #[allow(dead_code)]
    pub fn counted(&self) -> u64 {
        self.counted.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn throttles_after_burst() {
        let rl = RateLimiter::new(20.0).unwrap(); // burst 20, then 50ms/token
        let start = Instant::now();
        for _ in 0..25 {
            rl.wait().await;
        }
        // 5 tokens beyond burst at 20/s => >= ~200ms (allow slack)
        assert!(start.elapsed() >= Duration::from_millis(150), "{:?}", start.elapsed());
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(rl.counted(), 25);
    }
    #[test]
    fn zero_means_unlimited() {
        assert!(RateLimiter::new(0.0).is_none());
    }
}
