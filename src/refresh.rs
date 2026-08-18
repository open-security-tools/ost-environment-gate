use std::{
    future::Future,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

/// A bounded cache that never serves an expired value after a failed refresh.
pub struct Refreshing<T> {
    value: Mutex<(T, Instant)>,
    ttl: Duration,
}

impl<T: Clone> Refreshing<T> {
    pub fn new(value: T, ttl: Duration) -> Self {
        Self {
            value: Mutex::new((value, Instant::now())),
            ttl,
        }
    }

    pub async fn get<F, Fut, E>(&self, load: F) -> Result<T, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut cached = self.value.lock().await;
        if cached.1.elapsed() >= self.ttl {
            let value = load().await?;
            *cached = (value, Instant::now());
        }
        Ok(cached.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unexpired_values_are_reused() {
        let cache = Refreshing::new(1, Duration::from_secs(60));
        assert_eq!(
            cache
                .get(|| async { Err::<i32, _>("unexpected load") })
                .await,
            Ok(1)
        );
    }

    #[tokio::test]
    async fn expired_values_are_replaced_and_fail_closed() {
        let cache = Refreshing::new(1, Duration::ZERO);
        assert_eq!(cache.get(|| async { Ok::<_, &str>(2) }).await, Ok(2));
        assert_eq!(
            cache.get(|| async { Err::<i32, _>("unavailable") }).await,
            Err("unavailable")
        );
        assert_eq!(cache.get(|| async { Ok::<_, &str>(3) }).await, Ok(3));
    }
}
