use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ns_model::OsError;

use crate::cancel::OpCtx;

pub const MAX_BLOCKING_THREADS: usize = 4;

/// Ограниченный пул потоков для неотменяемых вызовов (раздел 7 спецификации).
/// - Не использует `tokio::spawn_blocking`.
/// - Не более 4 потоков одновременно.
/// - Пока вызов по `op_key` висит, повторный такой же не запускается.
/// - Поздний результат после тайм-аута отбрасывается.
#[derive(Default)]
pub struct NonCancellablePool {
    active: Arc<AtomicUsize>,
    in_flight: Arc<Mutex<HashSet<String>>>,
}

impl NonCancellablePool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_threads(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    pub fn is_op_hung(&self, op_key: &str) -> bool {
        self.in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(op_key)
    }

    pub fn run<T, F>(&self, op_key: &str, cx: &OpCtx, f: F) -> Result<T, OsError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, OsError> + Send + 'static,
    {
        if cx.is_cancelled() {
            return Err(OsError::cancelled(op_key));
        }

        // Регистрация op_key и захват слота атомарно под мьютексом.
        {
            let mut set = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if set.contains(op_key) {
                return Err(OsError::unavailable(format!("{op_key}:already_in_flight")));
            }
            if self.active.load(Ordering::SeqCst) >= MAX_BLOCKING_THREADS {
                return Err(OsError::unavailable(format!("{op_key}:pool_busy")));
            }
            set.insert(op_key.to_owned());
            self.active.fetch_add(1, Ordering::SeqCst);
        }

        let (tx, rx) = mpsc::channel();
        let active = Arc::clone(&self.active);
        let in_flight = Arc::clone(&self.in_flight);
        let key_owned = op_key.to_owned();

        thread::spawn(move || {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                .unwrap_or_else(|_| Err(OsError::panic_err(&key_owned)));
            let _ = tx.send(res);
            let mut set = in_flight.lock().unwrap_or_else(|e| e.into_inner());
            set.remove(&key_owned);
            active.fetch_sub(1, Ordering::SeqCst);
        });

        let poll_step = Duration::from_millis(10);
        loop {
            if cx.is_cancelled() {
                return Err(OsError::cancelled(op_key));
            }
            let now = Instant::now();
            if now >= cx.deadline {
                return Err(OsError::timeout(op_key));
            }
            let wait = (cx.deadline - now).min(poll_step);
            match rx.recv_timeout(wait) {
                Ok(res) => return res,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(OsError::panic_err(op_key));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::CancellationToken;

    /// Сценарий T35: вызов не возвращается, 10 запусков подряд —
    /// отчёты приходят в пределах лимита, зависших потоков не больше 4.
    #[test]
    fn t35_hung_calls_capped_at_four_threads() {
        let pool = NonCancellablePool::new();
        for i in 0..10 {
            let cx = OpCtx::with_timeout(Duration::from_millis(30), CancellationToken::new());
            let key = format!("hung_op_{i}");
            let started = Instant::now();
            let res: Result<(), OsError> = pool.run(&key, &cx, || {
                // Симуляция неотменяемого зависания (значительно дольше тайм-аута, но конечно для процесса тестов).
                thread::sleep(Duration::from_millis(800));
                Ok(())
            });
            assert!(res.is_err());
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "iteration {i} exceeded timeout budget: {:?}",
                started.elapsed()
            );
            assert!(
                pool.active_threads() <= MAX_BLOCKING_THREADS,
                "active_threads={} > {}",
                pool.active_threads(),
                MAX_BLOCKING_THREADS
            );
        }

        // Повторный запуск уже висящего ключа отклоняется мгновенно.
        let cx = OpCtx::with_timeout(Duration::from_millis(50), CancellationToken::new());
        let dup: Result<(), OsError> = pool.run("hung_op_0", &cx, || Ok(()));
        assert!(dup.is_err());
        assert!(pool.active_threads() <= MAX_BLOCKING_THREADS);
    }
}
