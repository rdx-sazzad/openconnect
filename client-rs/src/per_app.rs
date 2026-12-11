use crate::platform::{self, PlatformTrafficState};

pub struct AppTrafficTracker {
    state: PlatformTrafficState,
}

impl AppTrafficTracker {
    pub fn new() -> Self {
        Self {
            state: PlatformTrafficState::new(),
        }
    }

    pub fn sample(&mut self, total_dtx: u64, total_drx: u64) -> Vec<(String, u64, u64)> {
        platform::sample_process_traffic(total_dtx, total_drx, &mut self.state)
    }

    pub fn cached_exe_path(&self, exe_name: &str) -> Option<&str> {
        self.state.cached_exe_path(exe_name)
    }
}
