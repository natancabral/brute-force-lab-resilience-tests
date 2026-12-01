use chrono::{DateTime, Utc};

use crate::application::port::outbound::Clock;

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}
