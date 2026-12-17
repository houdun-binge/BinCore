use std::collections::BTreeSet;

pub const REPLAY_WINDOW: u64 = 2_048;

#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    highest: Option<u64>,
    seen: BTreeSet<u64>,
}

impl ReplayWindow {
    pub fn contains(&self, counter: u64) -> bool {
        let Some(highest) = self.highest else {
            return false;
        };
        if counter > highest {
            return false;
        }
        highest - counter >= REPLAY_WINDOW || self.seen.contains(&counter)
    }

    pub fn insert(&mut self, counter: u64) {
        match self.highest {
            Some(highest) if counter <= highest => {}
            _ => self.highest = Some(counter),
        }
        self.seen.insert(counter);
        if let Some(highest) = self.highest {
            let cutoff = highest.saturating_sub(REPLAY_WINDOW - 1);
            self.seen.retain(|value| *value >= cutoff);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicates_and_packets_older_than_window() {
        let mut window = ReplayWindow::default();
        assert!(!window.contains(0));
        assert!(!window.contains(REPLAY_WINDOW));
        window.insert(REPLAY_WINDOW);
        assert!(window.contains(REPLAY_WINDOW));
        assert!(window.contains(0));
        assert!(!window.contains(1));
        window.insert(1);
        assert!(window.contains(1));
        window.insert(REPLAY_WINDOW * 2);
        assert!(window.contains(1));
        assert!(!window.contains(REPLAY_WINDOW + 1));
        assert!(!window.contains(REPLAY_WINDOW + 2));
        window.insert(REPLAY_WINDOW + 1);
        assert!(window.contains(REPLAY_WINDOW + 1));
    }
}
