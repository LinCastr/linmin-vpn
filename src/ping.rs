//! Pings to one friend, once a second, for as long as somebody looks.

use std::collections::VecDeque;

use crate::tr;

/// How many fit in the window, one bar each.
pub const SHOWN: usize = 40;
/// Silence this long means that nothing will come.
const PATIENCE: usize = 3;

/// The last answers, in milliseconds. `None` for one that never came.
#[derive(Clone, Default)]
pub struct History(VecDeque<Option<f32>>);

impl History {
    pub fn push(&mut self, answer: Option<f32>) {
        if self.0.len() == SHOWN {
            self.0.pop_front();
        }
        self.0.push_back(answer);
    }

    fn times(&self) -> Vec<f32> {
        self.0.iter().flatten().copied().collect()
    }

    /// Never an answer, and it is not just the start.
    pub fn silent(&self) -> bool {
        self.0.len() >= PATIENCE && self.times().is_empty()
    }

    pub fn now(&self) -> String {
        match self.0.back() {
            Some(Some(ms)) => milliseconds(*ms),
            Some(None) if !self.silent() => tr!("lost", "perdido", "perdido", "потерян", "perdu", "verloren"),
            _ => "—".into(),
        }
    }

    pub fn summary(&self) -> String {
        let times = self.times();
        if times.is_empty() {
            return String::new();
        }
        let average = milliseconds(times.iter().sum::<f32>() / times.len() as f32);
        let jitter = milliseconds(linmin_ipc::jitter(&times));
        let loss = 100 * (self.0.len() - times.len()) / self.0.len();
        tr!(
            "Average {average} · varies by {jitter} · {loss}% lost",
            "Média {average} · varia {jitter} · {loss}% de perda",
            "Promedio {average} · varía {jitter} · {loss}% perdido",
            "Среднее {average} · разброс {jitter} · потеряно {loss}%",
            "Moyenne {average} · varie de {jitter} · {loss} % perdus",
            "Mittel {average} · schwankt um {jitter} · {loss} % verloren"
        )
    }

    /// The top of the scale: round, and not below what is worth telling apart.
    pub fn scale(&self) -> f32 {
        let most = self.times().into_iter().fold(0.0, f32::max);
        [20.0, 50.0, 100.0, 200.0, 500.0].into_iter().find(|&top| most <= top).unwrap_or(1000.0)
    }

    /// The height of each bar, from 0 to 1.
    pub fn bars(&self) -> impl Iterator<Item = Option<f32>> {
        let scale = self.scale();
        self.0.iter().map(move |answer| answer.map(|ms| (ms / scale).clamp(0.02, 1.0)))
    }
}

pub fn milliseconds(ms: f32) -> String {
    if ms < 10.0 { format!("{ms:.1} ms") } else { format!("{ms:.0} ms") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_what_is_shown() {
        let mut h = History::default();
        h.push(None);
        assert!(!h.silent());
        for _ in 0..PATIENCE {
            h.push(None);
        }
        assert!(h.silent() && h.summary().is_empty());
        for i in 0..SHOWN {
            h.push((i % 4 != 0).then_some(if i % 2 == 0 { 40.0 } else { 60.0 }));
        }
        assert!(!h.silent());
        assert_eq!(h.bars().count(), SHOWN);
        assert!(h.summary().contains("25%"), "{}", h.summary());
        assert_eq!(h.scale(), 100.0);
        assert_eq!(h.now(), "60 ms");
        assert_eq!(h.bars().last(), Some(Some(0.6)));
    }
}
