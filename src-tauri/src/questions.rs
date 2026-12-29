//! Questions that a browser's request puts to the user, one at a time. The
//! thread that serves the browser waits here for the answer from the UI.

use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

/// How long the user has. The extension waits as long (SPEC.md §12).
const TIMEOUT: Duration = Duration::from_secs(45);

/// How often to check that the answer is still wanted.
const CHECK_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Question {
    /// `browser` is what the program that asks calls itself.
    Connect { browser: String },
    Fill {
        title: String,
        username: String,
        site: String,
    },
}

/// The open question. The answer must name its `id`, so a late click can't
/// answer the next one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenQuestion {
    pub id: u64,
    pub question: Question,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Denied,
    /// Nobody answered in time.
    Expired,
    /// The answer isn't wanted any more.
    Dropped,
    /// Another question is open.
    Busy,
}

#[derive(Debug, Default)]
pub struct Questions(Mutex<Inner>);

#[derive(Debug, Default)]
struct Inner {
    last_id: u64,
    open: Option<(OpenQuestion, Sender<bool>)>,
}

impl Questions {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ask and wait. `changed` is called when there is a question to show
    /// (`true`) and when it is over. Gives up when `wanted` says no.
    pub fn ask(
        &self,
        question: Question,
        changed: impl Fn(bool),
        wanted: impl Fn() -> bool,
    ) -> Outcome {
        self.ask_for(TIMEOUT, question, changed, wanted)
    }

    fn ask_for(
        &self,
        timeout: Duration,
        question: Question,
        changed: impl Fn(bool),
        wanted: impl Fn() -> bool,
    ) -> Outcome {
        let (sender, answer) = channel();
        {
            let mut inner = self.lock();
            if inner.open.is_some() {
                return Outcome::Busy;
            }
            inner.last_id += 1;
            let id = inner.last_id;
            inner.open = Some((OpenQuestion { id, question }, sender));
        }
        changed(true);
        let start = Instant::now();
        let outcome = loop {
            match answer.recv_timeout(CHECK_INTERVAL) {
                // Checked again: it may have been locked just before.
                _ if !wanted() => break Outcome::Dropped,
                Ok(true) => break Outcome::Allowed,
                Ok(false) | Err(RecvTimeoutError::Disconnected) => break Outcome::Denied,
                Err(RecvTimeoutError::Timeout) if start.elapsed() >= timeout => {
                    break Outcome::Expired;
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        self.lock().open = None;
        changed(false);
        outcome
    }

    pub fn open(&self) -> Option<OpenQuestion> {
        self.lock()
            .open
            .as_ref()
            .map(|(question, _)| question.clone())
    }

    /// The user's answer. Ignored if that question is over.
    pub fn answer(&self, id: u64, allow: bool) {
        if let Some((question, sender)) = &self.lock().open
            && question.id == id
        {
            let _ = sender.send(allow);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const SHORT: Duration = Duration::from_millis(300);

    fn connect() -> Question {
        Question::Connect {
            browser: "Chrome".into(),
        }
    }

    #[test]
    fn only_an_answer_to_this_question_counts() {
        let questions = Questions::default();
        let answer = |allow: bool| {
            let questions = &questions;
            move |open| {
                if open {
                    let id = questions.open().unwrap().id;
                    questions.answer(id - 1, !allow);
                    questions.answer(id + 1, !allow);
                    questions.answer(id, allow);
                }
            }
        };
        let ask = |allow| questions.ask(connect(), answer(allow), || true);
        assert_eq!(ask(true), Outcome::Allowed);
        assert_eq!(ask(false), Outcome::Denied);
        assert_eq!(questions.open(), None);
    }

    #[test]
    fn it_ends_without_an_answer_and_only_one_is_open() {
        let questions = Questions::default();
        let second = Cell::new(None);
        let changed = |open| {
            if open {
                second.set(Some(questions.ask(connect(), |_| (), || true)));
            }
        };
        let outcome = questions.ask_for(SHORT, connect(), changed, || true);
        assert_eq!(outcome, Outcome::Expired);
        assert_eq!(second.get(), Some(Outcome::Busy));

        // Even if it was allowed: say, the vault was locked meanwhile.
        let allow = |open| {
            if open {
                questions.answer(questions.open().unwrap().id, true);
            }
        };
        let outcome = questions.ask(connect(), allow, || false);
        assert_eq!(outcome, Outcome::Dropped);
        assert_eq!(questions.open(), None);
    }
}
