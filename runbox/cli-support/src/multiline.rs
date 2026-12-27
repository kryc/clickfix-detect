use rustyline::{error::ReadlineError, DefaultEditor};
use std::error::Error;
use std::io::{self, BufRead, IsTerminal};

/// What a multiline session should do after accepting an input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultilineAction {
    Continue,
    Help,
    Exit,
    Rejected,
    Evaluate,
}

/// Shell-specific parsing and evaluation for a multiline session.
pub trait MultilineSession {
    fn prompt(&self, buffer: &str) -> &'static str;
    fn accept_line(&self, line: &str, buffer: &mut String) -> MultilineAction;
    fn help(&self);
    fn rejected(&self) {}
    fn evaluate(&mut self, input: &str);
}

/// Runs a multiline session using terminal editing or stream input.
///
/// # Errors
///
/// Returns input and line-editor errors.
pub fn run_multiline_session(session: &mut impl MultilineSession) -> Result<(), Box<dyn Error>> {
    if io::stdin().is_terminal() {
        run_terminal(session)
    } else {
        run_stream(session, io::stdin().lock()).map_err(Into::into)
    }
}

fn run_terminal(session: &mut impl MultilineSession) -> Result<(), Box<dyn Error>> {
    let mut editor = DefaultEditor::new()?;
    let mut buffer = String::new();
    loop {
        match editor.readline(session.prompt(&buffer)) {
            Ok(line) => match session.accept_line(&line, &mut buffer) {
                MultilineAction::Continue => {}
                MultilineAction::Help => session.help(),
                MultilineAction::Exit => break,
                MultilineAction::Rejected => {
                    session.rejected();
                    buffer.clear();
                }
                MultilineAction::Evaluate => {
                    let entry = buffer.trim_end();
                    if !entry.is_empty() {
                        editor.add_history_entry(entry)?;
                    }
                    session.evaluate(&buffer);
                    buffer.clear();
                }
            },
            Err(ReadlineError::Interrupted) => buffer.clear(),
            Err(ReadlineError::Eof) => {
                finish(session, &buffer);
                break;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn run_stream(session: &mut impl MultilineSession, mut input: impl BufRead) -> io::Result<()> {
    let mut buffer = String::new();
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            finish(session, &buffer);
            break;
        }
        match session.accept_line(&line, &mut buffer) {
            MultilineAction::Continue => {}
            MultilineAction::Help => session.help(),
            MultilineAction::Exit => break,
            MultilineAction::Rejected => {
                session.rejected();
                buffer.clear();
            }
            MultilineAction::Evaluate => {
                session.evaluate(&buffer);
                buffer.clear();
            }
        }
    }
    Ok(())
}

fn finish(session: &mut impl MultilineSession, buffer: &str) {
    if !buffer.trim().is_empty() {
        session.evaluate(buffer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder(Vec<String>);

    impl MultilineSession for Recorder {
        fn prompt(&self, _: &str) -> &'static str {
            "> "
        }
        fn accept_line(&self, line: &str, buffer: &mut String) -> MultilineAction {
            if line.trim() == "reject" {
                return MultilineAction::Rejected;
            }
            buffer.push_str(line);
            if line.trim() == "end" {
                MultilineAction::Evaluate
            } else {
                MultilineAction::Continue
            }
        }
        fn help(&self) {}
        fn evaluate(&mut self, input: &str) {
            self.0.push(input.into());
        }
    }

    #[test]
    fn stream_discards_rejected_buffer_and_evaluates_partial_input_at_eof() {
        let mut session = Recorder::default();
        run_stream(&mut session, &b"discard\nreject\none\nend\npartial\n"[..]).unwrap();
        assert_eq!(session.0, ["one\nend\n", "partial\n"]);
    }
}
