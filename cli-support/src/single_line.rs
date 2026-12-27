use rustyline::{error::ReadlineError, DefaultEditor};
use std::error::Error;
use std::io::{self, BufRead, IsTerminal};

/// Shell-specific behavior for a single-line interactive session.
pub trait LineSession {
    fn prompt(&self) -> String;
    fn is_exit(&self, line: &str) -> bool;
    fn evaluate(&mut self, line: &str);
}

/// Runs a session using line editing for terminals and line reads otherwise.
///
/// # Errors
///
/// Returns input and line-editor errors.
pub fn run_line_session(session: &mut impl LineSession) -> Result<(), Box<dyn Error>> {
    if io::stdin().is_terminal() {
        run_terminal_line_session(session)
    } else {
        run_stream(session, io::stdin().lock()).map_err(Into::into)
    }
}

/// Runs a session using the terminal line editor.
///
/// # Errors
///
/// Returns line-editor or history errors.
pub fn run_terminal_line_session(session: &mut impl LineSession) -> Result<(), Box<dyn Error>> {
    let mut editor = DefaultEditor::new()?;
    loop {
        match editor.readline(&session.prompt()) {
            Ok(line) => {
                let line = line.trim();
                if session.is_exit(line) {
                    break;
                }
                if !line.is_empty() {
                    editor.add_history_entry(line)?;
                    session.evaluate(line);
                }
            }
            Err(ReadlineError::Interrupted) => {}
            Err(ReadlineError::Eof) => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn run_stream(session: &mut impl LineSession, mut input: impl BufRead) -> io::Result<()> {
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim();
        if session.is_exit(line) {
            break;
        }
        if !line.is_empty() {
            session.evaluate(line);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder(Vec<String>);

    impl LineSession for Recorder {
        fn prompt(&self) -> String {
            "> ".into()
        }

        fn is_exit(&self, line: &str) -> bool {
            line == "quit"
        }

        fn evaluate(&mut self, line: &str) {
            self.0.push(line.into());
        }
    }

    #[test]
    fn stream_trims_input_skips_blanks_and_stops_at_exit() {
        let mut recorder = Recorder::default();
        run_stream(&mut recorder, &b"  first  \n\nsecond\nquit\nignored\n"[..]).unwrap();
        assert_eq!(recorder.0, ["first", "second"]);
    }
}
